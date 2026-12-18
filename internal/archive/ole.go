package archive

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"

	"dissect/internal/entropy"
	"dissect/internal/model"
	"dissect/internal/pe"
)

const (
	oleMagic      = "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
	freeSect      = 0xFFFFFFFF
	endOfChain    = 0xFFFFFFFE
	fatSect       = 0xFFFFFFFD
	difatSect     = 0xFFFFFFFC
	maxOLESectors = 65536
	maxOLEDirs    = 1024
	maxStreamRead = 4 << 20 // 4 MiB per stream cap
)

func IsOLE(data []byte) bool {
	return len(data) >= 512 && string(data[:8]) == oleMagic
}

// ParseOLE statically inspects a Microsoft OLE/CFB container (.msi, .doc, .xls, .ppt)
// directly from raw bytes with strict cycle and bounds protection.
func ParseOLE(data []byte, rep *model.Report) error {
	if !IsOLE(data) {
		return fmt.Errorf("not an OLE/CFB file")
	}

	majorVer := binary.LittleEndian.Uint16(data[26:28])
	sectorShift := binary.LittleEndian.Uint16(data[30:32])
	if sectorShift < 9 || sectorShift > 12 {
		return fmt.Errorf("invalid CFB sector shift %d", sectorShift)
	}
	secSize := uint64(1) << sectorShift
	numFATSects := binary.LittleEndian.Uint32(data[44:48])
	firstDirSect := binary.LittleEndian.Uint32(data[48:52])
	firstDIFATSect := binary.LittleEndian.Uint32(data[68:72])
	numDIFATSects := binary.LittleEndian.Uint32(data[72:76])

	rep.Format = model.FormatOLE
	rep.Magic = "OLE/CFB [d0cf11e0]"
	rep.Header = model.HeaderInfo{
		Format:  model.FormatOLE,
		Subtype: fmt.Sprintf("OLE/CFB v%d", majorVer),
	}

	sectorSlice := func(idx uint32) ([]byte, uint64, bool) {
		if idx >= difatSect {
			return nil, 0, false
		}
		off := (uint64(idx) + 1) * secSize
		if off > uint64(len(data)) || secSize > uint64(len(data))-off {
			return nil, 0, false
		}
		return data[off : off+secSize], off, true
	}

	// Collect FAT sector IDs from header DIFAT (109 entries) + DIFAT chain.
	var fatSectIDs []uint32
	for i := 0; i < 109 && uint32(len(fatSectIDs)) < numFATSects; i++ {
		off := 76 + i*4
		sid := binary.LittleEndian.Uint32(data[off : off+4])
		if sid == freeSect || sid == endOfChain {
			break
		}
		fatSectIDs = append(fatSectIDs, sid)
	}
	curDIFAT := firstDIFATSect
	seenDIFAT := map[uint32]bool{}
	entriesPerDIFAT := (secSize / 4) - 1
	for d := uint32(0); d < numDIFATSects && curDIFAT < difatSect && uint32(len(fatSectIDs)) < numFATSects; d++ {
		if seenDIFAT[curDIFAT] {
			break
		}
		seenDIFAT[curDIFAT] = true
		blk, _, ok := sectorSlice(curDIFAT)
		if !ok {
			break
		}
		for i := uint64(0); i < entriesPerDIFAT && uint32(len(fatSectIDs)) < numFATSects; i++ {
			sid := binary.LittleEndian.Uint32(blk[i*4 : i*4+4])
			if sid == freeSect || sid == endOfChain {
				break
			}
			fatSectIDs = append(fatSectIDs, sid)
		}
		curDIFAT = binary.LittleEndian.Uint32(blk[entriesPerDIFAT*4 : entriesPerDIFAT*4+4])
	}

	// Build FAT table (bounded).
	var fat []uint32
	for _, sid := range fatSectIDs {
		blk, _, ok := sectorSlice(sid)
		if !ok {
			continue
		}
		for i := uint64(0); i+4 <= uint64(len(blk)) && len(fat) < maxOLESectors; i += 4 {
			fat = append(fat, binary.LittleEndian.Uint32(blk[i:i+4]))
		}
	}

	readChain := func(start uint32, maxBytes uint64) ([]byte, uint64) {
		var out []byte
		var firstOff uint64
		seen := map[uint32]bool{}
		cur := start
		for cur < difatSect && uint64(len(out)) < maxBytes {
			if seen[cur] {
				break
			}
			seen[cur] = true
			blk, off, ok := sectorSlice(cur)
			if !ok {
				break
			}
			if firstOff == 0 {
				firstOff = off
			}
			need := maxBytes - uint64(len(out))
			if uint64(len(blk)) > need {
				out = append(out, blk[:need]...)
			} else {
				out = append(out, blk...)
			}
			if int(cur) >= len(fat) {
				break
			}
			cur = fat[cur]
		}
		return out, firstOff
	}

	dirBytes, _ := readChain(firstDirSect, uint64(maxOLEDirs)*128)
	if len(dirBytes) < 128 {
		return nil
	}

	var isMSI, hasVBA, hasBinary, hasOleObj bool
	var embeddedPEs []string
	var streamCount int

	for off := 0; off+128 <= len(dirBytes) && streamCount < maxOLEDirs; off += 128 {
		entry := dirBytes[off : off+128]
		nameLen := binary.LittleEndian.Uint16(entry[64:66])
		objType := entry[66]
		if objType == 0 || nameLen < 2 || nameLen > 64 {
			continue
		}
		name := decodeUTF16LE(entry[:nameLen-2])
		if name == "" {
			continue
		}
		low := strings.ToLower(name)
		startSect := binary.LittleEndian.Uint32(entry[116:120])
		streamSize := binary.LittleEndian.Uint64(entry[120:128])
		if majorVer == 3 {
			// v3 CFB spec reserves high 32 bits.
			streamSize = uint64(binary.LittleEndian.Uint32(entry[120:124]))
		}

		// Classify container subtype and risky streams
		if strings.Contains(low, "summaryinformation") || strings.Contains(low, "customaction") ||
			strings.HasPrefix(low, "binary.") || strings.Contains(low, "property") || strings.HasPrefix(low, "media") {
			isMSI = true
		}
		if low == "vbaproject.bin" || low == "_vba_project" || low == "vba" || low == "macros" {
			hasVBA = true
		}
		if strings.HasPrefix(low, "binary.") {
			hasBinary = true
		}
		if strings.Contains(low, "ole10native") || strings.Contains(low, "package") {
			hasOleObj = true
		}

		if objType == 5 {
			continue // Root Entry
		}

		streamCount++
		perms := "STR"
		if objType == 1 {
			perms = "DIR"
		}
		sec := model.Section{
			Name:        name,
			RawSize:     streamSize,
			VirtualSize: streamSize,
			Permissions: perms,
		}

		if objType == 2 && streamSize > 0 && startSect < difatSect {
			readCap := streamSize
			if readCap > maxStreamRead {
				readCap = maxStreamRead
			}
			// Mini-streams (<4096 bytes) live inside Root Entry's mini-stream container, so skip FAT chain reads for them.
			if streamSize >= 4096 {
				sData, firstOff := readChain(startSect, readCap)
				sec.RawOffset = firstOff
				if len(sData) > 0 {
					sec.Entropy = entropy.Shannon(sData)
					if pe.IsPE(sData) {
						sec.Anomaly = "embedded PE"
						embeddedPEs = append(embeddedPEs, fmt.Sprintf("%s (0x%x)", name, firstOff))
					}
				}
			}
		}

		rep.Sections = append(rep.Sections, sec)
	}

	rep.Header.SectionCount = len(rep.Sections)
	if isMSI {
		rep.Header.Subtype = "MSI Installer"
	} else if hasVBA {
		rep.Header.Subtype = "OLE Document (with macros)"
	}

	if hasVBA {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "ole-vba-macros",
			Title:    "VBA macro storage or stream present",
			Category: "macro",
			Attack:   "T1204.002",
			Severity: model.SeverityHigh,
			Weight:   28,
			Evidence: "OLE/CFB container includes VBA/Macros stream(s)",
		})
	}
	if hasOleObj {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "ole-embedded-object",
			Title:    "Embedded OLE object or package stream",
			Category: "dropper",
			Attack:   "T1204.002",
			Severity: model.SeverityMedium,
			Weight:   18,
			Evidence: "container includes Ole10Native or Package stream",
		})
	}
	if hasBinary && isMSI {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "msi-binary-streams",
			Title:    "MSI contains Binary.* custom action stream(s)",
			Category: "structure",
			Severity: model.SeverityInfo,
			Weight:   0,
			Evidence: "MSI installers commonly embed helper DLLs/EXEs in Binary.* streams",
		})
	}
	for _, info := range embeddedPEs {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "ole-embedded-pe",
			Title:    "Embedded PE executable inside OLE/MSI stream",
			Category: "dropper",
			Attack:   "T1027",
			Severity: model.SeverityMedium,
			Weight:   15,
			Evidence: "valid MZ/PE header found in stream " + info,
		})
	}
	return nil
}

func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	n := len(b) / 2
	u := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		v := binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}
