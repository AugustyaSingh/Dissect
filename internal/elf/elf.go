package elf

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"dissect/internal/entropy"
	"dissect/internal/model"
)

const (
	elfClass32 = 1
	elfClass64 = 2
	elfDataLE  = 1
	elfDataBE  = 2

	shfWrite     = 0x1
	shfAlloc     = 0x2
	shfExecInstr = 0x4

	shtSymTab     = 2
	shtStrTab     = 3
	shtNoBits     = 8
	shtDynSym     = 11
	shfCompressed = 0x800

	maxSections = 256
	maxSymbols  = 4096
)

func IsELF(data []byte) bool {
	return len(data) >= 4 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F'
}

// Parse fills report fields for an ELF32/ELF64 binary from raw bytes.
func Parse(data []byte, rep *model.Report) error {
	if !IsELF(data) {
		return fmt.Errorf("not an ELF file")
	}
	if len(data) < 52 {
		return fmt.Errorf("ELF file too small (%d bytes)", len(data))
	}

	class := data[4]
	endianByte := data[5]
	var bo binary.ByteOrder
	switch endianByte {
	case elfDataLE:
		bo = binary.LittleEndian
	case elfDataBE:
		bo = binary.BigEndian
	default:
		return fmt.Errorf("unsupported ELF endianness: %d", endianByte)
	}

	var (
		eMachine   uint16
		eEntry     uint64
		eShOff     uint64
		eShEntSize uint16
		eShNum     uint16
		eShStrNdx  uint16
		subtype    string
	)

	switch class {
	case elfClass32:
		subtype = "ELF32"
		eMachine = bo.Uint16(data[18:20])
		eEntry = uint64(bo.Uint32(data[24:28]))
		eShOff = uint64(bo.Uint32(data[32:36]))
		eShEntSize = bo.Uint16(data[46:48])
		eShNum = bo.Uint16(data[48:50])
		eShStrNdx = bo.Uint16(data[50:52])
	case elfClass64:
		if len(data) < 64 {
			return fmt.Errorf("ELF64 header truncated (%d bytes)", len(data))
		}
		subtype = "ELF64"
		eMachine = bo.Uint16(data[18:20])
		eEntry = bo.Uint64(data[24:32])
		eShOff = bo.Uint64(data[40:48])
		eShEntSize = bo.Uint16(data[58:60])
		eShNum = bo.Uint16(data[60:62])
		eShStrNdx = bo.Uint16(data[62:64])
	default:
		return fmt.Errorf("unsupported ELF class: %d", class)
	}

	rep.Format = model.FormatELF
	rep.Magic = "\\x7fELF"
	hi := model.HeaderInfo{
		Format:        model.FormatELF,
		Subtype:       subtype,
		Machine:       machineName(eMachine),
		Architecture:  machineName(eMachine),
		EntryPointRVA: eEntry,
		SectionCount:  int(eShNum),
	}

	if int(eShNum) > maxSections {
		rep.Errors = append(rep.Errors, fmt.Sprintf("section count %d capped to %d", eShNum, maxSections))
		eShNum = maxSections
	}

	// Read raw section table
	type secRaw struct {
		nameIdx uint32
		shType  uint32
		flags   uint64
		addr    uint64
		off     uint64
		size    uint64
		link    uint32
		entSize uint64
	}
	var raws []secRaw
	// Overflow-safe bounds checks for ELF section headers and tables.
	dataLen := uint64(len(data))
	minEntSize := uint16(40)
	if class == elfClass64 {
		minEntSize = 64
	}
	if eShOff > 0 && eShNum > 0 && eShEntSize >= minEntSize && eShOff < dataLen {
		for i := uint16(0); i < eShNum; i++ {
			rel := uint64(i) * uint64(eShEntSize)
			if rel > dataLen-eShOff {
				break
			}
			off := eShOff + rel
			if uint64(minEntSize) > dataLen-off {
				break
			}
			if class == elfClass32 {
				raws = append(raws, secRaw{
					nameIdx: bo.Uint32(data[off : off+4]),
					shType:  bo.Uint32(data[off+4 : off+8]),
					flags:   uint64(bo.Uint32(data[off+8 : off+12])),
					addr:    uint64(bo.Uint32(data[off+12 : off+16])),
					off:     uint64(bo.Uint32(data[off+16 : off+20])),
					size:    uint64(bo.Uint32(data[off+20 : off+24])),
					link:    bo.Uint32(data[off+24 : off+28]),
					entSize: uint64(bo.Uint32(data[off+36 : off+40])),
				})
			} else {
				raws = append(raws, secRaw{
					nameIdx: bo.Uint32(data[off : off+4]),
					shType:  bo.Uint32(data[off+4 : off+8]),
					flags:   bo.Uint64(data[off+8 : off+16]),
					addr:    bo.Uint64(data[off+16 : off+24]),
					off:     bo.Uint64(data[off+24 : off+32]),
					size:    bo.Uint64(data[off+32 : off+40]),
					link:    bo.Uint32(data[off+40 : off+44]),
					entSize: bo.Uint64(data[off+56 : off+64]),
				})
			}
		}
	}

	var shStrTab []byte
	if int(eShStrNdx) < len(raws) {
		st := raws[eShStrNdx]
		if st.off <= dataLen && st.size <= dataLen-st.off {
			shStrTab = data[st.off : st.off+st.size]
		}
	}

	for _, sr := range raws {
		name := readStrTab(shStrTab, sr.nameIdx)
		rFlag := sr.flags&shfAlloc != 0
		wFlag := sr.flags&shfWrite != 0
		xFlag := sr.flags&shfExecInstr != 0
		sec := model.Section{
			Name:           name,
			VirtualAddress: sr.addr,
			VirtualSize:    sr.size,
			RawOffset:      sr.off,
			RawSize:        sr.size,
			Flags:          uint32(sr.flags),
			Permissions:    permString(rFlag, wFlag, xFlag),
			Readable:       rFlag,
			Writable:       wFlag,
			Executable:     xFlag,
		}
		// SHT_NOBITS sections (.bss, .noptrbss, .tbss) occupy zero bytes on disk;
		// their sh_offset points at the next section's bytes and must never be hashed/measured.
		isCompressedOrDebug := sr.flags&shfCompressed != 0 ||
			strings.HasPrefix(name, ".debug_") ||
			strings.HasPrefix(name, ".zdebug_")
		if sr.shType == shtNoBits {
			sec.RawSize = 0
		} else if sr.size > 0 && sr.off < dataLen {
			end := dataLen
			if sr.size <= dataLen-sr.off {
				end = sr.off + sr.size
			} else {
				sec.Anomaly = "extends past EOF"
			}
			chunk := data[sr.off:end]
			sec.Entropy = entropy.Shannon(chunk)
			peak := entropy.MaxWindow(chunk, 1024, 512)
			sec.MaxWinEntropy = peak.Entropy
			sec.MaxWinOffset = sr.off + peak.Offset
			sum := sha256.Sum256(chunk)
			sec.SHA256 = hex.EncodeToString(sum[:])
		}
		if eEntry != 0 && sr.addr != 0 && eEntry >= sr.addr && eEntry < sr.addr+sr.size {
			sec.ContainsEntry = true
			hi.EntryPointSec = name
			hi.EntryPointOffset = sr.off + (eEntry - sr.addr)
		}
		if wFlag && xFlag {
			sec.Anomaly = joinNote(sec.Anomaly, "writable+executable")
			rep.Findings = append(rep.Findings, model.Finding{
				ID:       "elf-section-rwx",
				Title:    "Writable and executable ELF section",
				Category: "structure",
				Attack:   "T1027",
				Severity: model.SeverityHigh,
				Weight:   20,
				Offset:   fmt.Sprintf("0x%x", sr.off),
				Section:  name,
				Evidence: fmt.Sprintf("section %s has %s flags", name, sec.Permissions),
			})
		}
		if sec.Entropy >= 7.2 && sec.RawSize >= 512 && !isCompressedOrDebug {
			sec.Anomaly = joinNote(sec.Anomaly, "high entropy")
			rep.Findings = append(rep.Findings, model.Finding{
				ID:       "elf-section-high-entropy",
				Title:    "High entropy ELF section",
				Category: "entropy",
				Attack:   "T1027.002",
				Severity: model.SeverityMedium,
				Weight:   15,
				Offset:   fmt.Sprintf("0x%x", sr.off),
				Section:  name,
				Evidence: fmt.Sprintf("section %s entropy is %.2f bits/byte", name, sec.Entropy),
			})
		}
		rep.Sections = append(rep.Sections, sec)
	}

	// Dynamic symbols mapped into Imports/Exports
	for _, sr := range raws {
		if sr.shType != shtDynSym && sr.shType != shtSymTab {
			continue
		}
		if int(sr.link) >= len(raws) || sr.entSize == 0 {
			continue
		}
		strSec := raws[sr.link]
		if sr.off > dataLen || sr.size > dataLen-sr.off {
			continue
		}
		if strSec.off > dataLen || strSec.size > dataLen-strSec.off {
			continue
		}
		strTab := data[strSec.off : strSec.off+strSec.size]
		count := sr.size / sr.entSize
		if count > maxSymbols {
			count = maxSymbols
		}
		for i := uint64(0); i < count; i++ {
			off := sr.off + i*sr.entSize
			if sr.entSize > dataLen-off {
				break
			}
			var stName uint32
			var stShndx uint16
			var stValue uint64
			if class == elfClass32 {
				if sr.entSize < 16 {
					break
				}
				stName = bo.Uint32(data[off : off+4])
				stValue = uint64(bo.Uint32(data[off+4 : off+8]))
				stShndx = bo.Uint16(data[off+14 : off+16])
			} else {
				if sr.entSize < 24 {
					break
				}
				stName = bo.Uint32(data[off : off+4])
				stShndx = bo.Uint16(data[off+6 : off+8])
				stValue = bo.Uint64(data[off+8 : off+16])
			}
			symName := readStrTab(strTab, stName)
			if symName == "" {
				continue
			}
			if sr.shType == shtDynSym && stShndx == 0 {
				rep.Imports = append(rep.Imports, model.Import{Library: "dynsym", Name: symName})
			} else if sr.shType == shtDynSym {
				rep.Exports = append(rep.Exports, model.Export{Name: symName, RVA: stValue})
			}
		}
	}

	rep.Header = hi
	return nil
}

func readStrTab(tab []byte, idx uint32) string {
	if int(idx) >= len(tab) {
		return ""
	}
	end := int(idx)
	for end < len(tab) && tab[end] != 0 && end-int(idx) < 256 {
		end++
	}
	return string(tab[idx:end])
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + ", " + b
}

func permString(r, w, x bool) string {
	b := []byte{'-', '-', '-'}
	if r {
		b[0] = 'R'
	}
	if w {
		b[1] = 'W'
	}
	if x {
		b[2] = 'X'
	}
	return string(b)
}

func machineName(m uint16) string {
	switch m {
	case 3:
		return "x86"
	case 40:
		return "arm"
	case 62:
		return "x64"
	case 183:
		return "arm64"
	default:
		return fmt.Sprintf("unknown (0x%04x)", m)
	}
}
