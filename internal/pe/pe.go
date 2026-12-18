package pe

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"dissect/internal/entropy"
	"dissect/internal/model"
)

const (
	dosMagic      = 0x5A4D     // "MZ" in little-endian
	peSignature   = 0x00004550 // "PE\0\0" in little-endian
	eLfanewOffset = 0x3C

	OptMagicPE32     = 0x010B
	OptMagicPE32Plus = 0x020B

	MachineI386  = 0x014C
	MachineAMD64 = 0x8664
	MachineARM64 = 0xAA64

	// Section characteristics
	scnMemExecute = 0x20000000
	scnMemRead    = 0x40000000
	scnMemWrite   = 0x80000000

	// DLL characteristics
	dllCharDynamicBase = 0x0040
	dllCharNXCompat    = 0x0100

	// Data directory indices
	dirExport    = 0
	dirImport    = 1
	dirResource  = 2
	dirException = 3
	dirSecurity  = 4
	dirBaseReloc = 5
	dirDebug     = 6
	dirTLS       = 9
	dirIAT       = 12

	maxSections = 96
	maxImports  = 4096
	maxExports  = 4096
	maxDLLs     = 256
)

var dataDirNames = []string{
	"EXPORT", "IMPORT", "RESOURCE", "EXCEPTION",
	"SECURITY", "BASERELOC", "DEBUG", "ARCHITECTURE",
	"GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
	"IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED",
}

var standardSections = map[string]bool{
	".text": true, ".data": true, ".rdata": true, ".bss": true,
	".rsrc": true, ".reloc": true, ".idata": true, ".edata": true,
	".pdata": true, ".xdata": true, ".tls": true, ".didat": true,
	".debug": true, ".CRT": true, ".gfids": true, ".giats": true,
	".00cfg": true, ".sxdata": true, "fothk": true,
	".fptable": true, "CPADinfo": true, "_RDATA": true,
}

type FileHeader struct {
	Machine              uint16
	NumberOfSections     uint16
	TimeDateStamp        uint32
	PointerToSymbolTable uint32
	NumberOfSymbols      uint32
	SizeOfOptionalHeader uint16
	Characteristics      uint16
}

type Headers struct {
	PEOffset      uint32
	FileHeader    FileHeader
	OptionalMagic uint16
}

type rawSectionHeader struct {
	Name                 [8]byte
	VirtualSize          uint32
	VirtualAddress       uint32
	SizeOfRawData        uint32
	PointerToRawData     uint32
	PointerToRelocations uint32
	PointerToLinenumbers uint32
	NumberOfRelocations  uint16
	NumberOfLinenumbers  uint16
	Characteristics      uint32
}

type rawDataDir struct {
	VirtualAddress uint32
	Size           uint32
}

type rawImportDescriptor struct {
	OriginalFirstThunk uint32
	TimeDateStamp      uint32
	ForwarderChain     uint32
	Name               uint32
	FirstThunk         uint32
}

type rawExportDirectory struct {
	Characteristics       uint32
	TimeDateStamp         uint32
	MajorVersion          uint16
	MinorVersion          uint16
	Name                  uint32
	Base                  uint32
	NumberOfFunctions     uint32
	NumberOfNames         uint32
	AddressOfFunctions    uint32
	AddressOfNames        uint32
	AddressOfNameOrdinals uint32
}

// ParseHeaders validates DOS/PE signatures and reads the COFF header and optional magic.
func ParseHeaders(r io.ReaderAt) (*Headers, error) {
	var mz uint16
	if err := binary.Read(io.NewSectionReader(r, 0, 2), binary.LittleEndian, &mz); err != nil {
		return nil, fmt.Errorf("read DOS magic: %w", err)
	}
	if mz != dosMagic {
		return nil, fmt.Errorf("invalid DOS magic: 0x%04x", mz)
	}

	var peOffset uint32
	if err := binary.Read(io.NewSectionReader(r, eLfanewOffset, 4), binary.LittleEndian, &peOffset); err != nil {
		return nil, fmt.Errorf("read e_lfanew: %w", err)
	}

	var sig uint32
	if err := binary.Read(io.NewSectionReader(r, int64(peOffset), 4), binary.LittleEndian, &sig); err != nil {
		return nil, fmt.Errorf("read PE signature: %w", err)
	}
	if sig != peSignature {
		return nil, fmt.Errorf("invalid PE signature at 0x%x: 0x%08x", peOffset, sig)
	}

	var fh FileHeader
	if err := binary.Read(io.NewSectionReader(r, int64(peOffset)+4, 20), binary.LittleEndian, &fh); err != nil {
		return nil, fmt.Errorf("read COFF header: %w", err)
	}

	var optMagic uint16
	if err := binary.Read(io.NewSectionReader(r, int64(peOffset)+24, 2), binary.LittleEndian, &optMagic); err != nil {
		return nil, fmt.Errorf("read optional header magic: %w", err)
	}

	return &Headers{
		PEOffset:      peOffset,
		FileHeader:    fh,
		OptionalMagic: optMagic,
	}, nil
}

func (h *Headers) Format() string {
	switch h.OptionalMagic {
	case OptMagicPE32:
		return "PE32"
	case OptMagicPE32Plus:
		return "PE32+"
	default:
		return fmt.Sprintf("unknown (0x%04x)", h.OptionalMagic)
	}
}

func (h *Headers) MachineName() string {
	switch h.FileHeader.Machine {
	case MachineI386:
		return "x86"
	case MachineAMD64:
		return "x64"
	case MachineARM64:
		return "arm64"
	default:
		return fmt.Sprintf("unknown (0x%04x)", h.FileHeader.Machine)
	}
}

func IsPE(data []byte) bool {
	if len(data) < 0x40 {
		return false
	}
	if binary.LittleEndian.Uint16(data[0:2]) != dosMagic {
		return false
	}
	peOff := binary.LittleEndian.Uint32(data[eLfanewOffset : eLfanewOffset+4])
	if uint64(peOff)+4 > uint64(len(data)) {
		return false
	}
	return binary.LittleEndian.Uint32(data[peOff:peOff+4]) == peSignature
}

// Parse fills report fields for a PE file from raw bytes without executing anything.
func Parse(data []byte, rep *model.Report) error {
	if len(data) < 0x40 {
		return fmt.Errorf("file too small for DOS header (%d bytes)", len(data))
	}
	hdr, err := ParseHeaders(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if int64(hdr.PEOffset)+24 > int64(len(data)) {
		return fmt.Errorf("PE header offset 0x%x out of bounds", hdr.PEOffset)
	}
	if hdr.FileHeader.NumberOfSections > maxSections {
		return fmt.Errorf("suspicious section count %d exceeds limit %d", hdr.FileHeader.NumberOfSections, maxSections)
	}

	if hdr.OptionalMagic != OptMagicPE32 && hdr.OptionalMagic != OptMagicPE32Plus {
		return fmt.Errorf("unsupported optional header magic: 0x%04x", hdr.OptionalMagic)
	}

	rep.Format = model.FormatPE
	rep.Magic = "MZ / PE"

	isPE32Plus := hdr.OptionalMagic == OptMagicPE32Plus
	optOff := uint64(hdr.PEOffset) + 24
	optSize := uint64(hdr.FileHeader.SizeOfOptionalHeader)
	if optOff+optSize > uint64(len(data)) {
		return fmt.Errorf("optional header extends past EOF")
	}

	opt := data[optOff : optOff+optSize]
	hi := model.HeaderInfo{
		Format:          model.FormatPE,
		Subtype:         hdr.Format(),
		Machine:         hdr.MachineName(),
		Architecture:    hdr.MachineName(),
		PEOffset:        hdr.PEOffset,
		SectionCount:    int(hdr.FileHeader.NumberOfSections),
		Characteristics: uint32(hdr.FileHeader.Characteristics),
		TimestampRaw:    hdr.FileHeader.TimeDateStamp,
	}
	if hdr.FileHeader.TimeDateStamp > 0 {
		hi.Timestamp = time.Unix(int64(hdr.FileHeader.TimeDateStamp), 0).UTC()
	}

	var numRvaAndSizes uint32
	var ddOff int
	if !isPE32Plus && len(opt) >= 96 {
		hi.EntryPointRVA = uint64(binary.LittleEndian.Uint32(opt[16:20]))
		hi.ImageBase = uint64(binary.LittleEndian.Uint32(opt[28:32]))
		hi.Subsystem = subsystemName(binary.LittleEndian.Uint16(opt[68:70]))
		hi.DLLChars = binary.LittleEndian.Uint16(opt[70:72])
		numRvaAndSizes = binary.LittleEndian.Uint32(opt[92:96])
		ddOff = 96
	} else if isPE32Plus && len(opt) >= 112 {
		hi.EntryPointRVA = uint64(binary.LittleEndian.Uint32(opt[16:20]))
		hi.ImageBase = binary.LittleEndian.Uint64(opt[24:32])
		hi.Subsystem = subsystemName(binary.LittleEndian.Uint16(opt[68:70]))
		hi.DLLChars = binary.LittleEndian.Uint16(opt[70:72])
		numRvaAndSizes = binary.LittleEndian.Uint32(opt[108:112])
		ddOff = 112
	} else if len(opt) >= 20 {
		hi.EntryPointRVA = uint64(binary.LittleEndian.Uint32(opt[16:20]))
	}
	hi.HasASLR = hi.DLLChars&dllCharDynamicBase != 0
	hi.HasDEP = hi.DLLChars&dllCharNXCompat != 0

	// Parse data directories
	if numRvaAndSizes > 16 {
		numRvaAndSizes = 16
	}
	var dirs []rawDataDir
	for i := uint32(0); i < numRvaAndSizes; i++ {
		off := ddOff + int(i)*8
		if off+8 > len(opt) {
			break
		}
		dd := rawDataDir{
			VirtualAddress: binary.LittleEndian.Uint32(opt[off : off+4]),
			Size:           binary.LittleEndian.Uint32(opt[off+4 : off+8]),
		}
		dirs = append(dirs, dd)
		if dd.VirtualAddress != 0 || dd.Size != 0 {
			name := fmt.Sprintf("DIR_%d", i)
			if int(i) < len(dataDirNames) {
				name = dataDirNames[i]
			}
			rep.DataDirs = append(rep.DataDirs, model.DataDir{
				Name: name,
				RVA:  dd.VirtualAddress,
				Size: dd.Size,
			})
		}
	}

	// Note: SECURITY directory VirtualAddress is a FILE OFFSET, not an RVA.
	// Presence alone does NOT prove a valid signature, so IsSigned stays false
	// until real Authenticode cryptographic verification is implemented.
	if len(dirs) > dirSecurity && dirs[dirSecurity].VirtualAddress != 0 && dirs[dirSecurity].Size > 0 {
		secOff := uint64(dirs[dirSecurity].VirtualAddress)
		secSize := uint64(dirs[dirSecurity].Size)
		if secOff <= uint64(len(data)) && secSize <= uint64(len(data))-secOff {
			hi.HasSecurityDir = true
			hi.SignerSubject, hi.SignerIssuer, hi.SignerNotAfter = extractSignerMetadata(data, secOff, secSize)
		} else {
			rep.Findings = append(rep.Findings, model.Finding{
				ID:       "pe-security-dir-oob",
				Title:    "Malformed security directory",
				Category: "structure",
				Severity: model.SeverityMedium,
				Weight:   12,
				Offset:   fmt.Sprintf("0x%x", secOff),
				Evidence: fmt.Sprintf("security directory offset 0x%x size 0x%x exceeds EOF", secOff, secSize),
			})
		}
	}

	// Load optional COFF string table for long section names ("/<offset>"),
	// used by Go/MinGW/GCC binaries when section names exceed 8 bytes.
	var coffStrTab []byte
	if hdr.FileHeader.PointerToSymbolTable != 0 {
		dataLen := uint64(len(data))
		symEnd := uint64(hdr.FileHeader.PointerToSymbolTable) + uint64(hdr.FileHeader.NumberOfSymbols)*18
		if symEnd <= dataLen && 4 <= dataLen-symEnd {
			strTabSize := uint64(binary.LittleEndian.Uint32(data[symEnd : symEnd+4]))
			if strTabSize >= 4 && strTabSize <= dataLen-symEnd {
				coffStrTab = data[symEnd : symEnd+strTabSize]
			}
		}
	}

	// Parse section table
	secTableOff := optOff + optSize
	var lastRawEnd uint64
	for i := 0; i < int(hdr.FileHeader.NumberOfSections); i++ {
		off := secTableOff + uint64(i)*40
		if off+40 > uint64(len(data)) {
			rep.Errors = append(rep.Errors, fmt.Sprintf("section header %d truncated", i))
			break
		}
		var raw rawSectionHeader
		if err := binary.Read(bytes.NewReader(data[off:off+40]), binary.LittleEndian, &raw); err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("read section %d: %v", i, err))
			break
		}

		name := strings.TrimRight(string(raw.Name[:]), "\x00")
		if strings.HasPrefix(name, "/") && len(coffStrTab) > 4 {
			if idx, err := strconv.Atoi(name[1:]); err == nil && idx >= 4 && idx < len(coffStrTab) {
				if resolved, ok := readCString(coffStrTab, uint64(idx)); ok {
					name = resolved
				}
			}
		}
		rFlag := raw.Characteristics&scnMemRead != 0
		wFlag := raw.Characteristics&scnMemWrite != 0
		xFlag := raw.Characteristics&scnMemExecute != 0
		perms := permString(rFlag, wFlag, xFlag)

		sec := model.Section{
			Name:           name,
			VirtualAddress: uint64(raw.VirtualAddress),
			VirtualSize:    uint64(raw.VirtualSize),
			RawOffset:      uint64(raw.PointerToRawData),
			RawSize:        uint64(raw.SizeOfRawData),
			Flags:          raw.Characteristics,
			Permissions:    perms,
			Readable:       rFlag,
			Writable:       wFlag,
			Executable:     xFlag,
		}

		if sec.RawSize > 0 {
			end := sec.RawOffset + sec.RawSize
			if end > uint64(len(data)) {
				sec.Anomaly = "extends past EOF"
				if sec.RawOffset < uint64(len(data)) {
					chunk := data[sec.RawOffset:]
					sec.Entropy = entropy.Shannon(chunk)
					peak := entropy.MaxWindow(chunk, 1024, 512)
					sec.MaxWinEntropy = peak.Entropy
					sec.MaxWinOffset = sec.RawOffset + peak.Offset
				}
			} else {
				chunk := data[sec.RawOffset:end]
				sec.Entropy = entropy.Shannon(chunk)
				peak := entropy.MaxWindow(chunk, 1024, 512)
				sec.MaxWinEntropy = peak.Entropy
				sec.MaxWinOffset = sec.RawOffset + peak.Offset
				sum := sha256.Sum256(chunk)
				sec.SHA256 = hex.EncodeToString(sum[:])
				if end > lastRawEnd {
					lastRawEnd = end
				}
			}
		}

		// Entry point section check
		span := sec.VirtualSize
		if sec.RawSize > span {
			span = sec.RawSize
		}
		if hi.EntryPointRVA != 0 && hi.EntryPointRVA >= sec.VirtualAddress && hi.EntryPointRVA < sec.VirtualAddress+span {
			sec.ContainsEntry = true
			hi.EntryPointSec = sec.Name
			if epOff, ok := rvaToOffset(hi.EntryPointRVA, []model.Section{sec}); ok {
				hi.EntryPointOffset = epOff
			}
		}

		rep.Sections = append(rep.Sections, sec)
	}

	// Overlay detection
	if lastRawEnd > 0 && lastRawEnd < uint64(len(data)) {
		hi.OverlayOffset = lastRawEnd
		hi.OverlaySize = uint64(len(data)) - lastRawEnd
	}

	// Parse imports
	if len(dirs) > dirImport && dirs[dirImport].VirtualAddress != 0 {
		imports, err := parseImports(data, dirs[dirImport].VirtualAddress, rep.Sections, isPE32Plus)
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("imports: %v", err))
		} else {
			rep.Imports = imports
		}
	}

	// Parse exports
	if len(dirs) > dirExport && dirs[dirExport].VirtualAddress != 0 {
		exports, err := parseExports(data, dirs[dirExport].VirtualAddress, rep.Sections)
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("exports: %v", err))
		} else {
			rep.Exports = exports
		}
	}

	// Parse TLS callbacks count
	if len(dirs) > dirTLS && dirs[dirTLS].VirtualAddress != 0 {
		hi.HasTLS = true
		hi.TLSCallbacks = countTLSCallbacks(data, dirs[dirTLS].VirtualAddress, rep.Sections, hi.ImageBase, isPE32Plus)
	}

	rep.Header = hi
	analyzeAnomalies(data, rep)
	return nil
}

func rvaToOffset(rva uint64, sections []model.Section) (uint64, bool) {
	for _, s := range sections {
		span := s.VirtualSize
		if s.RawSize > span {
			span = s.RawSize
		}
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+span {
			delta := rva - s.VirtualAddress
			if s.RawSize == 0 || delta >= s.RawSize {
				return 0, false
			}
			return s.RawOffset + delta, true
		}
	}
	return 0, false
}

func readCString(data []byte, off uint64) (string, bool) {
	if off >= uint64(len(data)) {
		return "", false
	}
	end := off
	limit := off + 512
	if limit > uint64(len(data)) {
		limit = uint64(len(data))
	}
	for end < limit && data[end] != 0 {
		if data[end] < 0x20 || data[end] > 0x7E {
			return "", false
		}
		end++
	}
	if end == off {
		return "", false
	}
	return string(data[off:end]), true
}

func parseImports(data []byte, importRVA uint32, sections []model.Section, isPE32Plus bool) ([]model.Import, error) {
	descOff, ok := rvaToOffset(uint64(importRVA), sections)
	if !ok {
		return nil, fmt.Errorf("import directory RVA 0x%x unmapped", importRVA)
	}

	var out []model.Import
	for i := 0; i < maxDLLs; i++ {
		off := descOff + uint64(i)*20
		if off+20 > uint64(len(data)) {
			break
		}
		var desc rawImportDescriptor
		if err := binary.Read(bytes.NewReader(data[off:off+20]), binary.LittleEndian, &desc); err != nil {
			break
		}
		if desc.OriginalFirstThunk == 0 && desc.Name == 0 && desc.FirstThunk == 0 {
			break
		}

		nameOff, ok := rvaToOffset(uint64(desc.Name), sections)
		if !ok {
			continue
		}
		libName, ok := readCString(data, nameOff)
		if !ok {
			continue
		}

		thunkRVA := desc.OriginalFirstThunk
		if thunkRVA == 0 {
			thunkRVA = desc.FirstThunk
		}
		thunkOff, ok := rvaToOffset(uint64(thunkRVA), sections)
		if !ok {
			continue
		}

		entrySize := uint64(4)
		ordFlag := uint64(0x80000000)
		if isPE32Plus {
			entrySize = 8
			ordFlag = 0x8000000000000000
		}

		for j := 0; j < maxImports; j++ {
			tOff := thunkOff + uint64(j)*entrySize
			if tOff+entrySize > uint64(len(data)) {
				break
			}
			var val uint64
			if isPE32Plus {
				val = binary.LittleEndian.Uint64(data[tOff : tOff+8])
			} else {
				val = uint64(binary.LittleEndian.Uint32(data[tOff : tOff+4]))
			}
			if val == 0 {
				break
			}

			iatRVA := uint64(desc.FirstThunk) + uint64(j)*entrySize
			if val&ordFlag != 0 {
				ord := uint16(val & 0xFFFF)
				out = append(out, model.Import{
					Library: libName,
					Name:    fmt.Sprintf("#%d", ord),
					Ordinal: ord,
					ByOrd:   true,
					IAT_RVA: iatRVA,
				})
			} else {
				if isPE32Plus && val&^uint64(0xFFFFFFFF) != 0 {
					// Malformed PE32+ name-import RVA with non-zero upper bits.
					continue
				}
				hintRVA := val & 0x7FFFFFFF
				hOff, ok := rvaToOffset(hintRVA, sections)
				if !ok || hOff+2 >= uint64(len(data)) {
					continue
				}
				hint := binary.LittleEndian.Uint16(data[hOff : hOff+2])
				fnName, ok := readCString(data, hOff+2)
				if !ok {
					continue
				}
				out = append(out, model.Import{
					Library: libName,
					Name:    fnName,
					Hint:    hint,
					IAT_RVA: iatRVA,
				})
			}
			if len(out) >= maxImports {
				return out, nil
			}
		}
	}
	return out, nil
}

func parseExports(data []byte, exportRVA uint32, sections []model.Section) ([]model.Export, error) {
	expOff, ok := rvaToOffset(uint64(exportRVA), sections)
	if !ok || expOff+40 > uint64(len(data)) {
		return nil, fmt.Errorf("export directory RVA 0x%x unmapped", exportRVA)
	}
	var dir rawExportDirectory
	if err := binary.Read(bytes.NewReader(data[expOff:expOff+40]), binary.LittleEndian, &dir); err != nil {
		return nil, err
	}

	namesOff, ok := rvaToOffset(uint64(dir.AddressOfNames), sections)
	if !ok {
		return nil, nil
	}
	ordsOff, ok := rvaToOffset(uint64(dir.AddressOfNameOrdinals), sections)
	if !ok {
		return nil, nil
	}
	funcsOff, ok := rvaToOffset(uint64(dir.AddressOfFunctions), sections)
	if !ok {
		return nil, nil
	}

	count := int(dir.NumberOfNames)
	if count > maxExports {
		count = maxExports
	}
	var out []model.Export
	for i := 0; i < count; i++ {
		nPtrOff := namesOff + uint64(i)*4
		oPtrOff := ordsOff + uint64(i)*2
		if nPtrOff+4 > uint64(len(data)) || oPtrOff+2 > uint64(len(data)) {
			break
		}
		nameRVA := binary.LittleEndian.Uint32(data[nPtrOff : nPtrOff+4])
		ordIdx := binary.LittleEndian.Uint16(data[oPtrOff : oPtrOff+2])
		fPtrOff := funcsOff + uint64(ordIdx)*4
		if fPtrOff+4 > uint64(len(data)) {
			continue
		}
		fnRVA := binary.LittleEndian.Uint32(data[fPtrOff : fPtrOff+4])
		nOff, ok := rvaToOffset(uint64(nameRVA), sections)
		if !ok {
			continue
		}
		name, ok := readCString(data, nOff)
		if !ok {
			continue
		}
		out = append(out, model.Export{
			Name:    name,
			Ordinal: dir.Base + uint32(ordIdx),
			RVA:     uint64(fnRVA),
		})
	}
	return out, nil
}

func countTLSCallbacks(data []byte, tlsRVA uint32, sections []model.Section, imageBase uint64, isPE32Plus bool) int {
	off, ok := rvaToOffset(uint64(tlsRVA), sections)
	if !ok {
		return 0
	}
	var cbVA uint64
	if isPE32Plus {
		if off+32 > uint64(len(data)) {
			return 0
		}
		cbVA = binary.LittleEndian.Uint64(data[off+24 : off+32])
	} else {
		if off+16 > uint64(len(data)) {
			return 0
		}
		cbVA = uint64(binary.LittleEndian.Uint32(data[off+12 : off+16]))
	}
	if cbVA == 0 || cbVA < imageBase {
		return 0
	}
	cbRVA := cbVA - imageBase
	cbOff, ok := rvaToOffset(cbRVA, sections)
	if !ok {
		return 0
	}
	step := uint64(4)
	if isPE32Plus {
		step = 8
	}
	count := 0
	for i := 0; i < 64; i++ {
		p := cbOff + uint64(i)*step
		if p+step > uint64(len(data)) {
			break
		}
		var ptr uint64
		if isPE32Plus {
			ptr = binary.LittleEndian.Uint64(data[p : p+8])
		} else {
			ptr = uint64(binary.LittleEndian.Uint32(data[p : p+4]))
		}
		if ptr == 0 {
			break
		}
		count++
	}
	return count
}

func analyzeAnomalies(data []byte, rep *model.Report) {
	now := time.Now().UTC()
	if rep.Header.TimestampRaw == 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pe-timestamp-zero",
			Title:    "Zeroed compile timestamp",
			Category: "structure",
			Severity: model.SeverityLow,
			Weight:   5,
			Offset:   fmt.Sprintf("0x%x", rep.Header.PEOffset+8),
			Evidence: "TimeDateStamp is 0 (1970-01-01)",
		})
	} else if rep.Header.Timestamp.After(now.Add(24 * time.Hour)) {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pe-timestamp-future",
			Title:    "Future compile timestamp",
			Category: "structure",
			Severity: model.SeverityLow,
			Weight:   8,
			Offset:   fmt.Sprintf("0x%x", rep.Header.PEOffset+8),
			Evidence: fmt.Sprintf("TimeDateStamp is %s", rep.Header.Timestamp.Format(time.RFC3339)),
		})
	}

	if rep.Header.TLSCallbacks > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pe-tls-callback",
			Title:    "TLS callbacks present",
			Category: "structure",
			Attack:   "T1055",
			Severity: model.SeverityMedium,
			Weight:   12,
			Evidence: fmt.Sprintf("%d TLS callback(s) execute before entry point", rep.Header.TLSCallbacks),
		})
	}

	if rep.Header.OverlaySize > 1024 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pe-overlay",
			Title:    "Overlay data appended after last section",
			Category: "structure",
			Severity: model.SeverityLow,
			Weight:   8,
			Offset:   fmt.Sprintf("0x%x", rep.Header.OverlayOffset),
			Evidence: fmt.Sprintf("%d bytes appended after last section", rep.Header.OverlaySize),
		})
	}

	if len(rep.Imports) > 0 && len(rep.Imports) <= 10 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pe-tiny-imports",
			Title:    "Suspiciously small import table",
			Category: "imports",
			Attack:   "T1027",
			Severity: model.SeverityMedium,
			Weight:   18,
			Evidence: fmt.Sprintf("only %d imported function(s) (common in packed or dynamically resolved binaries)", len(rep.Imports)),
		})
	}

	for i := range rep.Sections {
		sec := &rep.Sections[i]
		var notes []string

		if sec.Writable && sec.Executable {
			notes = append(notes, "writable+executable")
			rep.Findings = append(rep.Findings, model.Finding{
				ID:       "pe-section-rwx",
				Title:    "Writable and executable section",
				Category: "structure",
				Attack:   "T1027",
				Severity: model.SeverityHigh,
				Weight:   20,
				Offset:   fmt.Sprintf("0x%x", sec.RawOffset),
				Section:  sec.Name,
				Evidence: fmt.Sprintf("section %s has %s permissions", sec.Name, sec.Permissions),
			})
		}

		isDebugSec := strings.HasPrefix(sec.Name, ".debug_") || strings.HasPrefix(sec.Name, ".zdebug_")
		if sec.Entropy >= 7.2 && sec.RawSize >= 512 && !isDebugSec {
			notes = append(notes, "high entropy")
			rep.Findings = append(rep.Findings, model.Finding{
				ID:       "pe-section-high-entropy",
				Title:    "High entropy section",
				Category: "entropy",
				Attack:   "T1027.002",
				Severity: model.SeverityMedium,
				Weight:   15,
				Offset:   fmt.Sprintf("0x%x", sec.RawOffset),
				Section:  sec.Name,
				Evidence: fmt.Sprintf("section %s entropy is %.2f bits/byte (packed or encrypted)", sec.Name, sec.Entropy),
			})
		}

		// Executable sections or extreme skew (virtual > 8x raw) signal runtime unpacking;
		// compilers like Go legitimately place BSS tail space inside non-exec .data.
		if sec.RawSize > 0 && sec.VirtualSize > 4096 &&
			((sec.Executable && sec.VirtualSize > sec.RawSize*3) || sec.VirtualSize > sec.RawSize*8) {
			notes = append(notes, "virtual>>raw")
			rep.Findings = append(rep.Findings, model.Finding{
				ID:       "pe-section-vsize-skew",
				Title:    "Section virtual size much larger than raw size",
				Category: "structure",
				Attack:   "T1027.002",
				Severity: model.SeverityMedium,
				Weight:   10,
				Offset:   fmt.Sprintf("0x%x", sec.RawOffset),
				Section:  sec.Name,
				Evidence: fmt.Sprintf("section %s virtual=0x%x raw=0x%x", sec.Name, sec.VirtualSize, sec.RawSize),
			})
		}

		if sec.Name == "" || (!standardSections[sec.Name] && !strings.HasPrefix(sec.Name, ".")) {
			notes = append(notes, "non-standard name")
		}

		if sec.ContainsEntry {
			if sec.Name != ".text" && sec.Name != "CODE" {
				notes = append(notes, "EP outside .text")
				rep.Findings = append(rep.Findings, model.Finding{
					ID:       "pe-ep-unusual-section",
					Title:    "Entry point outside .text section",
					Category: "structure",
					Severity: model.SeverityMedium,
					Weight:   15,
					Offset:   fmt.Sprintf("0x%x", rep.Header.EntryPointOffset),
					Section:  sec.Name,
					Evidence: fmt.Sprintf("entry point RVA 0x%x lands in %s", rep.Header.EntryPointRVA, sec.Name),
				})
			}
			if i == len(rep.Sections)-1 && len(rep.Sections) > 1 {
				notes = append(notes, "EP in last section")
				rep.Findings = append(rep.Findings, model.Finding{
					ID:       "pe-ep-last-section",
					Title:    "Entry point in last section",
					Category: "structure",
					Severity: model.SeverityMedium,
					Weight:   12,
					Offset:   fmt.Sprintf("0x%x", rep.Header.EntryPointOffset),
					Section:  sec.Name,
					Evidence: fmt.Sprintf("entry point RVA 0x%x lands in final section %s", rep.Header.EntryPointRVA, sec.Name),
				})
			}
		}

		if sec.Anomaly != "" {
			notes = append([]string{sec.Anomaly}, notes...)
		}
		sec.Anomaly = strings.Join(notes, ", ")
	}

	// Check overlapping raw section ranges
	for i := 0; i < len(rep.Sections); i++ {
		a := rep.Sections[i]
		if a.RawSize == 0 {
			continue
		}
		aEnd := a.RawOffset + a.RawSize
		for j := i + 1; j < len(rep.Sections); j++ {
			b := rep.Sections[j]
			if b.RawSize == 0 {
				continue
			}
			bEnd := b.RawOffset + b.RawSize
			if a.RawOffset < bEnd && b.RawOffset < aEnd {
				rep.Findings = append(rep.Findings, model.Finding{
					ID:       "pe-section-overlap",
					Title:    "Overlapping sections on disk",
					Category: "structure",
					Severity: model.SeverityMedium,
					Weight:   15,
					Section:  a.Name + "," + b.Name,
					Evidence: fmt.Sprintf("sections %s and %s share raw byte ranges", a.Name, b.Name),
				})
			}
		}
	}
	_ = data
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

func subsystemName(sub uint16) string {
	switch sub {
	case 1:
		return "NATIVE"
	case 2:
		return "GUI"
	case 3:
		return "CONSOLE"
	case 9:
		return "CE_GUI"
	case 10:
		return "EFI_APP"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", sub)
	}
}
