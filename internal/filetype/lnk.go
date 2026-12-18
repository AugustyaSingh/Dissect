package filetype

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"

	"dissect/internal/model"
)

var lnkCLSID = []byte{
	0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
}

const (
	lnkHasTargetIDList = 0x0001
	lnkHasLinkInfo     = 0x0002
	lnkHasName         = 0x0004
	lnkHasRelativePath = 0x0008
	lnkHasWorkingDir   = 0x0010
	lnkHasArguments    = 0x0020
	lnkHasIconLocation = 0x0040
	lnkIsUnicode       = 0x0080
)

var lolbins = []string{
	"powershell", "pwsh", "cmd.exe", "mshta", "wscript", "cscript",
	"rundll32", "regsvr32", "certutil", "bitsadmin", "msiexec", "forfiles",
}

var suspLNKArgs = []string{
	"-enc", "-encodedcommand", "-nop", "-w hidden", "-windowstyle hidden",
	"downloadstring", "downloadfile", "invoke-expression", "iex ",
	"frombase64string", "http://", "https://", "javascript:", "vbscript:",
}

func IsLNK(data []byte) bool {
	return len(data) >= 76 &&
		binary.LittleEndian.Uint32(data[0:4]) == 0x4C &&
		bytes.Equal(data[4:20], lnkCLSID)
}

// ParseLNK statically parses a Windows Shell Link (.lnk) file from raw bytes.
func ParseLNK(data []byte, rep *model.Report) error {
	if !IsLNK(data) {
		return fmt.Errorf("not a valid LNK file")
	}

	flags := binary.LittleEndian.Uint32(data[20:24])
	isUnicode := flags&lnkIsUnicode != 0
	pos := 76

	// Skip LinkTargetIDList if present.
	if flags&lnkHasTargetIDList != 0 {
		if pos+2 > len(data) {
			return fmt.Errorf("truncated LNK IDList size")
		}
		idSize := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
		pos += 2 + idSize
		if pos > len(data) {
			pos = len(data)
		}
	}

	var localPath, relPath, workDir, args, iconLoc, desc string

	// Parse LinkInfo for LocalBasePath if present.
	if flags&lnkHasLinkInfo != 0 && pos+4 <= len(data) {
		liSize := int(binary.LittleEndian.Uint32(data[pos : pos+4]))
		if liSize >= 28 && pos+liSize <= len(data) {
			li := data[pos : pos+liSize]
			lbpOff := int(binary.LittleEndian.Uint32(li[16:20]))
			if lbpOff > 0 && lbpOff < len(li) {
				localPath = readANSI(li[lbpOff:])
			}
			pos += liSize
		}
	}

	readStringData := func() string {
		if pos+2 > len(data) {
			return ""
		}
		count := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
		pos += 2
		byteLen := count
		if isUnicode {
			byteLen = count * 2
		}
		if byteLen < 0 || pos+byteLen > len(data) {
			return ""
		}
		raw := data[pos : pos+byteLen]
		pos += byteLen
		if isUnicode {
			return decodeUTF16(raw)
		}
		return string(raw)
	}

	if flags&lnkHasName != 0 {
		desc = readStringData()
	}
	if flags&lnkHasRelativePath != 0 {
		relPath = readStringData()
	}
	if flags&lnkHasWorkingDir != 0 {
		workDir = readStringData()
	}
	if flags&lnkHasArguments != 0 {
		args = readStringData()
	}
	if flags&lnkHasIconLocation != 0 {
		iconLoc = readStringData()
	}

	rep.Format = model.FormatLNK
	rep.Magic = "LNK [4c000000]"
	rep.Header = model.HeaderInfo{
		Format:  model.FormatLNK,
		Subtype: "Windows Shortcut (.lnk)",
	}

	addMeta := func(key, val string) {
		if val == "" {
			return
		}
		rep.Sections = append(rep.Sections, model.Section{
			Name:        key + ": " + val,
			RawSize:     uint64(len(val)),
			Permissions: "LNK",
		})
	}
	addMeta("Target", localPath)
	addMeta("Relative", relPath)
	addMeta("WorkDir", workDir)
	addMeta("Args", args)
	addMeta("Icon", iconLoc)
	addMeta("Desc", desc)
	rep.Header.SectionCount = len(rep.Sections)

	targetLow := strings.ToLower(localPath + " " + relPath)
	argsLow := strings.ToLower(args)
	iconLow := strings.ToLower(iconLoc)

	hitLOL := ""
	for _, lb := range lolbins {
		if strings.Contains(targetLow, lb) {
			hitLOL = lb
			break
		}
	}
	if hitLOL != "" {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "lnk-lolbin-target",
			Title:    "Shortcut executes LOLBin interpreter",
			Category: "execution",
			Attack:   "T1204.002",
			Severity: model.SeverityHigh,
			Weight:   28,
			Evidence: fmt.Sprintf("target references %s (%s)", hitLOL, localPath),
		})
	}

	var argHits []string
	for _, kw := range suspLNKArgs {
		if strings.Contains(argsLow, kw) {
			argHits = append(argHits, strings.TrimSpace(kw))
		}
	}
	if len(argHits) > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "lnk-suspicious-args",
			Title:    "Shortcut has suspicious command-line arguments",
			Category: "execution",
			Attack:   "T1059.001",
			Severity: model.SeverityHigh,
			Weight:   25,
			Evidence: strings.Join(argHits, ", ") + " | " + args,
		})
	}

	if hitLOL != "" && iconLow != "" && (strings.Contains(iconLow, "pdf") || strings.Contains(iconLow, "doc") || strings.Contains(iconLow, "shell32.dll") || strings.Contains(iconLow, "imageres.dll")) {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "lnk-icon-spoof",
			Title:    "Shortcut icon may masquerade a LOLBin execution",
			Category: "masquerading",
			Attack:   "T1036",
			Severity: model.SeverityMedium,
			Weight:   15,
			Evidence: fmt.Sprintf("target uses %s with icon %s", hitLOL, iconLoc),
		})
	}

	return nil
}

func readANSI(b []byte) string {
	end := bytes.IndexByte(b, 0)
	if end < 0 {
		end = len(b)
	}
	if end > 512 {
		end = 512
	}
	return string(b[:end])
}

func decodeUTF16(b []byte) string {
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
