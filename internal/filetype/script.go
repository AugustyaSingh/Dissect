package filetype

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"dissect/internal/model"
)

type scriptRule struct {
	id       string
	title    string
	category string
	attack   string
	severity model.Severity
	weight   int
	re       *regexp.Regexp
}

var scriptRules = []scriptRule{
	{"scr-ps-encoded", "Encoded PowerShell command", "evasion", "T1027", model.SeverityHigh, 25,
		regexp.MustCompile(`(?i)(?:-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|\[convert\]::frombase64string)`)},
	{"scr-ps-iex", "PowerShell dynamic code execution (IEX)", "execution", "T1059.001", model.SeverityHigh, 25,
		regexp.MustCompile(`(?i)\b(?:invoke-expression|iex)\b`)},
	{"scr-ps-download", "Download cradle / web request", "network", "T1105", model.SeverityMedium, 20,
		regexp.MustCompile(`(?i)(?:downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer|certutil\s+-urlcache|bitsadmin\s+/transfer)`)},
	{"scr-ps-hidden", "Hidden window execution flag", "evasion", "T1564.003", model.SeverityMedium, 15,
		regexp.MustCompile(`(?i)(?:-w(?:indowstyle)?\s+hidden|showwindow\s*\([^)]*,\s*0)`)},
	{"scr-ps-amsi", "Possible AMSI bypass reference", "evasion", "T1562.001", model.SeverityHigh, 30,
		regexp.MustCompile(`(?i)(?:amsiinitfailed|amsiutils|amsiscanbuffer)`)},
	{"scr-ps-inject", "Memory allocation / native API interop", "injection", "T1055", model.SeverityHigh, 28,
		regexp.MustCompile(`(?i)(?:virtualalloc|createthread|writeprocessmemory|add-type\s+.*dllimport)`)},
	{"scr-com-exec", "Script host / ActiveX execution object", "execution", "T1059.005", model.SeverityMedium, 18,
		regexp.MustCompile(`(?i)(?:wscript\.shell|shell\.application|adodb\.stream|msxml2\.xmlhttp|activexobject|executeglobal)`)},
	{"scr-persist", "Persistence command (Run key / scheduled task)", "persistence", "T1547.001", model.SeverityMedium, 18,
		regexp.MustCompile(`(?i)(?:schtasks\s+/create|reg\s+add\s+.*\\run\b|register-scheduledtask|new-service)`)},
	{"scr-shadow-del", "Shadow copy deletion (ransomware indicator)", "impact", "T1490", model.SeverityHigh, 35,
		regexp.MustCompile(`(?i)(?:vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit\s+/set\s+.*recoveryenabled\s+no)`)},
	{"scr-eval-obf", "Dynamic eval / char-code obfuscation", "evasion", "T1027", model.SeverityMedium, 16,
		regexp.MustCompile(`(?i)(?:string\.fromcharcode|\[char\]\s*\d+\s*\+\s*\[char\]|\beval\s*\()`)},
}

var scriptExts = map[string]string{
	".ps1":  "PowerShell",
	".psm1": "PowerShell Module",
	".psd1": "PowerShell Data",
	".bat":  "Batch Script",
	".cmd":  "Batch Script",
	".vbs":  "VBScript",
	".vbe":  "Encoded VBScript",
	".js":   "JScript / JavaScript",
	".jse":  "Encoded JScript",
	".hta":  "HTML Application (HTA)",
	".wsf":  "Windows Script File",
	".sh":   "Shell Script",
	".py":   "Python Script",
}

func IsScript(name string, data []byte) (string, bool) {
	ext := strings.ToLower(filepath.Ext(name))
	if label, ok := scriptExts[ext]; ok && isMostlyText(data) {
		return label, true
	}
	if len(data) >= 2 && data[0] == '#' && data[1] == '!' && isMostlyText(data) {
		return "Shebang Script", true
	}
	if ext == ".hta" || (bytes.Contains(bytes.ToLower(data[:min(len(data), 1024)]), []byte("<hta:application")) && isMostlyText(data)) {
		return "HTML Application (HTA)", true
	}
	return "", false
}

func isMostlyText(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := data
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	nonText := 0
	for _, b := range sample {
		if b == 0 {
			return false
		}
		if b < 0x09 || (b > 0x0D && b < 0x20) {
			nonText++
		}
	}
	return float64(nonText)/float64(len(sample)) < 0.05
}

// ScanDecodedText re-runs script threat rules against a decoded obfuscated payload
// (such as Base64/UTF-16LE PowerShell -EncodedCommand text).
func ScanDecodedText(text, source string) []model.Finding {
	var out []model.Finding
	for _, r := range scriptRules {
		if m := r.re.FindString(text); m != "" {
			if len(m) > 80 {
				m = m[:77] + "..."
			}
			out = append(out, model.Finding{
				ID:       r.id + "-decoded",
				Title:    r.title + " (in decoded payload)",
				Category: r.category,
				Attack:   r.attack,
				Severity: r.severity,
				Weight:   r.weight,
				Section:  source,
				Evidence: fmt.Sprintf("decoded payload matched %q", m),
			})
		}
	}
	return out
}

// ParseScript statically analyzes a script file without executing it.
func ParseScript(name string, data []byte, label string, rep *model.Report) error {
	text := string(data)
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	maxLineLen := 0
	for _, ln := range lines {
		if len(ln) > maxLineLen {
			maxLineLen = len(ln)
		}
	}
	backticks := strings.Count(text, "`")

	rep.Format = model.FormatScript
	rep.Magic = label
	rep.Header = model.HeaderInfo{
		Format:       model.FormatScript,
		Subtype:      label,
		SectionCount: 3,
	}
	rep.Sections = []model.Section{
		{Name: "Lines", VirtualSize: uint64(len(lines)), Permissions: "TXT"},
		{Name: "MaxLineLen", VirtualSize: uint64(maxLineLen), Permissions: "TXT"},
		{Name: "Backticks", VirtualSize: uint64(backticks), Permissions: "TXT"},
	}

	for _, r := range scriptRules {
		if m := r.re.FindString(text); m != "" {
			if len(m) > 80 {
				m = m[:77] + "..."
			}
			rep.Findings = append(rep.Findings, model.Finding{
				ID:       r.id,
				Title:    r.title,
				Category: r.category,
				Attack:   r.attack,
				Severity: r.severity,
				Weight:   r.weight,
				Evidence: fmt.Sprintf("matched %q", m),
			})
		}
	}

	if maxLineLen > 600 {
		rep.Sections[1].Anomaly = "very long line (possible obfuscation)"
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "scr-long-line",
			Title:    "Script contains very long line (possible obfuscation)",
			Category: "evasion",
			Attack:   "T1027",
			Severity: model.SeverityLow,
			Weight:   10,
			Evidence: fmt.Sprintf("maximum line length is %d characters", maxLineLen),
		})
	}
	if strings.Contains(label, "PowerShell") && backticks >= 25 {
		rep.Sections[2].Anomaly = "backtick obfuscation"
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "scr-ps-backtick-obf",
			Title:    "Heavy PowerShell backtick obfuscation",
			Category: "evasion",
			Attack:   "T1027",
			Severity: model.SeverityMedium,
			Weight:   18,
			Evidence: fmt.Sprintf("%d backtick characters detected", backticks),
		})
	}
	return nil
}
