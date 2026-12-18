package strs

import (
	"net"
	"regexp"
	"strings"

	"dissect/internal/model"
)

var (
	reURL        = regexp.MustCompile(`(?i)https?://[a-z0-9.\-:_]+(?:/[^\s"'<>]*)?`)
	reIPv4       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reVersionCtx = regexp.MustCompile(`(?i)(?:version|ver|build|assembly)\s*[=:"']+\s*$`)
	reDomain     = regexp.MustCompile(`(?i)\b[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9\-]{1,61})*\.(?:com|net|org|ru|cn|io|xyz|top|tk|pw|cc|info|biz|onion)\b`)
	reRegKey     = regexp.MustCompile(`(?i)(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|Software\\Microsoft\\Windows\\CurrentVersion\\(?:Run|RunOnce|Policies))`)
	rePath       = regexp.MustCompile(`(?i)(?:(?:^|[\s"'=(])[a-z]:\\[a-z0-9_.\-][a-z0-9_.\-\\ ]{2,}|(?:^|[\s"'=(])(?:/tmp/|/etc/|/var/|/usr/bin/)[a-z0-9_.\-/]+)`)
	reCmd        = regexp.MustCompile(`(?i)(?:powershell(?:\.exe)?\s+-(?:e|enc|encodedcommand|nop|w\s+hidden)|cmd(?:\.exe)?\s+/c|certutil\s+-urlcache|vssadmin\s+delete\s+shadows|schtasks\s+/create|bcdedit\s+/set)`)
	reB64        = regexp.MustCompile(`^[A-Za-z0-9+/]{40,}={0,2}$`)
	reHex        = regexp.MustCompile(`^(?:[0-9a-fA-F]{2}){20,}$`)
	reBTC        = regexp.MustCompile(`\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b`)
	reRansom     = regexp.MustCompile(`(?i)(?:your files have been encrypted|pay (?:the )?ransom|bitcoin wallet|decrypt your files)`)
	reUA         = regexp.MustCompile(`(?i)^Mozilla/\d\.\d\s`)
)

const maxStrings = 20000

// Extract scans data for printable ASCII and UTF-16LE strings of length >= minLen
// and classifies IOCs.
func Extract(data []byte, minLen int, sectionFn func(uint64) string) []model.StringMatch {
	if minLen < 3 {
		minLen = 4
	}
	var out []model.StringMatch

	// ASCII scan
	start := -1
	for i := 0; i <= len(data); i++ {
		isPrint := i < len(data) && data[i] >= 0x20 && data[i] <= 0x7E
		if isPrint {
			if start == -1 {
				start = i
			}
			continue
		}
		if start != -1 && i-start >= minLen {
			val := string(data[start:i])
			if len(val) > 512 {
				val = val[:512]
			}
			sec := ""
			if sectionFn != nil {
				sec = sectionFn(uint64(start))
			}
			out = append(out, model.StringMatch{
				Value:    val,
				Encoding: "ascii",
				Offset:   uint64(start),
				Section:  sec,
				Category: Classify(val),
			})
			if len(out) >= maxStrings {
				return out
			}
		}
		start = -1
	}

	// UTF-16LE scan (ASCII chars followed by 0x00)
	buf := make([]byte, 0, 128)
	uStart := -1
	for i := 0; i+1 < len(data); i += 2 {
		c, z := data[i], data[i+1]
		if z == 0 && c >= 0x20 && c <= 0x7E {
			if uStart == -1 {
				uStart = i
			}
			if len(buf) < 512 {
				buf = append(buf, c)
			}
			continue
		}
		if uStart != -1 && len(buf) >= minLen {
			val := string(buf)
			sec := ""
			if sectionFn != nil {
				sec = sectionFn(uint64(uStart))
			}
			out = append(out, model.StringMatch{
				Value:    val,
				Encoding: "utf16le",
				Offset:   uint64(uStart),
				Section:  sec,
				Category: Classify(val),
			})
			if len(out) >= maxStrings {
				return out
			}
		}
		buf = buf[:0]
		uStart = -1
	}
	if uStart != -1 && len(buf) >= minLen && len(out) < maxStrings {
		val := string(buf)
		sec := ""
		if sectionFn != nil {
			sec = sectionFn(uint64(uStart))
		}
		out = append(out, model.StringMatch{
			Value:    val,
			Encoding: "utf16le",
			Offset:   uint64(uStart),
			Section:  sec,
			Category: Classify(val),
		})
	}

	return out
}

func Classify(s string) string {
	switch {
	case reRansom.MatchString(s):
		return "ransom"
	case reCmd.MatchString(s):
		return "cmd"
	case reURL.MatchString(s):
		return "url"
	case reRegKey.MatchString(s):
		return "regkey"
	case reUA.MatchString(s):
		return "useragent"
	case reBTC.MatchString(s):
		return "crypto"
	case rePath.MatchString(s):
		return "path"
	case reIPv4.MatchString(s):
		loc := reIPv4.FindStringIndex(s)
		if loc != nil {
			m := s[loc[0]:loc[1]]
			prefix := s[:loc[0]]
			// Skip XML/manifest version strings like version="5.1.0.0" or dotted versions.
			if reVersionCtx.MatchString(prefix) {
				return ""
			}
			if loc[0] > 0 && s[loc[0]-1] == '.' || loc[1] < len(s) && s[loc[1]] == '.' {
				return ""
			}
			if net.ParseIP(m) != nil && !strings.HasPrefix(m, "0.") && !strings.HasPrefix(m, "127.") {
				return "ipv4"
			}
		}
	case reDomain.MatchString(s):
		// Skip Go/C type identifiers like "*godebugs.Info" or "pkg.Type".
		if strings.HasPrefix(s, "*") || strings.Contains(s, "godebugs.") {
			return ""
		}
		return "domain"
	case reHex.MatchString(s):
		return "hex"
	case isLikelyBase64(s):
		return "base64"
	}
	return ""
}

func isLikelyBase64(s string) bool {
	if len(s) < 40 || len(s)%4 != 0 || !reB64.MatchString(s) {
		return false
	}
	var hasDigit, hasSym, hasUpper, hasLower bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '+' || c == '/' || c == '=':
			hasSym = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		}
	}
	// Avoid matching long PascalCase or all-alpha symbol names (e.g. RtlRegister...).
	if !hasDigit && !hasSym {
		return false
	}
	return hasUpper && hasLower
}

func FilterIOCs(all []model.StringMatch) []model.StringMatch {
	var out []model.StringMatch
	for _, s := range all {
		if s.Category != "" {
			out = append(out, s)
		}
	}
	return out
}
