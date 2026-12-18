package deobf

import (
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"strings"
	"unicode/utf16"

	"dissect/internal/model"
)

const (
	maxPayloads   = 10
	maxDecodedLen = 8192
)

var (
	rePSEnc      = regexp.MustCompile(`(?i)-(?:e|ec|enc|encodedcommand)\s+["']?([A-Za-z0-9+/]{16,}={0,2})["']?`)
	reFromBase64 = regexp.MustCompile(`(?i)frombase64string\s*\(\s*["']([A-Za-z0-9+/]{16,}={0,2})["']\s*\)`)
)

// ExtractDecoded finds and decodes PowerShell -EncodedCommand and FromBase64String blobs.
// Never executes decoded content.
func ExtractDecoded(text, source string) []model.DecodedPayload {
	seen := make(map[string]bool)
	var out []model.DecodedPayload

	collect := func(kind string, re *regexp.Regexp) {
		matches := re.FindAllStringSubmatch(text, maxPayloads)
		for _, m := range matches {
			if len(out) >= maxPayloads {
				return
			}
			b64 := strings.TrimSpace(m[1])
			if seen[b64] {
				continue
			}
			seen[b64] = true
			decoded, ok := decodeBlob(b64)
			if !ok {
				continue
			}
			snippet := b64
			if len(snippet) > 64 {
				snippet = snippet[:61] + "..."
			}
			if len(decoded) > maxDecodedLen {
				decoded = decoded[:maxDecodedLen]
			}
			out = append(out, model.DecodedPayload{
				Kind:    kind,
				Source:  source,
				Encoded: snippet,
				Decoded: decoded,
			})
		}
	}

	collect("ps-encoded", rePSEnc)
	collect("from-base64", reFromBase64)
	return out
}

func decodeBlob(b64 string) (string, bool) {
	// Pad base64 if truncated/unpadded
	if rem := len(b64) % 4; rem != 0 {
		b64 += strings.Repeat("=", 4-rem)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) < 4 {
		return "", false
	}

	// PowerShell -EncodedCommand uses UTF-16LE. Check if even length and mostly ASCII low bytes with 0x00 high bytes.
	if len(raw)%2 == 0 && looksUTF16LE(raw) {
		n := len(raw) / 2
		u := make([]uint16, n)
		for i := 0; i < n; i++ {
			u[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
		}
		s := strings.TrimRight(string(utf16.Decode(u)), "\x00")
		if isReadable(s) {
			return s, true
		}
	}

	// Fallback: plain ASCII/UTF-8 text
	s := strings.TrimRight(string(raw), "\x00")
	if isReadable(s) {
		return s, true
	}
	return "", false
}

func looksUTF16LE(raw []byte) bool {
	if len(raw) < 4 || len(raw)%2 != 0 {
		return false
	}
	zeros := 0
	pairs := len(raw) / 2
	for i := 0; i < pairs; i++ {
		if raw[i*2+1] == 0 {
			zeros++
		}
	}
	return float64(zeros)/float64(pairs) >= 0.7
}

func isReadable(s string) bool {
	if len(s) < 4 {
		return false
	}
	printable := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(s)) >= 0.85
}
