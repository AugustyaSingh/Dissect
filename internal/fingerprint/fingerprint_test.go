package fingerprint

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"dissect/internal/model"
)

func TestImphashNormalization(t *testing.T) {
	imports := []model.Import{
		{Library: "KERNEL32.DLL", Name: "CreateFileW"},
		{Library: "WS2_32.sys", Name: "#115", ByOrd: true, Ordinal: 115},
		{Library: "OLEAUT32.OCX", Name: "VariantInit"},
	}
	wantRaw := "kernel32.createfilew,ws2_32.ord115,oleaut32.variantinit"
	sum := md5.Sum([]byte(wantRaw))
	want := hex.EncodeToString(sum[:])

	got := Imphash(imports)
	if got != want {
		t.Fatalf("Imphash got %s, want %s", got, want)
	}
	if Imphash(nil) != "" {
		t.Error("expected empty imphash for nil imports")
	}
}

func TestRichHeaderHash(t *testing.T) {
	buf := make([]byte, 0x120)
	binary.LittleEndian.PutUint32(buf[0x3C:0x40], 0x100) // peOff
	key := uint32(0x12345678)
	// Write XOR-encoded "DanS" + 4-byte entry + "Rich" + key at 0x80
	plain := []byte{'D', 'a', 'n', 'S', 0x01, 0x02, 0x03, 0x04}
	for i := 0; i < len(plain); i += 4 {
		v := binary.LittleEndian.Uint32(plain[i:i+4]) ^ key
		binary.LittleEndian.PutUint32(buf[0x80+i:0x80+i+4], v)
	}
	copy(buf[0x88:0x8C], "Rich")
	binary.LittleEndian.PutUint32(buf[0x8C:0x90], key)

	sum := md5.Sum(plain)
	want := hex.EncodeToString(sum[:])
	got := RichHeaderHash(buf)
	if got != want {
		t.Fatalf("RichHeaderHash got %s, want %s", got, want)
	}
}
