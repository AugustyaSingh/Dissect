package archive

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"dissect/internal/model"
)

func TestParseZIPDetections(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	add := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	add("word/vbaProject.bin", "macro bytes")
	add("word/_rels/settings.xml.rels", `<Relationship Target="http://185.10.20.30/tpl.dotm" TargetMode="External"/>`)
	add("invoice.pdf.exe", "MZfake")
	add("../escape.txt", "zip slip")
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	rep := &model.Report{}
	if err := ParseZIP(buf.Bytes(), rep); err != nil {
		t.Fatalf("ParseZIP: %v", err)
	}
	if rep.Header.Subtype != "OOXML Word Document" {
		t.Errorf("subtype got %q, want OOXML Word Document", rep.Header.Subtype)
	}
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		seen[f.ID] = true
	}
	for _, want := range []string{"zip-vba-macros", "zip-external-template", "zip-double-extension", "zip-path-traversal"} {
		if !seen[want] {
			t.Errorf("missing expected finding %q (got %+v)", want, rep.Findings)
		}
	}
	if len(rep.Strings) == 0 {
		t.Error("expected IOC URL extracted from .rels entry")
	}
}

func makeSyntheticOLE() []byte {
	// Minimal CFB v3: header (512B) + sect 0 FAT + sect 1 Dir + sect 2-10 embedded PE stream (4608B)
	const secSize = 512
	totalSects := 11
	buf := make([]byte, (1+totalSects)*secSize)
	copy(buf[0:8], oleMagic)
	binary.LittleEndian.PutUint16(buf[26:28], 3) // v3
	binary.LittleEndian.PutUint16(buf[30:32], 9) // 512-byte sectors
	binary.LittleEndian.PutUint32(buf[44:48], 1) // 1 FAT sector
	binary.LittleEndian.PutUint32(buf[48:52], 1) // first dir sect = 1
	binary.LittleEndian.PutUint32(buf[68:72], endOfChain)
	binary.LittleEndian.PutUint32(buf[76:80], 0) // DIFAT[0] = sect 0
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(buf[76+i*4:80+i*4], freeSect)
	}

	// FAT sector (sect 0)
	fatOff := secSize
	for i := 0; i < 128; i++ {
		binary.LittleEndian.PutUint32(buf[fatOff+i*4:fatOff+i*4+4], freeSect)
	}
	binary.LittleEndian.PutUint32(buf[fatOff+0*4:fatOff+1*4], fatSect)
	binary.LittleEndian.PutUint32(buf[fatOff+1*4:fatOff+2*4], endOfChain)
	for s := 2; s < 10; s++ {
		binary.LittleEndian.PutUint32(buf[fatOff+s*4:fatOff+(s+1)*4], uint32(s+1))
	}
	binary.LittleEndian.PutUint32(buf[fatOff+10*4:fatOff+11*4], endOfChain)

	writeDir := func(slot int, name string, objType byte, startSect, size uint32) {
		off := 2*secSize + slot*128
		u := utf16.Encode([]rune(name + "\x00"))
		for i, c := range u {
			binary.LittleEndian.PutUint16(buf[off+i*2:off+i*2+2], c)
		}
		binary.LittleEndian.PutUint16(buf[off+64:off+66], uint16(len(u)*2))
		buf[off+66] = objType
		binary.LittleEndian.PutUint32(buf[off+116:off+120], startSect)
		binary.LittleEndian.PutUint32(buf[off+120:off+124], size)
	}
	writeDir(0, "Root Entry", 5, endOfChain, 0)
	writeDir(1, "vbaProject.bin", 2, 2, 4608)
	writeDir(2, "Binary.Custom", 2, 2, 4608)

	// Embed a minimal valid PE header at sect 2
	peOff := 3 * secSize
	buf[peOff], buf[peOff+1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(buf[peOff+0x3C:peOff+0x40], 0x80)
	copy(buf[peOff+0x80:peOff+0x84], "PE\x00\x00")
	return buf
}

func TestParseOLEDetections(t *testing.T) {
	data := makeSyntheticOLE()
	rep := &model.Report{}
	if err := ParseOLE(data, rep); err != nil {
		t.Fatalf("ParseOLE: %v", err)
	}
	if rep.Format != model.FormatOLE {
		t.Fatalf("got format %s, want OLE", rep.Format)
	}
	if len(rep.Sections) != 2 {
		t.Fatalf("expected 2 streams, got %d: %+v", len(rep.Sections), rep.Sections)
	}
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		seen[f.ID] = true
	}
	for _, want := range []string{"ole-vba-macros", "ole-embedded-pe", "msi-binary-streams"} {
		if !seen[want] {
			t.Errorf("missing expected finding %q (got %+v)", want, rep.Findings)
		}
	}
}

func FuzzParseOLE(f *testing.F) {
	f.Add(makeSyntheticOLE())
	f.Add([]byte(oleMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ParseOLE(data, &model.Report{})
	})
}

func FuzzParseZIP(f *testing.F) {
	f.Add([]byte("PK\x03\x04\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ParseZIP(data, &model.Report{})
	})
}
