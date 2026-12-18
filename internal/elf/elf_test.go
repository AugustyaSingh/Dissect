package elf

import (
	"debug/elf"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"testing"

	"dissect/internal/model"
)

func TestCrossCheckDebugELF(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "sample_linux_amd64.elf")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("ELF sample unavailable: %v", err)
	}
	stdELF, err := elf.Open(path)
	if err != nil {
		t.Fatalf("debug/elf open: %v", err)
	}
	defer stdELF.Close()

	rep := &model.Report{}
	if err := Parse(data, rep); err != nil {
		t.Fatalf("Parse ELF: %v", err)
	}
	if rep.Header.Subtype != "ELF64" {
		t.Errorf("subtype: got %q want ELF64", rep.Header.Subtype)
	}
	if rep.Header.EntryPointRVA != stdELF.Entry {
		t.Errorf("entry point: got 0x%x want 0x%x", rep.Header.EntryPointRVA, stdELF.Entry)
	}
	if len(rep.Sections) != len(stdELF.Sections) {
		t.Fatalf("section count: got %d want %d", len(rep.Sections), len(stdELF.Sections))
	}
	for i, s := range stdELF.Sections {
		got := rep.Sections[i]
		if got.Name != s.Name {
			t.Errorf("section[%d] name: got %q want %q", i, got.Name, s.Name)
		}
		if got.VirtualAddress != s.Addr {
			t.Errorf("section[%d] addr: got 0x%x want 0x%x", i, got.VirtualAddress, s.Addr)
		}
		if got.RawOffset != s.Offset {
			t.Errorf("section[%d] off: got 0x%x want 0x%x", i, got.RawOffset, s.Offset)
		}
		wantRaw := s.FileSize
		if s.Type == elf.SHT_NOBITS {
			wantRaw = 0
		}
		if got.RawSize != wantRaw {
			t.Errorf("section[%d] (%s) raw size: got 0x%x want 0x%x", i, s.Name, got.RawSize, wantRaw)
		}
	}
}

func TestELFHostileOverflow(t *testing.T) {
	b := make([]byte, 64)
	copy(b[0:4], "\x7fELF")
	b[4] = elfClass64
	b[5] = elfDataLE
	binary.LittleEndian.PutUint16(b[18:20], 62) // x86-64
	// Huge eShOff that would overflow uint64 addition if unchecked
	binary.LittleEndian.PutUint64(b[40:48], math.MaxUint64-8)
	binary.LittleEndian.PutUint16(b[58:60], 64)
	binary.LittleEndian.PutUint16(b[60:62], 10)
	rep := &model.Report{}
	if err := Parse(b, rep); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rep.Sections) != 0 {
		t.Fatalf("expected 0 sections on overflow eShOff, got %d", len(rep.Sections))
	}
}

func FuzzELFParse(f *testing.F) {
	b := make([]byte, 64)
	copy(b[0:4], "\x7fELF")
	b[4] = elfClass64
	b[5] = elfDataLE
	f.Add([]byte{})
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = Parse(data, &model.Report{})
	})
}
