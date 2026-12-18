package pe

import (
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"dissect/internal/model"
)

func TestCrossCheckGoPE32AndPE64(t *testing.T) {
	samples := []struct {
		name    string
		subtype string
		machine string
	}{
		{"sample_win_amd64.exe", "PE32+", "x64"},
		{"sample_win_386.exe", "PE32", "x86"},
	}
	for _, sc := range samples {
		t.Run(sc.name, func(t *testing.T) {
			path := filepath.Join("..", "..", "testdata", sc.name)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Skipf("%s unavailable: %v", sc.name, err)
			}
			stdPE, err := pe.Open(path)
			if err != nil {
				t.Fatalf("debug/pe open: %v", err)
			}
			defer stdPE.Close()

			rep := &model.Report{}
			if err := Parse(data, rep); err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if rep.Header.Subtype != sc.subtype {
				t.Errorf("subtype: got %q want %q", rep.Header.Subtype, sc.subtype)
			}
			if rep.Header.Machine != sc.machine {
				t.Errorf("machine: got %q want %q", rep.Header.Machine, sc.machine)
			}
			if len(rep.Sections) != len(stdPE.Sections) {
				t.Fatalf("sections: got %d want %d", len(rep.Sections), len(stdPE.Sections))
			}
			for i, s := range stdPE.Sections {
				got := rep.Sections[i]
				if got.Name != s.Name {
					t.Errorf("section[%d] name: got %q want %q", i, got.Name, s.Name)
				}
				if got.VirtualAddress != uint64(s.VirtualAddress) {
					t.Errorf("section[%d] vaddr: got 0x%x want 0x%x", i, got.VirtualAddress, s.VirtualAddress)
				}
			}
			stdSyms, err := stdPE.ImportedSymbols()
			if err != nil {
				t.Fatalf("ImportedSymbols: %v", err)
			}
			named := 0
			for _, imp := range rep.Imports {
				if !imp.ByOrd {
					named++
				}
			}
			if named != len(stdSyms) {
				t.Errorf("named imports: got %d want %d (debug/pe)", named, len(stdSyms))
			}
		})
	}
}

func TestCrossCheckDebugPE(t *testing.T) {
	const path = `C:\Windows\System32\notepad.exe`
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("notepad.exe unavailable: %v", err)
	}

	stdPE, err := pe.Open(path)
	if err != nil {
		t.Fatalf("debug/pe open failed: %v", err)
	}
	defer stdPE.Close()

	rep := &model.Report{}
	if err := Parse(data, rep); err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if rep.Header.SectionCount != int(stdPE.NumberOfSections) {
		t.Fatalf("section count mismatch: got %d want %d", rep.Header.SectionCount, stdPE.NumberOfSections)
	}
	if len(rep.Sections) != len(stdPE.Sections) {
		t.Fatalf("parsed sections len mismatch: got %d want %d", len(rep.Sections), len(stdPE.Sections))
	}
	if oh, ok := stdPE.OptionalHeader.(*pe.OptionalHeader64); ok {
		if rep.Header.EntryPointRVA != uint64(oh.AddressOfEntryPoint) {
			t.Errorf("entry point RVA: got 0x%x want 0x%x", rep.Header.EntryPointRVA, oh.AddressOfEntryPoint)
		}
		if rep.Header.ImageBase != oh.ImageBase {
			t.Errorf("image base: got 0x%x want 0x%x", rep.Header.ImageBase, oh.ImageBase)
		}
	}
	for i, s := range stdPE.Sections {
		got := rep.Sections[i]
		if got.Name != s.Name {
			t.Errorf("section[%d] name: got %q want %q", i, got.Name, s.Name)
		}
		if got.VirtualAddress != uint64(s.VirtualAddress) {
			t.Errorf("section[%d] vaddr: got 0x%x want 0x%x", i, got.VirtualAddress, s.VirtualAddress)
		}
		if got.RawOffset != uint64(s.Offset) {
			t.Errorf("section[%d] raw off: got 0x%x want 0x%x", i, got.RawOffset, s.Offset)
		}
		if got.RawSize != uint64(s.Size) {
			t.Errorf("section[%d] raw size: got 0x%x want 0x%x", i, got.RawSize, s.Size)
		}
	}

	stdSyms, err := stdPE.ImportedSymbols()
	if err != nil {
		t.Fatalf("debug/pe ImportedSymbols: %v", err)
	}
	named := 0
	ords := 0
	gotSet := make(map[string]bool, len(rep.Imports))
	for _, imp := range rep.Imports {
		if imp.ByOrd {
			ords++
			continue
		}
		named++
		gotSet[imp.Name+":"+imp.Library] = true
	}
	if named != len(stdSyms) {
		t.Errorf("named import count mismatch: got %d (+%d ordinals) want %d (debug/pe)", named, ords, len(stdSyms))
	}
	for _, s := range stdSyms {
		if !gotSet[s] {
			t.Errorf("debug/pe symbol missing from our parser: %s", s)
		}
	}
	// fothk is a legitimate Windows section name and must not be flagged as non-standard.
	for _, s := range rep.Sections {
		if s.Name == "fothk" && s.Anomaly != "" {
			t.Errorf("fothk unexpectedly flagged: %q", s.Anomaly)
		}
	}
}

func makeMinimalPE64() []byte {
	buf := make([]byte, 0x400)
	buf[0], buf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(buf[0x3C:0x40], 0x80)
	copy(buf[0x80:0x84], "PE\x00\x00")
	// COFF header at 0x84 (20 bytes)
	binary.LittleEndian.PutUint16(buf[0x84:0x86], MachineAMD64)
	binary.LittleEndian.PutUint16(buf[0x86:0x88], 1)   // 1 section
	binary.LittleEndian.PutUint16(buf[0x94:0x96], 240) // SizeOfOptionalHeader
	// Optional header PE32+ at 0x98 (240 bytes)
	binary.LittleEndian.PutUint16(buf[0x98:0x9A], OptMagicPE32Plus)
	binary.LittleEndian.PutUint32(buf[0x98+16:0x98+20], 0x1000) // EntryPointRVA
	binary.LittleEndian.PutUint32(buf[0x98+108:0x98+112], 16)   // NumberOfRvaAndSizes
	// Section header at 0x98+240 = 0x188
	copy(buf[0x188:0x190], ".text\x00\x00\x00")
	binary.LittleEndian.PutUint32(buf[0x188+8:0x188+12], 0x2000)  // VirtualSize
	binary.LittleEndian.PutUint32(buf[0x188+12:0x188+16], 0x1000) // VirtualAddress
	binary.LittleEndian.PutUint32(buf[0x188+16:0x188+20], 0x100)  // RawSize
	binary.LittleEndian.PutUint32(buf[0x188+20:0x188+24], 0x200)  // RawOffset
	binary.LittleEndian.PutUint32(buf[0x188+36:0x188+40], scnMemRead|scnMemExecute)
	return buf
}

func TestHostileInputs(t *testing.T) {
	// 1. e_lfanew overflow
	b1 := makeMinimalPE64()
	binary.LittleEndian.PutUint32(b1[0x3C:0x40], 0xFFFFFFFF)
	if err := Parse(b1, &model.Report{}); err == nil {
		t.Error("expected error for e_lfanew=0xFFFFFFFF")
	}

	// 2. Huge section count rejected
	b2 := makeMinimalPE64()
	binary.LittleEndian.PutUint16(b2[0x86:0x88], 0xFFFF)
	if err := Parse(b2, &model.Report{}); err == nil {
		t.Error("expected error for NumberOfSections=0xFFFF")
	}

	// 3. Invalid optional header magic rejected
	b3 := makeMinimalPE64()
	binary.LittleEndian.PutUint16(b3[0x98:0x9A], 0xBEEF)
	if err := Parse(b3, &model.Report{}); err == nil {
		t.Error("expected error for invalid optional magic")
	}

	// 4. Forged out-of-bounds security directory must NOT set IsSigned=true and MUST emit finding
	b4 := makeMinimalPE64()
	secDirOff := 0x98 + 112 + dirSecurity*8
	binary.LittleEndian.PutUint32(b4[secDirOff:secDirOff+4], 0x50000)
	binary.LittleEndian.PutUint32(b4[secDirOff+4:secDirOff+8], 0x1000)
	rep := &model.Report{}
	if err := Parse(b4, rep); err != nil {
		t.Fatalf("unexpected parse error for OOB security dir: %v", err)
	}
	if rep.Header.IsSigned || rep.Header.HasSecurityDir {
		t.Errorf("OOB security dir must not mark IsSigned=%v or HasSecurityDir=%v", rep.Header.IsSigned, rep.Header.HasSecurityDir)
	}
	foundOOB := false
	for _, f := range rep.Findings {
		if f.ID == "pe-security-dir-oob" {
			foundOOB = true
		}
	}
	if !foundOOB {
		t.Error("expected pe-security-dir-oob finding")
	}

	// 5. Valid in-bounds security directory sets HasSecurityDir=true, IsSigned=false (not verified)
	b5 := makeMinimalPE64()
	binary.LittleEndian.PutUint32(b5[secDirOff:secDirOff+4], 0x300)
	binary.LittleEndian.PutUint32(b5[secDirOff+4:secDirOff+8], 0x40)
	rep5 := &model.Report{}
	if err := Parse(b5, rep5); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep5.Header.HasSecurityDir {
		t.Error("expected HasSecurityDir=true")
	}
	if rep5.Header.IsSigned {
		t.Error("unverified security dir must NOT set IsSigned=true")
	}
}

func TestRVAToOffsetRejectsBSSTail(t *testing.T) {
	secs := []model.Section{{
		Name:           ".data",
		VirtualAddress: 0x1000,
		VirtualSize:    0x2000,
		RawOffset:      0x400,
		RawSize:        0x200,
	}}
	if off, ok := rvaToOffset(0x1100, secs); !ok || off != 0x500 {
		t.Fatalf("expected valid offset 0x500, got 0x%x ok=%v", off, ok)
	}
	if _, ok := rvaToOffset(0x1200, secs); ok {
		t.Fatalf("expected RVA in unbacked BSS tail (delta==RawSize) to fail")
	}
	if _, ok := rvaToOffset(0x1500, secs); ok {
		t.Fatalf("expected RVA in unbacked BSS tail (delta>RawSize) to fail")
	}
}

func FuzzPEParse(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("MZ\x90\x00"))
	f.Add(makeMinimalPE64())
	f.Fuzz(func(t *testing.T, data []byte) {
		rep := &model.Report{}
		_ = Parse(data, rep)
	})
}
