package disasm

import (
	"os"
	"strings"
	"testing"

	"dissect/internal/model"
	"dissect/internal/pe"
)

func synthReport(arch string, epRVA, imageBase uint64, codeLen uint64) *model.Report {
	return &model.Report{
		Format: model.FormatPE,
		Header: model.HeaderInfo{
			Architecture:  arch,
			EntryPointRVA: epRVA,
			ImageBase:     imageBase,
		},
		Sections: []model.Section{{
			Name:           ".text",
			VirtualAddress: 0x1000,
			VirtualSize:    codeLen,
			RawOffset:      0,
			RawSize:        codeLen,
			Executable:     true,
		}},
	}
}

func TestX64IATAnnotationAndCallDiscovery(t *testing.T) {
	// Entry at RVA 0x1000:
	//   +0:  48 83 EC 28          sub rsp, 0x28
	//   +4:  E8 0B 00 00 00       call +0x0b  (target RVA 0x1014)
	//   +9:  FF 15 F1 0F 00 00    call qword ptr [rip + 0xff1]  (next=0x100f, target IAT=0x2000)
	//   +15: 48 83 C4 28          add rsp, 0x28
	//   +19: C3                   ret
	// Callee at RVA 0x1014 (+20):
	//   +20: B8 01 00 00 00       mov eax, 1
	//   +25: C3                   ret
	code := []byte{
		0x48, 0x83, 0xEC, 0x28,
		0xE8, 0x0B, 0x00, 0x00, 0x00,
		0xFF, 0x15, 0xF1, 0x0F, 0x00, 0x00,
		0x48, 0x83, 0xC4, 0x28,
		0xC3,
		0xB8, 0x01, 0x00, 0x00, 0x00,
		0xC3,
	}
	rep := synthReport("x64", 0x1000, 0x140000000, uint64(len(code)))
	rep.Imports = []model.Import{{Library: "KERNEL32.dll", Name: "VirtualAlloc", IAT_RVA: 0x2000}}

	res, err := DisassembleEntry(code, rep, 10)
	if err != nil {
		t.Fatalf("DisassembleEntry: %v", err)
	}
	if len(res.Instructions) != 7 {
		t.Fatalf("expected 7 instructions, got %d: %+v", len(res.Instructions), res.Instructions)
	}
	if !strings.Contains(res.Instructions[2].Annotation, "KERNEL32.dll!VirtualAlloc") {
		t.Errorf("expected IAT annotation on insn[2], got %q", res.Instructions[2].Annotation)
	}
	if res.Instructions[1].TargetRVA != 0x1014 {
		t.Errorf("expected CALL target RVA 0x1014, got 0x%x", res.Instructions[1].TargetRVA)
	}

	funcs, _, err := DiscoverFunctions(code, rep, 16)
	if err != nil {
		t.Fatalf("DiscoverFunctions: %v", err)
	}
	if len(funcs) != 2 {
		t.Fatalf("expected 2 discovered functions (entry + callee), got %d: %+v", len(funcs), funcs)
	}
	if funcs[0].StartRVA != 0x1000 || !funcs[0].HasRet {
		t.Errorf("unexpected entry func: %+v", funcs[0])
	}
	if funcs[1].StartRVA != 0x1014 || funcs[1].Source != "call" || !funcs[1].HasRet {
		t.Errorf("unexpected callee func: %+v", funcs[1])
	}
}

func TestSuspiciousEntryPatterns(t *testing.T) {
	// x64: mov rax, gs:[0x60]; syscall; ret
	code := []byte{
		0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,
		0x0F, 0x05,
		0xC3,
	}
	rep := synthReport("x64", 0x1000, 0x140000000, uint64(len(code)))
	res, err := DisassembleEntry(code, rep, 10)
	if err != nil {
		t.Fatalf("DisassembleEntry: %v", err)
	}
	findings := AnalyzeEntryPatterns(res, rep)
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.ID] = true
	}
	if !seen["ep-peb-access"] {
		t.Errorf("expected ep-peb-access finding, got %+v", findings)
	}
	if !seen["ep-direct-syscall"] {
		t.Errorf("expected ep-direct-syscall finding, got %+v", findings)
	}

	// x86: pushad; ret
	x86Code := []byte{0x60, 0xC3}
	rep32 := synthReport("x86", 0x1000, 0x400000, uint64(len(x86Code)))
	res32, err := DisassembleEntry(x86Code, rep32, 10)
	if err != nil {
		t.Fatalf("DisassembleEntry x86: %v", err)
	}
	f32 := AnalyzeEntryPatterns(res32, rep32)
	foundPushad := false
	for _, f := range f32 {
		if f.ID == "ep-pushad-stub" {
			foundPushad = true
		}
	}
	if !foundPushad {
		t.Errorf("expected ep-pushad-stub finding, got %+v", f32)
	}
}

func TestDisasmNotepadRealBinary(t *testing.T) {
	const path = `C:\Windows\System32\notepad.exe`
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("notepad.exe unavailable: %v", err)
	}
	rep := &model.Report{}
	if err := pe.Parse(data, rep); err != nil {
		t.Fatalf("pe.Parse: %v", err)
	}
	res, err := DisassembleEntry(data, rep, 30)
	if err != nil {
		t.Fatalf("DisassembleEntry: %v", err)
	}
	if len(res.Instructions) < 10 {
		t.Fatalf("expected >=10 instructions, got %d", len(res.Instructions))
	}
	if res.DecodeErrors != 0 {
		t.Errorf("expected 0 decode errors at notepad.exe EP, got %d", res.DecodeErrors)
	}
	funcs, pdataCount, err := DiscoverFunctions(data, rep, 64)
	if err != nil {
		t.Fatalf("DiscoverFunctions: %v", err)
	}
	if pdataCount == 0 {
		t.Errorf("expected .pdata functions in x64 notepad.exe")
	}
	if len(funcs) < 2 {
		t.Errorf("expected >=2 discovered functions, got %d", len(funcs))
	}
	// Verify tail-call split: notepad.exe EP (0x19c0) is 4 instructions (18 bytes in .pdata)
	// and must tail-call 0x1840 as a separate function rather than merging it.
	for _, fn := range funcs {
		if fn.StartRVA == 0x19c0 {
			if fn.InsnCount != 4 {
				t.Errorf("expected EP 0x19c0 to have 4 instructions (not merged tail call), got %d", fn.InsnCount)
			}
			hasTail := false
			for _, c := range fn.Calls {
				if c == 0x1840 {
					hasTail = true
				}
			}
			if !hasTail {
				t.Errorf("expected EP 0x19c0 Calls to include tail-called 0x1840, got %+v", fn.Calls)
			}
		}
	}
}

func TestX64StringXrefAnnotation(t *testing.T) {
	// .text at RVA 0x1000 (file off 0x0):
	//   48 8D 0D F9 0F 00 00   lea rcx, [rip + 0xff9]  -> RVA 0x2000 (.rdata ASCII)
	//   48 8D 15 12 10 00 00   lea rdx, [rip + 0x1012] -> RVA 0x2020 (.rdata UTF-16LE)
	//   C3                     ret
	// .rdata at RVA 0x2000 (file off 0x40)
	buf := make([]byte, 0x80)
	copy(buf[0:], []byte{
		0x48, 0x8D, 0x0D, 0xF9, 0x0F, 0x00, 0x00,
		0x48, 0x8D, 0x15, 0x12, 0x10, 0x00, 0x00,
		0xC3,
	})
	copy(buf[0x40:], "hello ascii\x00")
	utf16 := []byte{'h', 0, 'e', 0, 'l', 0, 'l', 0, 'o', 0, ' ', 0, 'w', 0, 'i', 0, 'd', 0, 'e', 0, 0, 0}
	copy(buf[0x60:], utf16)

	rep := &model.Report{
		Format: model.FormatPE,
		Header: model.HeaderInfo{Architecture: "x64", EntryPointRVA: 0x1000, ImageBase: 0x140000000},
		Sections: []model.Section{
			{Name: ".text", VirtualAddress: 0x1000, VirtualSize: 0x40, RawOffset: 0, RawSize: 0x40, Executable: true},
			{Name: ".rdata", VirtualAddress: 0x2000, VirtualSize: 0x40, RawOffset: 0x40, RawSize: 0x40, Readable: true},
		},
	}

	res, err := DisassembleEntry(buf, rep, 3)
	if err != nil {
		t.Fatalf("DisassembleEntry: %v", err)
	}
	if res.Instructions[0].Annotation != `"hello ascii"` {
		t.Errorf("ASCII xref got %q, want %q", res.Instructions[0].Annotation, `"hello ascii"`)
	}
	if res.Instructions[1].Annotation != `"hello wide"` {
		t.Errorf("UTF-16LE xref got %q, want %q", res.Instructions[1].Annotation, `"hello wide"`)
	}
}

func FuzzDisasm(f *testing.F) {
	f.Add([]byte{0x48, 0x83, 0xEC, 0x28, 0xC3})
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		rep := synthReport("x64", 0x1000, 0x140000000, uint64(len(data)))
		_, _ = DisassembleEntry(data, rep, 32)
		_, _, _ = DiscoverFunctions(data, rep, 16)
	})
}
