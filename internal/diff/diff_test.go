package diff

import (
	"testing"

	"dissect/internal/model"
)

func TestCompareReports(t *testing.T) {
	a := &model.Report{
		File:        "v1.exe",
		Size:        1000,
		FileEntropy: 5.5,
		Score:       10,
		Verdict:     model.VerdictClean,
		Hashes:      model.Hashes{Imphash: "abc"},
		Sections:    []model.Section{{Name: ".text", Permissions: "R-X", Entropy: 6.1, RawSize: 512}},
		Imports:     []model.Import{{Library: "KERNEL32.dll", Name: "CreateFileW"}},
		Findings:    []model.Finding{{ID: "anti-debug-basic", Title: "Anti-debug"}},
	}
	b := &model.Report{
		File:        "v2.exe",
		Size:        2500,
		FileEntropy: 7.4,
		Score:       65,
		Verdict:     model.VerdictSuspicious,
		Hashes:      model.Hashes{Imphash: "xyz"},
		Sections: []model.Section{
			{Name: ".text", Permissions: "RWX", Entropy: 7.8, RawSize: 512},
			{Name: ".upx1", Permissions: "RWX", Entropy: 7.9, RawSize: 1024},
		},
		Imports: []model.Import{
			{Library: "KERNEL32.dll", Name: "CreateFileW"},
			{Library: "KERNEL32.dll", Name: "VirtualAllocEx"},
		},
		Findings: []model.Finding{
			{ID: "anti-debug-basic", Title: "Anti-debug"},
			{ID: "pe-section-rwx", Title: "RWX section"},
		},
		Strings: []model.StringMatch{{Category: "url", Value: "http://evil.example/c2"}},
	}

	d := Compare(a, b)
	if d.ScoreDelta != 55 || d.SizeDelta != 1500 || d.SameImphash {
		t.Fatalf("unexpected header deltas: %+v", d)
	}
	if len(d.AddedSections) != 2 {
		t.Errorf("expected 2 section deltas (.text modified, .upx1 added), got %+v", d.AddedSections)
	}
	if len(d.AddedImports) != 1 || d.AddedImports[0] != "KERNEL32.dll!VirtualAllocEx" {
		t.Errorf("unexpected added imports: %+v", d.AddedImports)
	}
	if len(d.AddedFindings) != 1 || len(d.AddedIOCs) != 1 {
		t.Errorf("expected 1 added finding and 1 added IOC, got %+v / %+v", d.AddedFindings, d.AddedIOCs)
	}
}
