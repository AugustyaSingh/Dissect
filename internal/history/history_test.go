package history

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHistoryClustering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hist.jsonl")
	e1 := Entry{File: "a.exe", SHA256: "aaa111", Imphash: "imp1", SectionHashes: []string{"secX"}}
	e2 := Entry{File: "b.exe", SHA256: "bbb222", Imphash: "imp1", SectionHashes: []string{"secY"}}
	e3 := Entry{File: "c.exe", SHA256: "ccc333", Imphash: "imp2", SectionHashes: []string{"secX"}}

	for _, e := range []Entry{e1, e2, e3} {
		if err := Append(path, e); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	// Inject corrupt line and verify Load skips it cleanly.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{not valid json\n")
	_ = f.Close()

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(loaded) != 3 {
		t.Fatalf("expected 3 valid entries, got %d", len(loaded))
	}

	clusters := FindClusters(loaded)
	if len(clusters) != 2 {
		t.Fatalf("expected 2 clusters (imphash + section_sha256), got %d: %+v", len(clusters), clusters)
	}
}
