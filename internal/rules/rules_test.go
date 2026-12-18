package rules

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRulesFileMatchesEmbedded(t *testing.T) {
	extPath := filepath.Join("..", "..", "rules", "default.yml")
	ext, err := os.ReadFile(extPath)
	if err != nil {
		t.Fatalf("read %s: %v", extPath, err)
	}
	if !bytes.Equal(bytes.ReplaceAll(ext, []byte("\r\n"), []byte("\n")),
		bytes.ReplaceAll(defaultRulesYAML, []byte("\r\n"), []byte("\n"))) {
		t.Fatalf("rules/default.yml drifted from embedded internal/rules/default.yml")
	}
}
