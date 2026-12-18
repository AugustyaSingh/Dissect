package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"dissect/internal/model"
)

func TestRenderJSONAndSARIF(t *testing.T) {
	rep := &model.Report{
		File:    "sample.exe",
		Size:    1024,
		Format:  model.FormatPE,
		Score:   42,
		Verdict: model.VerdictSuspicious,
		Findings: []model.Finding{
			{ID: "pe-section-rwx", Title: "RWX section", Severity: model.SeverityHigh, Evidence: ".upx1 is RWX"},
			{ID: "pe-overlay", Title: "Overlay data", Severity: model.SeverityMedium, Evidence: "2048 bytes"},
		},
	}

	var jBuf bytes.Buffer
	if err := RenderJSON(&jBuf, rep); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var decoded model.Report
	if err := json.Unmarshal(jBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded.Score != 42 || decoded.Verdict != model.VerdictSuspicious || len(decoded.Findings) != 2 {
		t.Fatalf("unexpected decoded JSON report: %+v", decoded)
	}

	var sBuf bytes.Buffer
	if err := RenderSARIF(&sBuf, rep); err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sBuf.Bytes(), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Errorf("SARIF version = %v, want 2.1.0", sarif["version"])
	}
	out := sBuf.String()
	if !strings.Contains(out, `"level": "error"`) || !strings.Contains(out, `"level": "warning"`) {
		t.Errorf("expected error and warning levels in SARIF:\n%s", out)
	}
}
