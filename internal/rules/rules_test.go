package rules

import "testing"

func TestLoadDefaultValid(t *testing.T) {
	rs, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if len(rs) < 8 {
		t.Fatalf("expected >=8 default rules, got %d", len(rs))
	}
	seen := make(map[string]bool, len(rs))
	for _, r := range rs {
		if r.ID == "" || r.Title == "" {
			t.Errorf("rule missing id or title: %+v", r)
		}
		if seen[r.ID] {
			t.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
	}
}
