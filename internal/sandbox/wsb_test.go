package sandbox

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestGenerateWSBHardenedAndEscaped(t *testing.T) {
	data, err := GenerateWSB(`C:\samples\dir&name<test>`)
	if err != nil {
		t.Fatalf("GenerateWSB: %v", err)
	}
	s := string(data)
	for _, want := range []string{
		"<Networking>Disable</Networking>",
		"<ClipboardRedirection>Disable</ClipboardRedirection>",
		"<ProtectedClient>Enable</ProtectedClient>",
		"<ReadOnly>true</ReadOnly>",
		"dir&amp;name&lt;test&gt;",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in WSB:\n%s", want, s)
		}
	}
	var parsed any
	if err := xml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("generated WSB is invalid XML: %v\n%s", err, s)
	}
}
