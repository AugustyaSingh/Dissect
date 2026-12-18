package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"

	"dissect/internal/model"
)

type SectionDelta struct {
	Name        string  `json:"name"`
	Change      string  `json:"change"` // added, removed, modified
	OldPerms    string  `json:"old_perms,omitempty"`
	NewPerms    string  `json:"new_perms,omitempty"`
	OldEntropy  float64 `json:"old_entropy,omitempty"`
	NewEntropy  float64 `json:"new_entropy,omitempty"`
	EntropyDiff float64 `json:"entropy_diff,omitempty"`
	SizeDiff    int64   `json:"size_diff,omitempty"`
}

type Result struct {
	FileA          string         `json:"file_a"`
	FileB          string         `json:"file_b"`
	VerdictA       model.Verdict  `json:"verdict_a"`
	VerdictB       model.Verdict  `json:"verdict_b"`
	ScoreA         int            `json:"score_a"`
	ScoreB         int            `json:"score_b"`
	ScoreDelta     int            `json:"score_delta"`
	SizeDelta      int64          `json:"size_delta"`
	EntropyDelta   float64        `json:"entropy_delta"`
	SameImphash    bool           `json:"same_imphash"`
	AddedSections  []SectionDelta `json:"sections,omitempty"`
	AddedImports   []string       `json:"added_imports,omitempty"`
	RemovedImports []string       `json:"removed_imports,omitempty"`
	AddedFindings  []string       `json:"added_findings,omitempty"`
	RemovedFinding []string       `json:"removed_findings,omitempty"`
	AddedIOCs      []string       `json:"added_iocs,omitempty"`
}

// Compare computes a structured diff between two Dissect reports.
func Compare(a, b *model.Report) *Result {
	res := &Result{
		FileA:        a.File,
		FileB:        b.File,
		VerdictA:     a.Verdict,
		VerdictB:     b.Verdict,
		ScoreA:       a.Score,
		ScoreB:       b.Score,
		ScoreDelta:   b.Score - a.Score,
		SizeDelta:    b.Size - a.Size,
		EntropyDelta: b.FileEntropy - a.FileEntropy,
		SameImphash:  a.Hashes.Imphash != "" && a.Hashes.Imphash == b.Hashes.Imphash,
	}

	// Sections
	secA := make(map[string]model.Section, len(a.Sections))
	for _, s := range a.Sections {
		secA[s.Name] = s
	}
	secB := make(map[string]model.Section, len(b.Sections))
	for _, s := range b.Sections {
		secB[s.Name] = s
	}
	for name, sb := range secB {
		sa, ok := secA[name]
		if !ok {
			res.AddedSections = append(res.AddedSections, SectionDelta{
				Name:       name,
				Change:     "added",
				NewPerms:   sb.Permissions,
				NewEntropy: sb.Entropy,
				SizeDiff:   int64(sb.RawSize),
			})
			continue
		}
		ed := sb.Entropy - sa.Entropy
		sd := int64(sb.RawSize) - int64(sa.RawSize)
		if sa.Permissions != sb.Permissions || math.Abs(ed) >= 0.25 || sd != 0 {
			res.AddedSections = append(res.AddedSections, SectionDelta{
				Name:        name,
				Change:      "modified",
				OldPerms:    sa.Permissions,
				NewPerms:    sb.Permissions,
				OldEntropy:  sa.Entropy,
				NewEntropy:  sb.Entropy,
				EntropyDiff: ed,
				SizeDiff:    sd,
			})
		}
	}
	for name, sa := range secA {
		if _, ok := secB[name]; !ok {
			res.AddedSections = append(res.AddedSections, SectionDelta{
				Name:       name,
				Change:     "removed",
				OldPerms:   sa.Permissions,
				OldEntropy: sa.Entropy,
				SizeDiff:   -int64(sa.RawSize),
			})
		}
	}
	sort.Slice(res.AddedSections, func(i, j int) bool {
		return res.AddedSections[i].Name < res.AddedSections[j].Name
	})

	// Imports
	impA := make(map[string]bool, len(a.Imports))
	for _, imp := range a.Imports {
		impA[imp.Library+"!"+imp.Name] = true
	}
	impB := make(map[string]bool, len(b.Imports))
	for _, imp := range b.Imports {
		impB[imp.Library+"!"+imp.Name] = true
	}
	for k := range impB {
		if !impA[k] {
			res.AddedImports = append(res.AddedImports, k)
		}
	}
	for k := range impA {
		if !impB[k] {
			res.RemovedImports = append(res.RemovedImports, k)
		}
	}
	sort.Strings(res.AddedImports)
	sort.Strings(res.RemovedImports)

	// Findings
	findA := make(map[string]string, len(a.Findings))
	for _, f := range a.Findings {
		findA[f.ID] = f.Title
	}
	findB := make(map[string]string, len(b.Findings))
	for _, f := range b.Findings {
		findB[f.ID] = f.Title
	}
	for id, title := range findB {
		if _, ok := findA[id]; !ok {
			res.AddedFindings = append(res.AddedFindings, fmt.Sprintf("[%s] %s", id, title))
		}
	}
	for id, title := range findA {
		if _, ok := findB[id]; !ok {
			res.RemovedFinding = append(res.RemovedFinding, fmt.Sprintf("[%s] %s", id, title))
		}
	}
	sort.Strings(res.AddedFindings)
	sort.Strings(res.RemovedFinding)

	// Added IOCs
	iocA := make(map[string]bool)
	for _, s := range a.Strings {
		if s.Category != "" {
			iocA[s.Category+":"+s.Value] = true
		}
	}
	seenIOC := make(map[string]bool)
	for _, s := range b.Strings {
		if s.Category == "" {
			continue
		}
		k := s.Category + ":" + s.Value
		if !iocA[k] && !seenIOC[k] {
			seenIOC[k] = true
			res.AddedIOCs = append(res.AddedIOCs, fmt.Sprintf("[%s] %s", s.Category, s.Value))
		}
	}
	sort.Strings(res.AddedIOCs)
	return res
}

func RenderText(w io.Writer, d *Result) {
	fmt.Fprintf(w, "DIFF\n  A: %s  (%s %d/100)\n  B: %s  (%s %d/100)\n",
		d.FileA, d.VerdictA, d.ScoreA, d.FileB, d.VerdictB, d.ScoreB)
	fmt.Fprintf(w, "  Score delta:   %+d\n", d.ScoreDelta)
	fmt.Fprintf(w, "  Size delta:    %+d bytes\n", d.SizeDelta)
	fmt.Fprintf(w, "  Entropy delta: %+.2f bits/byte\n", d.EntropyDelta)
	fmt.Fprintf(w, "  Same imphash:  %v\n", d.SameImphash)

	if len(d.AddedSections) > 0 {
		fmt.Fprintln(w, "\nSECTIONS CHANGED")
		for _, s := range d.AddedSections {
			switch s.Change {
			case "added":
				fmt.Fprintf(w, "  + %-12s %s  entropy %.2f  (%+d bytes)\n", s.Name, s.NewPerms, s.NewEntropy, s.SizeDiff)
			case "removed":
				fmt.Fprintf(w, "  - %-12s %s  entropy %.2f  (%+d bytes)\n", s.Name, s.OldPerms, s.OldEntropy, s.SizeDiff)
			default:
				fmt.Fprintf(w, "  ~ %-12s %s -> %s  entropy %.2f -> %.2f (%+.2f)  size %+d\n",
					s.Name, s.OldPerms, s.NewPerms, s.OldEntropy, s.NewEntropy, s.EntropyDiff, s.SizeDiff)
			}
		}
	}
	if len(d.AddedFindings) > 0 {
		fmt.Fprintln(w, "\nNEW FINDINGS")
		for _, f := range d.AddedFindings {
			fmt.Fprintf(w, "  + %s\n", f)
		}
	}
	if len(d.RemovedFinding) > 0 {
		fmt.Fprintln(w, "\nRESOLVED FINDINGS")
		for _, f := range d.RemovedFinding {
			fmt.Fprintf(w, "  - %s\n", f)
		}
	}
	if len(d.AddedImports) > 0 {
		fmt.Fprintf(w, "\nADDED IMPORTS (%d)\n", len(d.AddedImports))
		show := d.AddedImports
		if len(show) > 25 {
			show = show[:25]
		}
		for _, imp := range show {
			fmt.Fprintf(w, "  + %s\n", imp)
		}
	}
	if len(d.RemovedImports) > 0 {
		fmt.Fprintf(w, "\nREMOVED IMPORTS (%d)\n", len(d.RemovedImports))
		show := d.RemovedImports
		if len(show) > 25 {
			show = show[:25]
		}
		for _, imp := range show {
			fmt.Fprintf(w, "  - %s\n", imp)
		}
	}
	if len(d.AddedIOCs) > 0 {
		fmt.Fprintf(w, "\nNEW IOC STRINGS (%d)\n", len(d.AddedIOCs))
		show := d.AddedIOCs
		if len(show) > 15 {
			show = show[:15]
		}
		for _, s := range show {
			fmt.Fprintf(w, "  + %s\n", s)
		}
	}
}

func RenderJSON(w io.Writer, d *Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}
