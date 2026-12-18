package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"dissect/internal/model"
	"dissect/internal/strs"
)

const (
	colReset  = "\033[0m"
	colRed    = "\033[31m"
	colYellow = "\033[33m"
	colGreen  = "\033[32m"
	colCyan   = "\033[36m"
	colDim    = "\033[2m"
)

func RenderText(w io.Writer, rep *model.Report, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + colReset
	}

	desc := string(rep.Format)
	if rep.Header.Subtype != "" {
		desc = rep.Header.Subtype
	}
	if rep.Header.Machine != "" {
		desc += ", " + rep.Header.Machine
	}
	if rep.Header.Subsystem != "" {
		desc += ", " + rep.Header.Subsystem
	}
	fmt.Fprintf(w, "FILE      %s   (%s, %s)\n", rep.File, desc, humanBytes(rep.Size))
	if rep.Hashes.SHA256 != "" {
		fmt.Fprintf(w, "SHA-256   %s\n", rep.Hashes.SHA256)
	}
	if rep.Hashes.Imphash != "" {
		fmt.Fprintf(w, "IMPHASH   %s\n", rep.Hashes.Imphash)
	}
	if rep.Hashes.RichHash != "" {
		fmt.Fprintf(w, "RICH HASH %s\n", rep.Hashes.RichHash)
	}
	if len(rep.Runtimes) > 0 {
		fmt.Fprintf(w, "RUNTIME   %s\n", strings.Join(rep.Runtimes, ", "))
	}
	if rep.Header.SignerSubject != "" {
		exp := ""
		if rep.Header.SignerNotAfter != "" {
			exp = ", exp " + rep.Header.SignerNotAfter
		}
		fmt.Fprintf(w, "SIGNER    %s (unverified%s)\n", rep.Header.SignerSubject, exp)
	}
	if len(rep.Packers) > 0 {
		fmt.Fprintf(w, "PACKER    %s\n", strings.Join(rep.Packers, ", "))
	}
	fmt.Fprintf(w, "ENTROPY   %.2f bits/byte (whole file)\n", rep.FileEntropy)

	if len(rep.Sections) > 0 {
		label := "SECTIONS"
		switch rep.Format {
		case model.FormatOLE:
			label = "STREAMS"
		case model.FormatZIP:
			label = "ENTRIES"
		case model.FormatPDF:
			label = "PDF SUMMARY"
		case model.FormatLNK:
			label = "SHORTCUT METADATA"
		case model.FormatScript:
			label = "SCRIPT STATS"
		}
		fmt.Fprintln(w, "\n"+label)
		for _, s := range rep.Sections {
			epMark := " "
			if s.ContainsEntry {
				epMark = "*"
			}
			status := c(colGreen, "ok")
			if s.Anomaly != "" {
				status = c(colRed, "SUSPICIOUS") + " (" + s.Anomaly + ")"
			}
			fmt.Fprintf(w, "  %s %-10s entropy %4.2f   %s   raw 0x%-8x   %s\n",
				epMark, s.Name, s.Entropy, s.Permissions, s.RawSize, status)
		}
	}

	if len(rep.Imports) > 0 {
		fmt.Fprintf(w, "\nIMPORTS (%d functions)\n", len(rep.Imports))
		byLib := make(map[string][]string)
		var libOrder []string
		for _, imp := range rep.Imports {
			if _, ok := byLib[imp.Library]; !ok {
				libOrder = append(libOrder, imp.Library)
			}
			byLib[imp.Library] = append(byLib[imp.Library], imp.Name)
		}
		limitLibs := 6
		if len(libOrder) < limitLibs {
			limitLibs = len(libOrder)
		}
		for _, lib := range libOrder[:limitLibs] {
			fns := byLib[lib]
			if len(fns) > 6 {
				fns = append(fns[:6], fmt.Sprintf("... (+%d more)", len(fns)-6))
			}
			fmt.Fprintf(w, "  %s: %s\n", lib, strings.Join(fns, ", "))
		}
		if len(libOrder) > limitLibs {
			fmt.Fprintf(w, "  %s\n", c(colDim, fmt.Sprintf("... (+%d more libraries)", len(libOrder)-limitLibs)))
		}
	}

	if len(rep.Findings) > 0 {
		fmt.Fprintln(w, "\nFINDINGS")
		for _, f := range rep.Findings {
			tag := f.ID
			if f.Attack != "" {
				tag = "[" + f.Attack + "]"
			}
			sevColor := colCyan
			switch f.Severity {
			case model.SeverityHigh:
				sevColor = colRed
			case model.SeverityMedium:
				sevColor = colYellow
			}
			loc := ""
			if f.Section != "" || f.Offset != "" {
				loc = " (" + strings.TrimSpace(f.Section+" "+f.Offset) + ")"
			}
			fmt.Fprintf(w, "  %s %-28s %s%s\n", c(sevColor, fmt.Sprintf("%-12s", tag)), f.Title, f.Evidence, loc)
		}
	}

	if len(rep.Decoded) > 0 {
		fmt.Fprintln(w, "\nDECODED PAYLOADS")
		for _, dp := range rep.Decoded {
			fmt.Fprintf(w, "  [%s] (%s) %s\n", dp.Kind, dp.Source, truncate(dp.Decoded, 140))
		}
	}

	if len(rep.Children) > 0 {
		fmt.Fprintf(w, "\nNESTED FILES ANALYZED (%d)\n", len(rep.Children))
		for _, ch := range rep.Children {
			fmt.Fprintf(w, "  %-10s %3d/100  %-7s  %s\n", ch.Verdict, ch.Score, ch.Format, ch.Path)
		}
	}

	iocs := strs.FilterIOCs(rep.Strings)
	if len(iocs) > 0 {
		fmt.Fprintln(w, "\nSTRINGS OF INTEREST")
		max := 10
		if len(iocs) < max {
			max = len(iocs)
		}
		for _, s := range iocs[:max] {
			fmt.Fprintf(w, "  %-64s (%s, offset 0x%x)\n", truncate(s.Value, 64), s.Category, s.Offset)
		}
		if len(iocs) > max {
			fmt.Fprintf(w, "  %s\n", c(colDim, fmt.Sprintf("... (+%d more IOC strings)", len(iocs)-max)))
		}
	}

	vColor := colGreen
	switch rep.Verdict {
	case model.VerdictHighRisk:
		vColor = colRed
	case model.VerdictSuspicious:
		vColor = colYellow
	case model.VerdictLow:
		vColor = colCyan
	}
	fmt.Fprintf(w, "\nVERDICT   %s (score %d/100)\n", c(vColor, string(rep.Verdict)), rep.Score)
}

func RenderSummaryLine(w io.Writer, rep *model.Report) {
	fmt.Fprintf(w, "%-10s %3d/100  %-7s  %s\n", rep.Verdict, rep.Score, rep.Format, rep.File)
}

func RenderJSON(w io.Writer, rep *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// RenderSARIF emits a minimal SARIF 2.1.0 document suitable for CI and GitHub code scanning.
func RenderSARIF(w io.Writer, rep *model.Report) error {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifURI struct {
		URI string `json:"uri"`
	}
	type sarifPhys struct {
		ArtifactLocation sarifURI `json:"artifactLocation"`
	}
	type sarifLoc struct {
		PhysicalLocation sarifPhys `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   sarifMsg   `json:"message"`
		Locations []sarifLoc `json:"locations"`
	}
	type sarifDriver struct {
		Name string `json:"name"`
	}
	type sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type sarifDoc struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}

	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		level := "note"
		switch f.Severity {
		case model.SeverityHigh:
			level = "error"
		case model.SeverityMedium:
			level = "warning"
		}
		results = append(results, sarifResult{
			RuleID:  f.ID,
			Level:   level,
			Message: sarifMsg{Text: fmt.Sprintf("%s: %s", f.Title, f.Evidence)},
			Locations: []sarifLoc{{
				PhysicalLocation: sarifPhys{ArtifactLocation: sarifURI{URI: rep.File}},
			}},
		})
	}

	doc := sarifDoc{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "dissect"}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
