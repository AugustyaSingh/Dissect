package filetype

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"dissect/internal/model"
)

var (
	rePDFJS      = regexp.MustCompile(`/JavaScript\b|/JS\b`)
	rePDFOpenAct = regexp.MustCompile(`/OpenAction\b|/AA\b`)
	rePDFLaunch  = regexp.MustCompile(`/Launch\b`)
	rePDFEmbed   = regexp.MustCompile(`/EmbeddedFile\b`)
	rePDFEncrypt = regexp.MustCompile(`/Encrypt\b`)
	rePDFURI     = regexp.MustCompile(`/URI\b`)
	rePDFObj     = regexp.MustCompile(`\b\d+\s+\d+\s+obj\b`)
	rePDFStream  = regexp.MustCompile(`\bstream\r?\n`)
	rePDFPage    = regexp.MustCompile(`/Type\s*/Page\b`)
	rePDFVersion = regexp.MustCompile(`%PDF-(\d+\.\d+)`)
	rePDFObjStm  = regexp.MustCompile(`/ObjStm\b`)
)

func IsPDF(data []byte) bool {
	return len(data) >= 5 && bytes.HasPrefix(data, []byte("%PDF-"))
}

// ParsePDF statically inspects a PDF document for active content and dropper indicators.
func ParsePDF(data []byte, rep *model.Report) error {
	if !IsPDF(data) {
		return fmt.Errorf("not a PDF file")
	}
	ver := "unknown"
	if m := rePDFVersion.FindSubmatch(data[:min(len(data), 32)]); len(m) == 2 {
		ver = string(m[1])
	}

	objCount := len(rePDFObj.FindAllIndex(data, -1))
	streamCount := len(rePDFStream.FindAllIndex(data, -1))
	pageCount := len(rePDFPage.FindAllIndex(data, -1))
	jsCount := len(rePDFJS.FindAllIndex(data, -1))
	openCount := len(rePDFOpenAct.FindAllIndex(data, -1))
	launchCount := len(rePDFLaunch.FindAllIndex(data, -1))
	embedCount := len(rePDFEmbed.FindAllIndex(data, -1))
	encryptCount := len(rePDFEncrypt.FindAllIndex(data, -1))
	uriCount := len(rePDFURI.FindAllIndex(data, -1))
	objStmCount := len(rePDFObjStm.FindAllIndex(data, -1))

	rep.Format = model.FormatPDF
	rep.Magic = "PDF v" + ver
	rep.Header = model.HeaderInfo{
		Format:       model.FormatPDF,
		Subtype:      "PDF " + ver,
		SectionCount: 4,
	}

	rep.Sections = []model.Section{
		{Name: "Pages", VirtualSize: uint64(pageCount), Permissions: "PDF", Anomaly: "count"},
		{Name: "Objects", VirtualSize: uint64(objCount), Permissions: "PDF"},
		{Name: "Streams", VirtualSize: uint64(streamCount), Permissions: "PDF"},
		{Name: "URIs", VirtualSize: uint64(uriCount), Permissions: "PDF"},
	}

	if launchCount > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pdf-launch-action",
			Title:    "PDF contains /Launch action",
			Category: "execution",
			Attack:   "T1204.002",
			Severity: model.SeverityHigh,
			Weight:   30,
			Evidence: fmt.Sprintf("%d /Launch keyword(s) (can execute external programs)", launchCount),
		})
	}
	if jsCount > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pdf-javascript",
			Title:    "PDF contains embedded JavaScript",
			Category: "execution",
			Attack:   "T1059.007",
			Severity: model.SeverityHigh,
			Weight:   25,
			Evidence: fmt.Sprintf("%d /JavaScript or /JS keyword(s)", jsCount),
		})
	}
	if openCount > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pdf-open-action",
			Title:    "PDF contains automatic open/additional action",
			Category: "execution",
			Attack:   "T1204.002",
			Severity: model.SeverityMedium,
			Weight:   18,
			Evidence: fmt.Sprintf("%d /OpenAction or /AA keyword(s)", openCount),
		})
	}
	if embedCount > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pdf-embedded-file",
			Title:    "PDF contains embedded file(s)",
			Category: "dropper",
			Attack:   "T1027",
			Severity: model.SeverityMedium,
			Weight:   18,
			Evidence: fmt.Sprintf("%d /EmbeddedFile keyword(s)", embedCount),
		})
	}
	if encryptCount > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pdf-encrypted",
			Title:    "PDF is encrypted or password-protected",
			Category: "evasion",
			Attack:   "T1027",
			Severity: model.SeverityLow,
			Weight:   10,
			Evidence: fmt.Sprintf("%d /Encrypt keyword(s)", encryptCount),
		})
	}
	if objStmCount > 0 && (jsCount > 0 || openCount > 0 || launchCount > 0) {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "pdf-objstm-active",
			Title:    "Object streams combined with active content",
			Category: "evasion",
			Attack:   "T1027",
			Severity: model.SeverityLow,
			Weight:   8,
			Evidence: fmt.Sprintf("%d /ObjStm object(s) may hide compressed active actions", objStmCount),
		})
	}

	// Clean anomaly label on Pages row
	var notes []string
	if jsCount > 0 {
		notes = append(notes, fmt.Sprintf("%d JS", jsCount))
	}
	if openCount > 0 {
		notes = append(notes, fmt.Sprintf("%d auto-action", openCount))
	}
	if launchCount > 0 {
		notes = append(notes, fmt.Sprintf("%d launch", launchCount))
	}
	rep.Sections[0].Anomaly = strings.Join(notes, ", ")
	return nil
}
