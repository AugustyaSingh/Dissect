package archive

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"path"
	"strings"

	"dissect/internal/entropy"
	"dissect/internal/model"
	"dissect/internal/strs"
)

const (
	maxZIPEntries    = 512
	maxEntryRead     = 4 << 20  // 4 MiB per entry
	maxTotalDecomp   = 32 << 20 // 32 MiB total decompression cap (zip-bomb defense)
	maxStringScanCap = 64 << 10 // 64 KiB per text/rels/xml entry for IOC scanning
)

var riskyExts = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".com": true,
	".bat": true, ".cmd": true, ".ps1": true, ".vbs": true,
	".vbe": true, ".js": true, ".jse": true, ".hta": true,
	".lnk": true, ".iso": true, ".msi": true, ".sys": true,
}

var benignFirstExts = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".xls": true,
	".xlsx": true, ".txt": true, ".jpg": true, ".png": true,
}

type ExtractedEntry struct {
	Name string
	Data []byte
}

// ExtractEntries safely reads inner archive entries into memory for recursive scanning,
// enforcing strict entry count, per-entry, and total decompression caps.
func ExtractEntries(data []byte, maxEntries int, maxPerEntry, maxTotal int64) []ExtractedEntry {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	if maxEntries <= 0 {
		maxEntries = 16
	}
	if maxPerEntry <= 0 {
		maxPerEntry = 4 << 20
	}
	if maxTotal <= 0 {
		maxTotal = 16 << 20
	}

	var out []ExtractedEntry
	var total int64
	for _, f := range zr.File {
		if len(out) >= maxEntries || total >= maxTotal {
			break
		}
		if f.FileInfo().IsDir() || f.Flags&0x1 != 0 || f.UncompressedSize64 == 0 {
			continue
		}
		if int64(f.UncompressedSize64) > maxPerEntry {
			continue
		}
		remain := maxTotal - total
		limit := maxPerEntry
		if remain < limit {
			limit = remain
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		buf, err := io.ReadAll(io.LimitReader(rc, limit+1))
		_ = rc.Close()
		if err != nil || int64(len(buf)) > limit || len(buf) == 0 {
			continue
		}
		total += int64(len(buf))
		out = append(out, ExtractedEntry{Name: f.Name, Data: buf})
	}
	return out
}

func IsZIP(data []byte) bool {
	return len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04
}

// ParseZIP inspects ZIP-based archives (.zip, .docx, .xlsm, .jar, .apk) in memory
// with strict entry, decompression, and zip-bomb bounds.
func ParseZIP(data []byte, rep *model.Report) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}

	rep.Format = model.FormatZIP
	rep.Magic = "ZIP [504b0304]"
	rep.Header = model.HeaderInfo{
		Format:       model.FormatZIP,
		Subtype:      "ZIP Archive",
		SectionCount: len(zr.File),
	}

	var (
		hasManifest bool
		hasDex      bool
		hasJARMan   bool
		hasClass    bool
		hasWordXML  bool
		hasXLXML    bool
		hasPPTXML   bool
		totalRead   int64
		encCount    int
		macroHits   []string
		execHits    []string
		dblHits     []string
		slipHits    []string
		bombHits    []string
		extTargets  []string
	)

	limit := len(zr.File)
	if limit > maxZIPEntries {
		rep.Errors = append(rep.Errors, fmt.Sprintf("zip entries capped at %d (total %d)", maxZIPEntries, len(zr.File)))
		limit = maxZIPEntries
	}

	for _, f := range zr.File[:limit] {
		low := strings.ToLower(f.Name)
		if low == "androidmanifest.xml" {
			hasManifest = true
		} else if low == "classes.dex" {
			hasDex = true
		} else if low == "meta-inf/manifest.mf" {
			hasJARMan = true
		} else if strings.HasSuffix(low, ".class") {
			hasClass = true
		} else if strings.HasPrefix(low, "word/") {
			hasWordXML = true
		} else if strings.HasPrefix(low, "xl/") {
			hasXLXML = true
		} else if strings.HasPrefix(low, "ppt/") {
			hasPPTXML = true
		}

		var notes []string
		if strings.Contains(f.Name, "../") || strings.Contains(f.Name, `..\`) || strings.HasPrefix(f.Name, "/") {
			notes = append(notes, "path traversal")
			slipHits = append(slipHits, f.Name)
		}

		isEnc := f.Flags&0x1 != 0
		if isEnc {
			notes = append(notes, "encrypted")
			encCount++
		}

		if strings.HasSuffix(low, "vbaproject.bin") {
			notes = append(notes, "VBA macro")
			macroHits = append(macroHits, f.Name)
		}

		base := strings.ToLower(path.Base(f.Name))
		ext := path.Ext(base)
		if riskyExts[ext] {
			notes = append(notes, "executable/script")
			execHits = append(execHits, f.Name)
			stem := strings.TrimSuffix(base, ext)
			if benignFirstExts[path.Ext(stem)] {
				notes = append(notes, "double extension")
				dblHits = append(dblHits, f.Name)
			}
		}

		if f.CompressedSize64 > 0 && f.UncompressedSize64 > 10<<20 && f.UncompressedSize64/f.CompressedSize64 > 100 {
			notes = append(notes, "high ratio (zip bomb?)")
			bombHits = append(bombHits, f.Name)
		}

		var ent float64
		if !isEnc && !f.FileInfo().IsDir() && totalRead < maxTotalDecomp && f.UncompressedSize64 > 0 {
			rc, err := f.Open()
			if err == nil {
				capRead := int64(maxEntryRead)
				if remain := maxTotalDecomp - totalRead; remain < capRead {
					capRead = remain
				}
				buf, _ := io.ReadAll(io.LimitReader(rc, capRead))
				_ = rc.Close()
				totalRead += int64(len(buf))
				if len(buf) > 0 {
					ent = entropy.Shannon(buf)
					// Scan small XML/rels/script entries for IOCs and external template injection.
					if len(buf) <= maxStringScanCap && (strings.HasSuffix(low, ".rels") || strings.HasSuffix(low, ".xml") || riskyExts[ext]) {
						text := string(buf)
						if strings.HasSuffix(low, ".rels") && strings.Contains(strings.ToLower(text), `targetmode="external"`) && strings.Contains(strings.ToLower(text), "http") {
							notes = append(notes, "external template")
							extTargets = append(extTargets, f.Name)
						}
						secName := f.Name
						found := strs.Extract(buf, 6, func(uint64) string { return secName })
						for _, sm := range found {
							if sm.Category != "" && len(rep.Strings) < 2000 {
								rep.Strings = append(rep.Strings, sm)
							}
						}
					}
				}
			}
		}

		perms := "CMP"
		if isEnc {
			perms = "ENC"
		}
		rep.Sections = append(rep.Sections, model.Section{
			Name:        f.Name,
			RawSize:     f.CompressedSize64,
			VirtualSize: f.UncompressedSize64,
			Permissions: perms,
			Entropy:     ent,
			Anomaly:     strings.Join(notes, ", "),
		})
	}

	switch {
	case hasManifest && hasDex:
		rep.Header.Subtype = "Android APK"
	case hasJARMan && hasClass:
		rep.Header.Subtype = "Java JAR"
	case hasWordXML:
		rep.Header.Subtype = "OOXML Word Document"
	case hasXLXML:
		rep.Header.Subtype = "OOXML Excel Workbook"
	case hasPPTXML:
		rep.Header.Subtype = "OOXML PowerPoint"
	}

	if len(macroHits) > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "zip-vba-macros",
			Title:    "Office document contains VBA macros",
			Category: "macro",
			Attack:   "T1204.002",
			Severity: model.SeverityHigh,
			Weight:   28,
			Evidence: strings.Join(macroHits, ", "),
		})
	}
	if len(extTargets) > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "zip-external-template",
			Title:    "Office external template/resource reference",
			Category: "network",
			Attack:   "T1221",
			Severity: model.SeverityHigh,
			Weight:   30,
			Evidence: strings.Join(extTargets, ", "),
		})
	}
	if len(dblHits) > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "zip-double-extension",
			Title:    "Archive contains double-extension executable",
			Category: "masquerading",
			Attack:   "T1036.007",
			Severity: model.SeverityHigh,
			Weight:   30,
			Evidence: strings.Join(dblHits, ", "),
		})
	} else if len(execHits) > 0 {
		show := execHits
		if len(show) > 5 {
			show = show[:5]
		}
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "zip-embedded-exec",
			Title:    "Archive contains executable or script file(s)",
			Category: "dropper",
			Attack:   "T1204.002",
			Severity: model.SeverityMedium,
			Weight:   15,
			Evidence: strings.Join(show, ", "),
		})
	}
	if encCount > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "zip-encrypted-entries",
			Title:    "Archive contains password-encrypted entries",
			Category: "evasion",
			Attack:   "T1027",
			Severity: model.SeverityLow,
			Weight:   10,
			Evidence: fmt.Sprintf("%d encrypted entry(ies) cannot be inspected statically", encCount),
		})
	}
	if len(slipHits) > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "zip-path-traversal",
			Title:    "Archive contains path traversal entry (Zip Slip)",
			Category: "exploit",
			Severity: model.SeverityHigh,
			Weight:   28,
			Evidence: strings.Join(slipHits, ", "),
		})
	}
	if len(bombHits) > 0 {
		rep.Findings = append(rep.Findings, model.Finding{
			ID:       "zip-high-ratio",
			Title:    "Extreme compression ratio (possible zip bomb)",
			Category: "structure",
			Severity: model.SeverityMedium,
			Weight:   15,
			Evidence: strings.Join(bombHits, ", "),
		})
	}
	return nil
}
