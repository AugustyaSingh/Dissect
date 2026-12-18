package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"dissect/internal/archive"
	"dissect/internal/deobf"
	"dissect/internal/disasm"
	"dissect/internal/elf"
	"dissect/internal/entropy"
	"dissect/internal/filetype"
	"dissect/internal/fingerprint"
	"dissect/internal/model"
	"dissect/internal/pe"
	"dissect/internal/rules"
	"dissect/internal/score"
	"dissect/internal/strs"
)

type Options struct {
	MinStringLen int
	Rules        []rules.Rule
}

// ScanFile executes the full static analysis pipeline without executing the target.
func ScanFile(path string, opts Options) (*model.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return ScanBytes(path, data, opts), nil
}

// ScanBytes runs the pipeline over raw bytes.
func ScanBytes(name string, data []byte, opts Options) *model.Report {
	return scanBytesDepth(name, data, opts, 0)
}

const maxArchiveDepth = 2

func scanBytesDepth(name string, data []byte, opts Options, depth int) *model.Report {
	if opts.MinStringLen < 3 {
		opts.MinStringLen = 4
	}
	rep := &model.Report{
		File:        name,
		Size:        int64(len(data)),
		Format:      model.FormatUnknown,
		Hashes:      fingerprint.ComputeHashes(data),
		FileEntropy: entropy.Shannon(data),
	}

	// Stage 1-2: Identify and parse structure
	isArchive := false
	switch {
	case pe.IsPE(data):
		if err := pe.Parse(data, rep); err != nil {
			rep.Errors = append(rep.Errors, "pe: "+err.Error())
		}
	case elf.IsELF(data):
		if err := elf.Parse(data, rep); err != nil {
			rep.Errors = append(rep.Errors, "elf: "+err.Error())
		}
	case archive.IsOLE(data):
		isArchive = true
		if err := archive.ParseOLE(data, rep); err != nil {
			rep.Errors = append(rep.Errors, "ole: "+err.Error())
		}
	case archive.IsZIP(data):
		isArchive = true
		if err := archive.ParseZIP(data, rep); err != nil {
			rep.Errors = append(rep.Errors, "zip: "+err.Error())
		}
	case filetype.IsPDF(data):
		isArchive = true
		if err := filetype.ParsePDF(data, rep); err != nil {
			rep.Errors = append(rep.Errors, "pdf: "+err.Error())
		}
	case filetype.IsLNK(data):
		isArchive = true
		if err := filetype.ParseLNK(data, rep); err != nil {
			rep.Errors = append(rep.Errors, "lnk: "+err.Error())
		}
	default:
		if label, ok := filetype.IsScript(name, data); ok {
			isArchive = true
			if err := filetype.ParseScript(name, data, label, rep); err != nil {
				rep.Errors = append(rep.Errors, "script: "+err.Error())
			}
		} else {
			rep.Magic = detectMagic(data)
			rep.Header.Format = model.FormatUnknown
			return rep
		}
	}

	// Stage 3: Strings and IOC classification (ZIP already extracted bounded entry IOCs)
	if rep.Format != model.FormatZIP {
		rep.Strings = strs.Extract(data, opts.MinStringLen, rep.SectionByOffset)
	}

	// Stage 4: Fingerprint (imphash, packers, runtimes)
	if rep.Format == model.FormatPE {
		rep.Hashes.Imphash = fingerprint.Imphash(rep.Imports)
	}
	if !isArchive {
		rep.Packers = fingerprint.DetectPackers(data, rep)
		rep.Runtimes = fingerprint.DetectRuntimes(data, rep)
	}

	// Stage 4.5: Entry-point disassembly, pattern analysis, and function count
	if rep.Header.EntryPointRVA != 0 {
		if dRes, err := disasm.DisassembleEntry(data, rep, disasm.DefaultMaxInsns); err == nil {
			rep.EntryDisasm = dRes.Instructions
			rep.Findings = append(rep.Findings, disasm.AnalyzeEntryPatterns(dRes, rep)...)
		}
		if funcs, pdataCount, err := disasm.DiscoverFunctions(data, rep, disasm.DefaultMaxFuncs); err == nil {
			rep.FunctionCount = len(funcs)
			rep.PDataCount = pdataCount
		}
	}

	// Stage 4.7: Automatic Base64 / UTF-16LE payload decoding (PowerShell -enc, FromBase64String)
	var textSources []struct {
		src  string
		text string
	}
	if rep.Format == model.FormatScript || rep.Format == model.FormatPDF {
		if len(data) <= 2<<20 {
			textSources = append(textSources, struct{ src, text string }{src: name, text: string(data)})
		}
	}
	for _, s := range rep.Strings {
		if len(s.Value) >= 20 {
			textSources = append(textSources, struct{ src, text string }{src: fmt.Sprintf("offset 0x%x", s.Offset), text: s.Value})
		}
	}
	if rep.Format == model.FormatLNK {
		for _, sec := range rep.Sections {
			textSources = append(textSources, struct{ src, text string }{src: "lnk", text: sec.Name})
		}
	}
	seenDecoded := map[string]bool{}
	for _, ts := range textSources {
		if len(rep.Decoded) >= 10 {
			break
		}
		for _, dp := range deobf.ExtractDecoded(ts.text, ts.src) {
			if seenDecoded[dp.Decoded] || len(rep.Decoded) >= 10 {
				continue
			}
			seenDecoded[dp.Decoded] = true
			rep.Decoded = append(rep.Decoded, dp)
			// Re-scan decoded text for ATT&CK behaviors and IOCs.
			rep.Findings = append(rep.Findings, filetype.ScanDecodedText(dp.Decoded, dp.Source)...)
			for _, sm := range strs.Extract([]byte(dp.Decoded), 6, func(uint64) string { return "decoded" }) {
				if sm.Category != "" && len(rep.Strings) < 2000 {
					rep.Strings = append(rep.Strings, sm)
				}
			}
		}
	}

	// Stage 4.8: Recursive in-memory scanning of nested ZIP contents (depth-capped)
	if rep.Format == model.FormatZIP && depth < maxArchiveDepth {
		entries := archive.ExtractEntries(data, 16, 4<<20, 16<<20)
		for _, ent := range entries {
			if !isAnalyzablePayload(ent.Name, ent.Data) {
				continue
			}
			child := scanBytesDepth(ent.Name, ent.Data, opts, depth+1)
			cs := model.ChildSummary{
				Path:    ent.Name,
				Format:  child.Format,
				Subtype: child.Header.Subtype,
				SHA256:  child.Hashes.SHA256,
				Size:    child.Size,
				Score:   child.Score,
				Verdict: child.Verdict,
			}
			for _, cf := range child.Findings {
				if len(cs.TopFindings) < 4 {
					cs.TopFindings = append(cs.TopFindings, cf.Title)
				}
				if cf.Severity == model.SeverityHigh || cf.Severity == model.SeverityMedium {
					rep.Findings = append(rep.Findings, model.Finding{
						ID:       "nested-" + cf.ID,
						Title:    fmt.Sprintf("[nested] %s", cf.Title),
						Category: cf.Category,
						Attack:   cf.Attack,
						Severity: cf.Severity,
						Weight:   cf.Weight,
						Section:  ent.Name,
						Offset:   cf.Offset,
						Evidence: cf.Evidence,
					})
				}
			}
			// Bubble decoded payloads from nested scripts/shortcuts so analysts see them immediately.
			for _, dp := range child.Decoded {
				if seenDecoded[dp.Decoded] || len(rep.Decoded) >= 10 {
					continue
				}
				seenDecoded[dp.Decoded] = true
				dp.Source = ent.Name + " (" + dp.Source + ")"
				rep.Decoded = append(rep.Decoded, dp)
			}
			rep.Children = append(rep.Children, cs)
		}
	}

	// Stage 5: Rule evaluation + extension vs. magic-byte mismatch check
	if len(opts.Rules) > 0 {
		matched := rules.Evaluate(opts.Rules, rep)
		rep.Findings = append(rep.Findings, matched...)
	}
	if f := checkExtensionMismatch(name, rep.Format); f != nil {
		rep.Findings = append(rep.Findings, *f)
	}

	// Stage 6: Attach plain-English explanations, score, and verdict
	score.AttachExplanations(rep)
	rep.Score, rep.Verdict = score.Compute(rep)
	return rep
}

func isAnalyzablePayload(name string, data []byte) bool {
	if pe.IsPE(data) || elf.IsELF(data) || archive.IsOLE(data) || archive.IsZIP(data) ||
		filetype.IsPDF(data) || filetype.IsLNK(data) {
		return true
	}
	_, ok := filetype.IsScript(name, data)
	return ok
}

var allowedExts = map[model.Format]map[string]bool{
	model.FormatPE: {
		".exe": true, ".dll": true, ".sys": true, ".ocx": true, ".scr": true,
		".cpl": true, ".efi": true, ".pyd": true, ".drv": true, ".mui": true,
		".tsp": true, ".ax": true, ".acm": true, ".ime": true, ".bin": true,
		".com": true, ".node": true, "": true,
	},
	model.FormatELF: {
		".elf": true, ".so": true, ".o": true, ".bin": true, ".out": true,
		".axf": true, ".ko": true, ".node": true, "": true,
	},
	model.FormatOLE: {
		".msi": true, ".msp": true, ".mst": true, ".doc": true, ".dot": true,
		".xls": true, ".xlt": true, ".ppt": true, ".pot": true, ".msg": true,
		".oft": true, ".ole": true, ".bin": true, "": true,
	},
	model.FormatZIP: {
		".zip": true, ".docx": true, ".docm": true, ".dotx": true, ".dotm": true,
		".xlsx": true, ".xlsm": true, ".xltx": true, ".xltm": true, ".pptx": true,
		".pptm": true, ".jar": true, ".war": true, ".ear": true, ".apk": true,
		".aab": true, ".xpi": true, ".whl": true, ".nupkg": true, ".vsix": true,
		".epub": true, ".odt": true, ".ods": true, ".odp": true, ".kmz": true,
		".crx": true, ".msix": true, ".appx": true, ".zipx": true, "": true,
	},
	model.FormatPDF: {
		".pdf": true, "": true,
	},
	model.FormatLNK: {
		".lnk": true, "": true,
	},
}

var docOrMediaExts = map[string]bool{
	".pdf": true, ".txt": true, ".csv": true, ".jpg": true, ".jpeg": true,
	".png": true, ".gif": true, ".bmp": true, ".webp": true, ".mp3": true,
	".mp4": true, ".wav": true, ".doc": true, ".docx": true, ".xls": true,
	".xlsx": true, ".ppt": true, ".pptx": true, ".rtf": true, ".html": true,
	".htm": true,
}

func checkExtensionMismatch(name string, format model.Format) *model.Finding {
	allowed, ok := allowedExts[format]
	if !ok {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(name))
	if allowed[ext] {
		return nil
	}
	// Versioned Linux shared libraries like libfoo.so.6 are valid ELF files.
	if format == model.FormatELF && strings.Contains(strings.ToLower(filepath.Base(name)), ".so.") {
		return nil
	}
	sev := model.SeverityMedium
	weight := 18
	if (format == model.FormatPE || format == model.FormatELF || format == model.FormatLNK) && docOrMediaExts[ext] {
		sev = model.SeverityHigh
		weight = 28
	}
	return &model.Finding{
		ID:       "ext-magic-mismatch",
		Title:    "File extension does not match actual format",
		Category: "masquerading",
		Attack:   "T1036.008",
		Severity: sev,
		Weight:   weight,
		Evidence: fmt.Sprintf("extension %q disagrees with detected format %s", ext, format),
	}
}

func detectMagic(data []byte) string {
	if len(data) == 0 {
		return "empty"
	}
	hexPrefix := func(n int) string {
		if len(data) < n {
			n = len(data)
		}
		return fmt.Sprintf("%x", data[:n])
	}
	switch {
	case len(data) >= 8 && string(data[:8]) == "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
		return "OLE/CFB container (MSI/DOC/XLS) [" + hexPrefix(4) + "]"
	case len(data) >= 4 && string(data[:4]) == "PK\x03\x04":
		return "ZIP archive (ZIP/DOCX/JAR/APK) [" + hexPrefix(4) + "]"
	case len(data) >= 4 && string(data[:4]) == "%PDF":
		return "PDF document [" + hexPrefix(4) + "]"
	case len(data) >= 6 && string(data[:6]) == "7z\xbc\xaf\x27\x1c":
		return "7-Zip archive [" + hexPrefix(4) + "]"
	case len(data) >= 4 && string(data[:4]) == "Rar!":
		return "RAR archive [" + hexPrefix(4) + "]"
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		return "GZIP archive [" + hexPrefix(4) + "]"
	case len(data) >= 4 && (string(data[:4]) == "\xfe\xed\xfa\xcf" || string(data[:4]) == "\xcf\xfa\xed\xfe" || string(data[:4]) == "\xca\xfe\xba\xbe"):
		return "Mach-O binary [" + hexPrefix(4) + "]"
	case len(data) >= 2 && data[0] == '#' && data[1] == '!':
		return "script (shebang)"
	}
	return hexPrefix(4)
}
