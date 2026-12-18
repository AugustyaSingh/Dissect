package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"dissect/internal/diff"
	"dissect/internal/disasm"
	"dissect/internal/engine"
	"dissect/internal/history"
	"dissect/internal/intel"
	"dissect/internal/model"
	"dissect/internal/report"
	"dissect/internal/rules"
	"dissect/internal/sandbox"
	"dissect/internal/strs"
	"dissect/internal/ui"
	"dissect/internal/watch"
)

var version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		// When built/launched as dissect-app.exe (GUI subsystem), open the desktop UI directly.
		base := strings.ToLower(filepath.Base(os.Args[0]))
		if strings.HasPrefix(base, "dissect-app") {
			if err := cmdUI(nil); err != nil {
				os.Exit(1)
			}
			return
		}
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "version", "--version", "-v":
		fmt.Printf("dissect %s\n", version)
		return
	case "scan":
		err = cmdScan(args)
	case "headers":
		err = cmdHeaders(args)
	case "sections":
		err = cmdSections(args)
	case "imports":
		err = cmdImports(args)
	case "strings":
		err = cmdStrings(args)
	case "hash":
		err = cmdHash(args)
	case "rules":
		err = cmdRules(args)
	case "history":
		err = cmdHistory(args)
	case "watch":
		err = cmdWatch(args)
	case "ui":
		err = cmdUI(args)
	case "disasm":
		err = cmdDisasm(args)
	case "intel":
		err = cmdIntel(args)
	case "diff":
		err = cmdDiff(args)
	case "sandbox":
		err = cmdSandbox(args)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		err = fmt.Errorf("unknown subcommand %q", cmd)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`usage: dissect <command> [args]

commands:
  scan <file> [--json|--sarif] [--save] [--intel] [--no-color] [--rules <dir>] [--min-len N]
  scan <dir> --recursive [--workers N] [--save] [--rules <dir>]
  headers <file>
  sections <file>
  imports <file>
  strings <file> [--iocs] [--min-len N]
  hash <file>
  rules list [--rules <dir>]
  rules test <rule.yml> <file>
  history list [--file <history.jsonl>]
  history cluster [--file <history.jsonl>]
  watch <dir> [--notify] [--report-dir <dir>] [--rules <dir>]
  disasm <file> [--count N] [--rva 0xADDR] [--functions]
  intel <file|sha256>
  diff <fileA> <fileB> [--json] [--rules <dir>]
  sandbox <file> [--out <path.wsb>]
  ui [--addr 127.0.0.1:8765] [--no-open] [--rules <dir>]
  version`)
}

func parseFlags(args []string) (pos []string, flags map[string]string) {
	flags = make(map[string]string)
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			pos = append(pos, a)
			continue
		}
		key := strings.TrimPrefix(a, "--")
		if eq := strings.IndexByte(key, '='); eq >= 0 {
			flags[key[:eq]] = key[eq+1:]
			continue
		}
		switch key {
		case "rules", "min-len", "workers", "file", "report-dir", "addr", "count", "rva", "out":
			if i+1 < len(args) {
				i++
				flags[key] = args[i]
			} else {
				flags[key] = ""
			}
		default:
			flags[key] = "true"
		}
	}
	return pos, flags
}

func loadRules(dir string) ([]rules.Rule, error) {
	if dir != "" {
		return rules.LoadDir(dir)
	}
	if _, err := os.Stat("rules"); err == nil {
		return rules.LoadDir("rules")
	}
	return rules.LoadDefault()
}

func parseIntFlag(flags map[string]string, key string, def int) int {
	v, ok := flags[key]
	if !ok || v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func cmdScan(args []string) error {
	pos, flags := parseFlags(args)
	if len(pos) != 1 {
		return fmt.Errorf("usage: dissect scan <file|dir> [flags]")
	}
	target := pos[0]
	rs, err := loadRules(flags["rules"])
	if err != nil {
		return err
	}
	opts := engine.Options{
		MinStringLen: parseIntFlag(flags, "min-len", 4),
		Rules:        rs,
	}
	saveHist := flags["save"] == "true"

	info, err := os.Stat(target)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return scanDir(target, flags["recursive"] == "true", parseIntFlag(flags, "workers", runtime.NumCPU()), opts, saveHist)
	}

	rep, err := engine.ScanFile(target, opts)
	if err != nil {
		return err
	}
	if rep.Format == model.FormatUnknown {
		fmt.Printf("FILE      %s   (unsupported format, magic %s)\n", rep.File, rep.Magic)
		return nil
	}
	if saveHist {
		if err := history.Append(history.DefaultPath(), history.FromReport(rep)); err != nil {
			fmt.Fprintf(os.Stderr, "warning: save history: %v\n", err)
		}
	}

	switch {
	case flags["json"] == "true":
		return report.RenderJSON(os.Stdout, rep)
	case flags["sarif"] == "true":
		return report.RenderSARIF(os.Stdout, rep)
	default:
		report.RenderText(os.Stdout, rep, flags["no-color"] != "true")
		if flags["intel"] == "true" || flags["vt"] == "true" {
			fmt.Println()
			printIntel(rep.Hashes.SHA256)
		}
		return nil
	}
}

func scanDir(root string, recursive bool, workers int, opts engine.Options, saveHist bool) error {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if !recursive && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		files = append(files, p)
		return nil
	})
	if err != nil {
		return err
	}
	if workers < 1 {
		workers = 1
	}

	jobs := make(chan string, workers*2)
	results := make(chan *model.Report, workers*2)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				rep, err := engine.ScanFile(p, opts)
				if err != nil {
					continue
				}
				results <- rep
			}
		}()
	}

	go func() {
		for _, f := range files {
			jobs <- f
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	for rep := range results {
		report.RenderSummaryLine(os.Stdout, rep)
		if saveHist && rep.Format != model.FormatUnknown {
			_ = history.Append(history.DefaultPath(), history.FromReport(rep))
		}
	}
	return nil
}

func cmdHeaders(args []string) error {
	pos, _ := parseFlags(args)
	if len(pos) != 1 {
		return fmt.Errorf("usage: dissect headers <file>")
	}
	rep, err := engine.ScanFile(pos[0], engine.Options{})
	if err != nil {
		return err
	}
	h := rep.Header
	fmt.Printf("FILE        %s\n", rep.File)
	fmt.Printf("FORMAT      %s %s\n", h.Format, h.Subtype)
	fmt.Printf("MACHINE     %s\n", h.Machine)
	if h.Subsystem != "" {
		fmt.Printf("SUBSYSTEM   %s\n", h.Subsystem)
	}
	if h.PEOffset != 0 {
		fmt.Printf("PE OFFSET   0x%x\n", h.PEOffset)
	}
	fmt.Printf("SECTIONS    %d\n", h.SectionCount)
	fmt.Printf("ENTRY RVA   0x%x", h.EntryPointRVA)
	if h.EntryPointSec != "" {
		fmt.Printf(" (%s, offset 0x%x)", h.EntryPointSec, h.EntryPointOffset)
	}
	fmt.Println()
	if h.ImageBase != 0 {
		fmt.Printf("IMAGE BASE  0x%x\n", h.ImageBase)
	}
	if !h.Timestamp.IsZero() {
		fmt.Printf("TIMESTAMP   %s\n", h.Timestamp.Format("2006-01-02 15:04:05 UTC"))
	}
	if h.Format == model.FormatPE {
		fmt.Printf("ASLR/DEP    %v / %v\n", h.HasASLR, h.HasDEP)
		fmt.Printf("SEC DIR     %v (verified=%v)\n", h.HasSecurityDir, h.IsSigned)
		if h.HasTLS {
			fmt.Printf("TLS         %d callback(s)\n", h.TLSCallbacks)
		}
		if h.OverlaySize > 0 {
			fmt.Printf("OVERLAY     %d bytes at 0x%x\n", h.OverlaySize, h.OverlayOffset)
		}
	}
	return nil
}

func cmdSections(args []string) error {
	pos, _ := parseFlags(args)
	if len(pos) != 1 {
		return fmt.Errorf("usage: dissect sections <file>")
	}
	rep, err := engine.ScanFile(pos[0], engine.Options{})
	if err != nil {
		return err
	}
	fmt.Printf("%-10s %-10s %-10s %-10s %-10s %-4s %-7s %s\n",
		"NAME", "VADDR", "VSIZE", "RAWOFF", "RAWSIZE", "PERM", "ENTROPY", "NOTES")
	for _, s := range rep.Sections {
		ep := ""
		if s.ContainsEntry {
			ep = "[EP] "
		}
		fmt.Printf("%-10s 0x%-8x 0x%-8x 0x%-8x 0x%-8x %-4s %6.2f  %s%s\n",
			s.Name, s.VirtualAddress, s.VirtualSize, s.RawOffset, s.RawSize, s.Permissions, s.Entropy, ep, s.Anomaly)
	}
	return nil
}

func cmdImports(args []string) error {
	pos, _ := parseFlags(args)
	if len(pos) != 1 {
		return fmt.Errorf("usage: dissect imports <file>")
	}
	rep, err := engine.ScanFile(pos[0], engine.Options{})
	if err != nil {
		return err
	}
	for _, imp := range rep.Imports {
		fmt.Printf("%-24s %s\n", imp.Library, imp.Name)
	}
	return nil
}

func cmdStrings(args []string) error {
	pos, flags := parseFlags(args)
	if len(pos) != 1 {
		return fmt.Errorf("usage: dissect strings <file> [--iocs] [--min-len N]")
	}
	opts := engine.Options{MinStringLen: parseIntFlag(flags, "min-len", 4)}
	rep, err := engine.ScanFile(pos[0], opts)
	if err != nil {
		return err
	}
	list := rep.Strings
	if flags["iocs"] == "true" {
		list = strs.FilterIOCs(list)
	}
	for _, s := range list {
		cat := s.Category
		if cat == "" {
			cat = s.Encoding
		}
		fmt.Printf("0x%-8x [%-9s] %s\n", s.Offset, cat, s.Value)
	}
	return nil
}

func cmdHash(args []string) error {
	pos, _ := parseFlags(args)
	if len(pos) != 1 {
		return fmt.Errorf("usage: dissect hash <file>")
	}
	rep, err := engine.ScanFile(pos[0], engine.Options{})
	if err != nil {
		return err
	}
	fmt.Printf("MD5       %s\n", rep.Hashes.MD5)
	fmt.Printf("SHA-1     %s\n", rep.Hashes.SHA1)
	fmt.Printf("SHA-256   %s\n", rep.Hashes.SHA256)
	if rep.Hashes.Imphash != "" {
		fmt.Printf("IMPHASH   %s\n", rep.Hashes.Imphash)
	}
	if rep.Hashes.RichHash != "" {
		fmt.Printf("RICH HASH %s\n", rep.Hashes.RichHash)
	}
	return nil
}

func cmdRules(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: dissect rules <list|test> [args]")
	}
	switch args[0] {
	case "list":
		_, flags := parseFlags(args[1:])
		rs, err := loadRules(flags["rules"])
		if err != nil {
			return err
		}
		for _, r := range rs {
			fmt.Printf("%-26s %-10s %-7s w=%-3d %s\n", r.ID, r.Attack, r.Severity, r.Weight, r.Title)
		}
		return nil
	case "test":
		pos, _ := parseFlags(args[1:])
		if len(pos) != 2 {
			return fmt.Errorf("usage: dissect rules test <rule.yml> <file>")
		}
		rs, err := rules.LoadFile(pos[0])
		if err != nil {
			return err
		}
		rep, err := engine.ScanFile(pos[1], engine.Options{Rules: rs})
		if err != nil {
			return err
		}
		matched := rules.Evaluate(rs, rep)
		if len(matched) == 0 {
			fmt.Println("no rules matched")
			return nil
		}
		for _, f := range matched {
			fmt.Printf("[%s] %s: %s\n", f.ID, f.Title, f.Evidence)
		}
		return nil
	default:
		return fmt.Errorf("unknown rules action %q", args[0])
	}
}

func cmdHistory(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: dissect history <list|cluster> [--file <path>]")
	}
	_, flags := parseFlags(args[1:])
	histPath := flags["file"]
	if histPath == "" {
		histPath = history.DefaultPath()
	}
	entries, err := history.Load(histPath)
	if err != nil {
		return err
	}

	switch args[0] {
	case "list":
		if len(entries) == 0 {
			fmt.Printf("no scan history at %s\n", histPath)
			return nil
		}
		for _, e := range entries {
			sh := e.SHA256
			if len(sh) > 12 {
				sh = sh[:12]
			}
			fmt.Printf("%s  %-10s %3d/100  %-4s  %s  %s\n",
				e.Timestamp.Format("2006-01-02 15:04"), e.Verdict, e.Score, e.Format, sh, e.File)
		}
		return nil
	case "cluster":
		clusters := history.FindClusters(entries)
		if len(clusters) == 0 {
			fmt.Println("no shared imphash or section hash clusters found")
			return nil
		}
		for _, c := range clusters {
			fmt.Printf("%s %s (%d samples)\n", c.Kind, c.Key, len(c.Entries))
			for _, e := range c.Entries {
				sh := e.SHA256
				if len(sh) > 12 {
					sh = sh[:12]
				}
				fmt.Printf("  - %s (%s, %d/100)\n", e.File, sh, e.Score)
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown history action %q", args[0])
	}
}

func cmdWatch(args []string) error {
	pos, flags := parseFlags(args)
	if len(pos) != 1 {
		return fmt.Errorf("usage: dissect watch <dir> [--notify] [--report-dir <dir>] [--rules <dir>]")
	}
	rs, err := loadRules(flags["rules"])
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return watch.Run(ctx, watch.Options{
		Dir:         pos[0],
		Interval:    2 * time.Second,
		HistoryPath: history.DefaultPath(),
		ReportDir:   flags["report-dir"],
		Notify:      flags["notify"] == "true",
		EngineOpts:  engine.Options{MinStringLen: 4, Rules: rs},
	})
}

func cmdUI(args []string) error {
	_, flags := parseFlags(args)
	addr := flags["addr"]
	if addr == "" {
		addr = "127.0.0.1:8765"
	}
	rs, err := loadRules(flags["rules"])
	if err != nil {
		return err
	}
	srv, err := ui.NewServer(addr, "", engine.Options{MinStringLen: 4, Rules: rs}, history.DefaultPath())
	if err != nil {
		return err
	}
	srv.SetVersion(version)
	return srv.ListenAndServeOptions(flags["no-open"] != "true")
}

func cmdDisasm(args []string) error {
	pos, flags := parseFlags(args)
	if len(pos) != 1 {
		return fmt.Errorf("usage: dissect disasm <file> [--count N] [--rva 0xADDR] [--functions]")
	}
	data, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	rep := engine.ScanBytes(pos[0], data, engine.Options{})
	if rep.Format == model.FormatUnknown {
		return fmt.Errorf("unsupported binary format (magic %s)", rep.Magic)
	}

	if flags["functions"] == "true" {
		funcs, pdataCount, err := disasm.DiscoverFunctions(data, rep, 256)
		if err != nil {
			return err
		}
		fmt.Printf("FUNCTIONS (%d discovered via recursive descent, %d .pdata entries)\n", len(funcs), pdataCount)
		fmt.Printf("%-12s %-12s %-8s %-14s %-6s %-6s %s\n", "START_RVA", "END_RVA", "SIZE", "SOURCE", "INSNS", "RET", "NAME/CALLS")
		for _, fn := range funcs {
			extra := fn.Name
			if extra == "" && len(fn.Calls) > 0 {
				extra = fmt.Sprintf("%d call(s)", len(fn.Calls))
			}
			fmt.Printf("0x%-10x 0x%-10x %-8d %-14s %-6d %-6v %s\n",
				fn.StartRVA, fn.EndRVA, fn.Size, fn.Source, fn.InsnCount, fn.HasRet, extra)
		}
		return nil
	}

	count := parseIntFlag(flags, "count", disasm.DefaultMaxInsns)
	startRVA := rep.Header.EntryPointRVA
	if rawRVA := flags["rva"]; rawRVA != "" {
		v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(rawRVA), "0x"), 16, 64)
		if err != nil {
			return fmt.Errorf("invalid --rva %q: %w", rawRVA, err)
		}
		startRVA = v
	}

	res, err := disasm.DisassembleAt(data, rep, startRVA, count)
	if err != nil {
		return err
	}
	fmt.Printf("DISASM %s (%s, section %s, RVA 0x%x, VA 0x%x, file offset 0x%x)\n",
		pos[0], res.Arch, res.Section, res.StartRVA, res.StartVA, res.StartOffset)
	for _, insn := range res.Instructions {
		ann := ""
		if insn.Annotation != "" {
			ann = "  ; -> " + insn.Annotation
		}
		fmt.Printf("  0x%-12x  %-22s  %s%s\n", insn.VA, insn.Bytes, insn.Text, ann)
	}
	if res.DecodeErrors > 0 {
		fmt.Printf("\ndecode errors: %d/%d\n", res.DecodeErrors, len(res.Instructions))
	}
	return nil
}

func cmdIntel(args []string) error {
	pos, _ := parseFlags(args)
	if len(pos) != 1 {
		return fmt.Errorf("usage: dissect intel <file|sha256>")
	}
	arg := pos[0]
	sha, err := intel.ValidateSHA256(arg)
	if err != nil {
		rep, sErr := engine.ScanFile(arg, engine.Options{})
		if sErr != nil {
			return fmt.Errorf("not a valid SHA-256 and failed to read file: %w", sErr)
		}
		sha = rep.Hashes.SHA256
	}
	return printIntel(sha)
}

func printIntel(sha string) error {
	client := intel.NewClient()
	res, err := client.Lookup(sha)
	if err != nil {
		return err
	}
	src := "live"
	if res.Cached {
		src = "cached"
	}
	fmt.Printf("INTEL (%s, hash-only, SHA-256 %s)\n", src, res.SHA256)
	if vt := res.VirusTotal; vt != nil {
		switch {
		case vt.Unavailable:
			fmt.Printf("  VirusTotal     %s\n", vt.Error)
		case vt.Error != "":
			fmt.Printf("  VirusTotal     error: %s\n", vt.Error)
		case !vt.Found:
			fmt.Printf("  VirusTotal     not found in database\n")
		default:
			label := ""
			if vt.Label != "" {
				label = "  label: " + vt.Label
			}
			fmt.Printf("  VirusTotal     %d/%d malicious (%d suspicious)%s  first-seen %s\n",
				vt.Malicious, vt.Total, vt.Suspicious, label, vt.FirstSeen)
		}
	}
	if mb := res.MalwareBazaar; mb != nil {
		switch {
		case mb.Error != "":
			fmt.Printf("  MalwareBazaar  error: %s\n", mb.Error)
		case !mb.Found:
			fmt.Printf("  MalwareBazaar  not found\n")
		default:
			fmt.Printf("  MalwareBazaar  %s  tags: %s  first-seen %s\n",
				mb.Signature, strings.Join(mb.Tags, ", "), mb.FirstSeen)
		}
	}
	return nil
}

func cmdDiff(args []string) error {
	pos, flags := parseFlags(args)
	if len(pos) != 2 {
		return fmt.Errorf("usage: dissect diff <fileA> <fileB> [--json] [--rules <dir>]")
	}
	rs, err := loadRules(flags["rules"])
	if err != nil {
		return err
	}
	opts := engine.Options{MinStringLen: 4, Rules: rs}
	repA, err := engine.ScanFile(pos[0], opts)
	if err != nil {
		return err
	}
	repB, err := engine.ScanFile(pos[1], opts)
	if err != nil {
		return err
	}
	res := diff.Compare(repA, repB)
	if flags["json"] == "true" {
		return diff.RenderJSON(os.Stdout, res)
	}
	diff.RenderText(os.Stdout, res)
	return nil
}

func cmdSandbox(args []string) error {
	pos, flags := parseFlags(args)
	if len(pos) != 1 {
		return fmt.Errorf("usage: dissect sandbox <file> [--out <path.wsb>]")
	}
	outPath, err := sandbox.WriteWSBForFile(pos[0], flags["out"])
	if err != nil {
		return err
	}
	fmt.Printf("wrote hardened offline Windows Sandbox config: %s\n", outPath)
	fmt.Println("networking=Disabled, clipboard=Disabled, mapped folder=ReadOnly (no auto-exec)")
	fmt.Println("double-click the .wsb file to inspect inside a disposable VM (requires Windows Sandbox enabled)")
	return nil
}
