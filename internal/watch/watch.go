package watch

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"dissect/internal/engine"
	"dissect/internal/history"
	"dissect/internal/model"
	"dissect/internal/report"
)

type Options struct {
	Dir         string
	Interval    time.Duration
	HistoryPath string
	ReportDir   string
	Notify      bool
	EngineOpts  engine.Options
}

type fileSig struct {
	size    int64
	modTime time.Time
}

var skipSuffixes = []string{".crdownload", ".part", ".tmp", ".partial", ".dissect.json"}

// Run polls opts.Dir and scans newly created or modified PE/ELF files until ctx is canceled.
func Run(ctx context.Context, opts Options) error {
	if opts.Interval <= 0 {
		opts.Interval = 2 * time.Second
	}
	seen := make(map[string]fileSig)
	// Seed existing files so we only alert on new/changed arrivals.
	if entries, err := os.ReadDir(opts.Dir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			p := filepath.Join(opts.Dir, e.Name())
			if info, err := e.Info(); err == nil {
				seen[p] = fileSig{size: info.Size(), modTime: info.ModTime()}
			}
		}
	}
	fmt.Printf("watching %s (interval %s, ctrl+c to stop)\n", opts.Dir, opts.Interval)

	ticker := time.NewTicker(opts.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			entries, err := os.ReadDir(opts.Dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() || shouldSkip(e.Name()) {
					continue
				}
				p := filepath.Join(opts.Dir, e.Name())
				info, err := e.Info()
				if err != nil || info.Size() == 0 {
					continue
				}
				sig := fileSig{size: info.Size(), modTime: info.ModTime()}
				if prev, ok := seen[p]; ok && prev == sig {
					continue
				}
				seen[p] = sig

				rep, err := engine.ScanFile(p, opts.EngineOpts)
				if err != nil || rep.Format == model.FormatUnknown {
					continue
				}
				report.RenderSummaryLine(os.Stdout, rep)
				_ = history.Append(opts.HistoryPath, history.FromReport(rep))
				if opts.ReportDir != "" {
					writeReport(opts.ReportDir, rep)
				}
				if opts.Notify && (rep.Verdict == model.VerdictSuspicious || rep.Verdict == model.VerdictHighRisk) {
					notifyWindows(fmt.Sprintf("Dissect: %s (%d/100)", rep.Verdict, rep.Score), filepath.Base(p))
				}
			}
		}
	}
}

func shouldSkip(name string) bool {
	low := strings.ToLower(name)
	for _, s := range skipSuffixes {
		if strings.HasSuffix(low, s) {
			return true
		}
	}
	return false
}

func writeReport(dir string, rep *model.Report) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}
	name := rep.Hashes.SHA256
	if len(name) > 16 {
		name = name[:16]
	}
	outPath := filepath.Join(dir, name+".dissect.json")
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_ = report.RenderJSON(f, rep)
}

// notifyWindows sends a safe balloon notification without interpolating untrusted filenames
// into PowerShell code (values are passed strictly via environment variables).
func notifyWindows(title, body string) {
	const psScript = `Add-Type -AssemblyName System.Windows.Forms; $n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Warning; $n.Visible = $true; $n.ShowBalloonTip(5000, $env:DISSECT_NOTIFY_TITLE, $env:DISSECT_NOTIFY_BODY, [System.Windows.Forms.ToolTipIcon]::Warning); Start-Sleep -Seconds 6; $n.Dispose()`
	cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", psScript)
	cmd.Env = append(os.Environ(),
		"DISSECT_NOTIFY_TITLE="+title,
		"DISSECT_NOTIFY_BODY="+body,
	)
	if cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}
