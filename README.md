<p align="center">
  <img src="docs/logo.jpg" alt="Dissect logo" width="520">
</p>

# Dissect

[![CI](https://github.com/AugustyaSingh/Dissect/actions/workflows/ci.yml/badge.svg)](https://github.com/AugustyaSingh/Dissect/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/AugustyaSingh/Dissect)](https://github.com/AugustyaSingh/Dissect/releases)

Static malware triage engine and local desktop-style web UI written in Go. Never executes samples, works offline by default, and ships with zero bundled API keys.

## Supported formats

| Format | What Dissect extracts & flags |
|---|---|
| **PE32 / PE32+** (`.exe`, `.dll`, `.sys`) | DOS/NT/COFF/optional headers, COFF long section names, entropy, RWX/EP/skew/overlap anomalies, imports (name + ordinal), exports, TLS callbacks, overlay, Rich hash, imphash, x86/x64/arm64 disassembly, IAT annotations, RIP-relative string xrefs, `.pdata`-bounded function discovery |
| **ELF32 / ELF64** (LE/BE) | Headers, sections, entropy (`SHT_NOBITS` and `SHF_COMPRESSED` aware), dynamic symbols, RWX/entropy anomalies |
| **OLE / CFB** (`.msi`, `.doc`, `.xls`, `.ppt`) | Cycle-protected FAT/DIFAT/directory traversal, stream entropy, VBA macros (`T1204.002`), `Ole10Native`/`Package`, MSI `Binary.*`, embedded PE detection |
| **ZIP / OOXML / JAR / APK** | Zip-bomb-capped entry listing, VBA macros, external template injection (`T1221`), double extensions (`T1036.007`), embedded executables/scripts, encrypted entries, Zip Slip (`../`), IOC scan of `.xml`/`.rels`/scripts |
| **PDF** | Page/object/stream/URI counts, `/Launch`, `/JavaScript`/`/JS`, `/OpenAction`/`/AA`, `/EmbeddedFile`, `/Encrypt`, `/ObjStm` active-content combos |
| **Windows `.lnk`** | Target path, arguments, working dir, icon location, LOLBin targets, suspicious args, icon masquerading |
| **Scripts** (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta`, `.sh`, `.py`) | Static only (never executed): encoded PowerShell, `IEX`, download cradles, hidden windows, AMSI bypass hints, native API interop, ActiveX/WScript, persistence, shadow-copy deletion, obfuscation |

All formats also run **extension vs. magic-byte mismatch detection** (`T1036.008`) to flag disguised files like `invoice.pdf` containing a PE executable.

## Quick start

```powershell
# Build CLI and standalone desktop app into bin/
go build -ldflags="-s -w -X main.version=v0.2.2" -o bin\dissect.exe ./cmd/dissect
go build -ldflags="-s -w -H=windowsgui -X main.version=v0.2.2" -o bin\dissect-app.exe ./cmd/dissect

# Hardened local web UI (double-click launch-ui.cmd or bin\dissect-app.exe)
.\bin\dissect-app.exe
.\bin\dissect.exe ui --no-open

# CLI scan & subcommands
.\dissect.exe scan C:\Windows\System32\notepad.exe --save
.\dissect.exe scan C:\path\to\folder --recursive
.\dissect.exe scan <file> --json
.\dissect.exe scan <file> --sarif
.\dissect.exe headers <file>
.\dissect.exe sections <file>
.\dissect.exe imports <file>
.\dissect.exe strings <file> --iocs
.\dissect.exe hash <file>
.\dissect.exe disasm <file> --count 50
.\dissect.exe disasm <file> --functions
.\dissect.exe rules list
.\dissect.exe rules test rules\default.yml <file>
.\dissect.exe history list
.\dissect.exe history cluster
.\dissect.exe version

# Folder watch mode (optional safe balloon notifications)
.\dissect.exe watch $HOME\Downloads --notify

# Right-click "Send to -> Dissect" on Windows
powershell -ExecutionPolicy Bypass -File .\scripts\install-sendto.ps1
```

## Web UI

Dense Windows utility layout (WinDirStat / PE-bear style) featuring a **proportional cushion-shaded Size / Entropy Treemap** (`<canvas>`), sortable-style monospace data grids, hover/click-to-locate rows, live import/string filtering, and a bottom status bar.

Security defenses (tested in `internal/ui/server_test.go`):
- Binds strictly to `127.0.0.1`
- Exact `Host` header check (defeats DNS rebinding)
- 256-bit random per-launch token exchanged for an `HttpOnly; SameSite=Strict` cookie (stripped from URL bar)
- Rejects cross-site `Sec-Fetch-Site` and cross-origin `POST` `Origin` headers
- Strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; ...`), `nosniff`, `no-referrer`, `no-store`, `X-Frame-Options: DENY`
- 64 MiB upload cap (`http.MaxBytesReader`)
- Zero `innerHTML`, zero inline scripts/styles; all sample data rendered with `textContent`

## Threat intel (zero bundled keys, zero uploads)

- **No key needed**: one-click SHA-256 links to **VirusTotal**, **MalwareBazaar**, and **Hybrid Analysis** open in your browser. Files are never uploaded.
- **Optional BYO API keys**: if you want inline detection ratios (`dissect scan --intel`, `dissect intel <file|sha256>`, or **Check Hash (BYO Key)** in the UI), set your own free key:

```powershell
$env:VT_API_KEY = "your-virustotal-api-key"
$env:MB_AUTH_KEY = "optional-malwarebazaar-auth-key"
```

Results are cached locally for 24h at `%LOCALAPPDATA%\dissect\intel_cache.json`.

## Verification

```powershell
go vet ./...
go test -v ./...
go test -fuzz=FuzzPEParse -fuzztime=60s ./internal/pe
go test -fuzz=FuzzELFParse -fuzztime=60s ./internal/elf
go test -fuzz=FuzzDisasm -fuzztime=60s ./internal/disasm
go test -fuzz=FuzzParseOLE -fuzztime=60s ./internal/archive
go test -fuzz=FuzzParseZIP -fuzztime=60s ./internal/archive
go test -fuzz=FuzzParsePDF -fuzztime=60s ./internal/filetype
go test -fuzz=FuzzParseLNK -fuzztime=60s ./internal/filetype
```

Verified benign baseline:

| Sample | Format | Verdict |
|---|---|---|
| `C:\Windows\System32\notepad.exe` | PE32+ x64 | `CLEAN (10/100)` |
| `sample_win_amd64.exe` (Go) | PE32+ x64 | `CLEAN (5/100)` |
| `sample_win_386.exe` (Go) | PE32 x86 | `CLEAN (5/100)` |
| `sample_linux_amd64.elf` (Go) | ELF64 x64 | `CLEAN (15/100)` |

## Limits & resource caps

| Area | Limit |
|---|---|
| Web UI upload size | **256 MiB** per file (use CLI `dissect.exe scan <file>` for larger files) |
| Web UI HTTP timeouts | 10s header / 120s read & write |
| CLI scan size | Limited by available RAM (reads file into memory) |
| Strings extracted | 20,000 strings max per file (512 chars max per string) |
| Disassembly | 50 instructions default, 500 max per request; 256 functions discovered max |
| PE sections / imports / exports | 96 sections / 4,096 imports / 4,096 exports / 256 DLLs |
| ELF sections / symbols | 256 sections / 4,096 symbols |
| OLE / CFB containers | 1,024 directory entries / 4 MiB read per stream / 65,536 FAT entries |
| ZIP / OOXML / JAR / APK | 512 entries / 4 MiB per entry / 32 MiB total decompressed |
| Recursive nested archive scan | Depth **2**, max 16 inner files, 4 MiB per inner file, 16 MiB total |
| Encoded payload decoding | 10 payloads max per file, 8 KiB decoded max per payload |
| External intel response | 1 MiB max per response, 10s timeout, 24h local cache |

## Disclaimer & limitation of liability

- **Not antivirus software.** Dissect provides static, heuristic triage indicators only. A `CLEAN` verdict does **not** guarantee a file is safe or malware-free, and a `SUSPICIOUS` or `HIGH RISK` verdict does **not** prove a file is malicious.
- **No warranty.** Provided **"AS IS"** under the [MIT License](LICENSE), without warranty of any kind. The authors and contributors are not liable for any damage, data loss, infection, false positives, false negatives, or decisions made using Dissect's output.
- **Unverified signatures.** Detecting a PE security directory only confirms bytes exist at that table offset; it does **not** verify Authenticode certificates or publisher trust.
- **Third-party services.** VirusTotal, MalwareBazaar, and Hybrid Analysis are independent third-party services not affiliated with Dissect. Dissect never bundles API keys and never uploads files; you are responsible for complying with each service's terms and providing your own API keys if used.
- **Windows Sandbox templates.** Generated `.wsb` files are provided as a convenience with networking, clipboard, and write access disabled by default. Review any configuration before opening untrusted files inside a VM.
- **Authorized use only.** Only analyze files you own or are explicitly authorized to inspect. Handle suspected malware strictly inside an isolated VM.

## Project layout

```text
bin/                 built binaries (gitignored: dissect.exe, dissect-app.exe)
cmd/dissect/         CLI entrypoint and subcommand wiring
internal/            parsers, disassembly, deobf, diff, sandbox, rules, score, UI
rules/               YAML capability rules mapped to MITRE ATT&CK
scripts/             Windows Send To installer
docs/                TERMS.md and PRIVACY.md
.github/             SECURITY.md and CI/release workflow
testdata/hello/      benign sample source
```

### Verify downloaded release checksums

```powershell
# Windows (compare against SHA256SUMS.txt from the Release page)
Get-FileHash .\dissect-app-windows-amd64.exe -Algorithm SHA256
```

```bash
# Linux / macOS
sha256sum -c SHA256SUMS.txt
```

## Legal & Policies

- [MIT License](LICENSE)
- [Terms of Use](docs/TERMS.md)
- [Privacy Policy](docs/PRIVACY.md)
- [Security Policy](.github/SECURITY.md)

### Code Signing Policy

- Prebuilt release binaries are currently **unsigned** (Windows SmartScreen may show an "unrecognized app" prompt; click **More info -> Run anyway**, or verify against `SHA256SUMS.txt` using `Get-FileHash`).
- Release artifacts are built directly from this public repository via GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).
- Release approval and repository maintenance: `@AugustyaSingh`.
- See [`docs/PRIVACY.md`](docs/PRIVACY.md) for privacy details (zero telemetry, zero file uploads).

*Note: These documents follow standard open-source conventions and are not formal legal advice.*

## Safety

Handle real malware only inside an isolated VM, zipped, never committed to git.
