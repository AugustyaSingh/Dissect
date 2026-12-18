# Security Policy

## Reporting a Vulnerability

If you discover a security issue in Dissect (such as a parser panic, zip-bomb bypass, XSS in the local web UI, localhost auth bypass, or command injection), please report it privately via GitHub Security Advisories on the repository rather than opening a public issue with exploit material.

## Threat Model & Defenses

Dissect assumes every analyzed file is hostile:
- **Never executes samples**: all PE, ELF, OLE/CFB, ZIP/OOXML/JAR/APK, PDF, `.lnk`, and script parsing is read-only.
- **Bounded resource limits**: strict caps on section counts, imports/exports, decompression size, recursion depth, string counts, disassembly length, and upload size (`256 MiB` web UI limit).
- **Local web UI hardening**:
  - Binds strictly to `127.0.0.1`
  - Exact `Host` header validation (defends against DNS rebinding)
  - 256-bit random per-launch token with `HttpOnly; SameSite=Strict` cookie bootstrap
  - Cross-origin `Origin` and `Sec-Fetch-Site` rejection
  - Strict `Content-Security-Policy` (no inline scripts/styles, no `innerHTML`)
  - All sample-derived data rendered via `textContent`
- **No command injection**: Windows notifications pass values strictly via environment variables; `.wsb` export XML-escapes paths.
- **Dependencies**: minimal dependency tree (Go standard library + `golang.org/x/arch`).

## Out of Scope

- Running untrusted files on the host OS (Dissect does not execute samples).
- Compromised host machines where another local process already has access to the user's memory/environment variables.
- False positives or false negatives in heuristic triage scoring.
