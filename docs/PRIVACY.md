# Privacy Policy

Last updated: 2026-12-18

This policy explains what **Dissect** collects, stores, and transmits, written to be verifiable directly against the source code. It is designed to be minimal by default under global privacy frameworks (including GDPR, CCPA/CPRA, and India's DPDP Act 2023).

## 1. Data Collected by the Authors

**None.** Dissect has:
- No user accounts or sign-in.
- No telemetry, analytics, crash reporting, or phone-home behavior.
- No tracking cookies, advertising, or remote logging.
- No servers operated by the Dissect authors.

## 2. Local Processing and Storage

All scanning happens locally on your device. Dissect may store the following files **only on your local machine**:
- Scan history: `%LOCALAPPDATA%\dissect\history.jsonl` (or `~/.dissect/history.jsonl` on non-Windows systems), containing file paths, sizes, hashes, verdicts, scores, and timestamps.
- Optional threat-intel cache: `%LOCALAPPDATA%\dissect\intel_cache.json` (or `~/.dissect/intel_cache.json`), caching hash-only API responses for 24 hours.
- Strictly necessary local session cookie: the local web UI (`127.0.0.1` only) sets one `HttpOnly; SameSite=Strict` cookie containing a random per-launch token to prevent unauthorized localhost requests from other browser tabs. It is never sent to external servers and expires when you close the browser session or quit Dissect.

You can delete your local history and cache at any time by removing those files.

## 3. Optional Outbound Network Requests

By default, Dissect makes **zero outbound network requests**. Network activity happens **only** when you explicitly trigger it:
- **Check Hash (BYO Key)** (`dissect intel`, `dissect scan --intel`, or the UI button): sends **only the file's SHA-256 hash** (never the file contents or filename) to VirusTotal (if you set `VT_API_KEY`) and/or MalwareBazaar (with optional `MB_AUTH_KEY`). Those providers process your IP address, API key, and the queried hash under their own privacy policies.
- **External browser links** (VirusTotal, MalwareBazaar, Hybrid Analysis): clicking a link opens a URL containing only the SHA-256 hash in your browser. Those sites are governed by their own privacy policies.

## 4. API Keys

Dissect reads `VT_API_KEY` and `MB_AUTH_KEY` only from your local environment variables in memory. It never writes them to disk, never logs them, and never includes them in error messages or exported reports.

## 5. Third-Party Links

External sites linked from Dissect operate independently. Review their respective privacy notices before sending queries or uploading any file manually.
