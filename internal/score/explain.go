package score

import (
	"strings"

	"dissect/internal/model"
)

var explanations = map[string]string{
	"pe-timestamp-zero":           "Some compilers (including Go) zero timestamps for reproducible builds, though malware also clears them to hide build dates.",
	"pe-timestamp-future":         "A compile date in the future usually indicates a tampered or forged header timestamp.",
	"pe-tls-callback":             "TLS callbacks execute before the normal entry point. Legitimate apps use them for setup, while malware uses them to hide anti-debug or unpacking code.",
	"pe-overlay":                  "Extra data is appended after the last PE section. Normal for installers and signatures, but droppers also hide payloads here.",
	"pe-tiny-imports":             "Normal programs import dozens to hundreds of functions. Very few imports often means the file is packed or resolves APIs dynamically to hide intent.",
	"pe-section-rwx":              "Memory marked both writable and executable lets code modify or decrypt itself at runtime, a strong packer or injector indicator.",
	"pe-section-high-entropy":     "Entropy near 8.0 means the bytes look compressed or encrypted rather than normal compiled code.",
	"pe-section-vsize-skew":       "The section expands significantly in memory compared to disk, often because packed code decompresses at startup.",
	"pe-ep-unusual-section":       "Execution normally starts in .text. Starting in another section is common for packers, wrappers, and patched files.",
	"pe-ep-last-section":          "Packers commonly append a stub as the final section and redirect the entry point there.",
	"pe-section-overlap":          "Two sections claim the same bytes on disk. Normal linkers do not emit overlapping sections.",
	"pe-security-dir-oob":         "The PE signature table points past the end of the file, indicating a malformed or forged header.",
	"elf-section-rwx":             "Writable+executable ELF sections allow self-modifying code and are rare in hardened binaries.",
	"elf-section-high-entropy":    "Section bytes look compressed or encrypted, which can hide packed payloads.",
	"ep-direct-syscall":           "Calling the kernel directly bypasses user-mode DLLs and security hooks.",
	"ep-peb-access":               "Reading the PEB directly is commonly used to detect debuggers or locate DLLs without using the import table.",
	"ep-pushad-stub":              "Classic x86 packer prologue (saves all registers before unpacking the real program).",
	"ep-cross-section-jmp":        "The entry point immediately jumps to another section, typical of packer trampolines.",
	"ep-xor-mem-loop":             "A loop XORing memory near the entry point often decrypts the next stage before running it.",
	"ep-high-decode-errors":       "Many bytes at the entry point are not valid instructions, suggesting encrypted data or anti-disassembly tricks.",
	"ext-magic-mismatch":          "The filename extension disagrees with the file's real contents, a common phishing disguise (e.g. an .exe named .pdf).",
	"ole-vba-macros":              "Macros can run code when a document opens. Only enable them for sources you completely trust.",
	"ole-embedded-object":         "Embedded OLE objects can carry hidden executables or scripts inside a document.",
	"ole-embedded-pe":             "An executable program is embedded directly inside this container stream. Normal for MSI installers, risky in Office docs.",
	"msi-binary-streams":          "Standard MSI installers store helper DLLs/EXEs in Binary.* streams for install actions.",
	"zip-vba-macros":              "This Office archive contains macro code that may execute if opened and enabled.",
	"zip-external-template":       "The document tries to fetch a remote template over HTTP when opened, a common malware delivery technique.",
	"zip-double-extension":        "A file pretends to be a document/image (like .pdf.exe) while Windows actually executes the final extension.",
	"zip-embedded-exec":           "Contains runnable code or scripts inside the archive. Verify the source before extracting or running.",
	"zip-encrypted-entries":       "Password-protected entries hide their contents from static scanners and email gateways.",
	"zip-path-traversal":          "An entry name contains ../ and attempts to write outside the destination folder (Zip Slip).",
	"zip-high-ratio":              "Extreme compression ratio may indicate a zip bomb meant to exhaust disk or memory.",
	"pdf-launch-action":           "This PDF asks the reader to launch an external program, which is rarely legitimate.",
	"pdf-javascript":              "Embedded JavaScript runs inside PDF viewers and has been used to exploit reader bugs or trick users.",
	"pdf-open-action":             "Defines an action that runs automatically as soon as the PDF opens.",
	"pdf-embedded-file":           "Another file is hidden inside this PDF. Check what it is before opening.",
	"pdf-encrypted":               "Encrypted PDFs prevent static inspection of their contents.",
	"pdf-objstm-active":           "Compressed object streams combined with active content can obscure malicious actions.",
	"lnk-lolbin-target":           "This shortcut launches a built-in Windows script/system tool instead of a normal app, a common phishing tactic.",
	"lnk-suspicious-args":         "The shortcut passes hidden, encoded, or download-related flags to an interpreter.",
	"lnk-icon-spoof":              "Pairs a script/system interpreter with a document or system icon to look harmless.",
	"scr-ps-encoded":              "Encodes PowerShell commands in Base64 to hide what the script actually does.",
	"scr-ps-iex":                  "Invoke-Expression runs dynamically constructed text as code, commonly used by fileless loaders.",
	"scr-ps-download":             "Fetches data or executables directly from the internet.",
	"scr-ps-hidden":               "Runs without showing a visible console window to the user.",
	"scr-ps-amsi":                 "References Windows AMSI internals, commonly targeted to blind antivirus script scanning.",
	"scr-ps-inject":               "Calls native Windows memory/thread APIs from a script, typically to inject shellcode.",
	"scr-com-exec":                "Uses Windows COM/ActiveX scripting objects to write files, download data, or spawn programs.",
	"scr-persist":                 "Attempts to register automatic startup via the Registry or Task Scheduler.",
	"scr-shadow-del":              "Deletes Windows recovery backups/shadow copies, a classic ransomware behavior.",
	"scr-eval-obf":                "Uses dynamic eval or character-code assembly to obscure the real payload.",
	"scr-long-line":               "Very long single lines are common in minified or obfuscated scripts.",
	"scr-ps-backtick-obf":         "PowerShell ignores backticks inside names, so attackers scatter them to defeat text detection.",
	"injection-classic":           "The classic API trio for allocating memory in another process, writing code to it, and starting a thread there.",
	"injection-hollowing":         "Pattern used to replace a legitimate running process's memory with another payload.",
	"keylogging-hook":             "Installs keyboard hooks and checks key states, typical of keyloggers.",
	"persistence-runkey":          "References Windows Registry Run keys used to launch automatically at sign-in.",
	"persistence-schtask":         "Creates a scheduled task that can re-run a program automatically.",
	"anti-debug-basic":            "Checks whether a debugger is attached. Common in both commercial software and malware.",
	"anti-vm-indicators":          "Looks for VirtualBox/VMware/sandbox clues, sometimes to stay quiet during analysis.",
	"dynamic-api-resolution":      "Loads DLLs and resolves function addresses at runtime, hiding which APIs are actually called.",
	"credential-access-lsass":     "References LSASS or known credential-dumping terms.",
	"network-download-exec":       "Imports APIs designed to download content from a URL.",
	"ransomware-shadow-delete":    "Contains shadow-copy deletion commands or ransom-note phrasing.",
	"packer-upx-detected":         "UPX compresses executables. Sometimes used legitimately to shrink tools, frequently used to obscure malware.",
	"suspicious-rwx-high-entropy": "Combines writable+executable permissions with encrypted/compressed entropy, a strong packer signal.",
}

// AttachExplanations fills plain-English Explanation text on every finding.
func AttachExplanations(rep *model.Report) {
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if f.Explanation != "" {
			continue
		}
		key := f.ID
		key = strings.TrimPrefix(key, "nested-")
		key = strings.TrimSuffix(key, "-decoded")
		if msg, ok := explanations[key]; ok {
			f.Explanation = msg
		}
	}
}
