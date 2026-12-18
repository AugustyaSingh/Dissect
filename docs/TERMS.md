# Terms of Use

Last updated: 2026-12-18

> **Important:** These terms are standard open-source documentation and are **not legal advice**. Before commercial distribution or high-risk deployment, consult a qualified attorney in your jurisdiction.

By downloading, building, running, or using **Dissect** (the "Software"), you agree to these Terms of Use and the accompanying [MIT License](../LICENSE). If you do not agree, do not use the Software.

## 1. Authorized and Lawful Use Only

You may use the Software only to inspect, analyze, and triage files that you own or are explicitly authorized to examine, and solely for lawful defensive, educational, research, software-engineering, or incident-response purposes.

You are solely responsible for complying with all applicable local, national, and international laws in your jurisdiction, including computer-misuse, cybercrime, intellectual-property, reverse-engineering, and data-protection laws (such as, without limitation, the U.S. CFAA, U.K. Computer Misuse Act, EU Directive 2013/40/EU, India Information Technology Act 2000, and equivalent statutes elsewhere).

You must **not** use the Software to:
- Analyze, bypass, or interfere with systems or files without authorization.
- Develop, test, pack, obfuscate, or distribute malware.
- Violate any software license, anti-circumvention law, or third-party terms of service.

## 2. Static Triage Only (Not Antivirus)

The Software performs static, heuristic analysis only. It does **not** guarantee that any file is safe, benign, malicious, complete, or free from hidden behavior.
- A `CLEAN` or low score does **not** mean a file is safe to execute.
- A `SUSPICIOUS` or `HIGH RISK` score does **not** prove a file is malicious or unlawful.
- PE security-directory presence does **not** confirm a valid or trusted Authenticode signature.
- Do **not** rely on the Software for medical, life-safety, financial, aviation, nuclear, or other critical-infrastructure decisions.

## 3. Malware Handling Risk

You assume all risk when downloading, storing, transferring, or inspecting suspected malicious files. The authors strongly recommend handling untrusted files only inside an isolated virtual machine. Generated Windows Sandbox (`.wsb`) files are convenience templates; you are solely responsible for verifying isolation settings before opening any file inside a VM.

## 4. Third-Party Services, APIs, and Trademarks

Dissect is independent and is not affiliated with, endorsed by, or sponsored by VirusTotal, Google, abuse.ch (MalwareBazaar), Hybrid Analysis, Microsoft, or MITRE. All product names and trademarks belong to their respective owners and are used strictly for identification.
- Dissect never bundles third-party API keys and never uploads files.
- If you supply your own API key or open an external hash-lookup link, your use of that service is governed solely by that provider's terms and privacy policy. You are responsible for respecting rate limits, licensing, and usage restrictions.

## 5. No Warranty

To the maximum extent permitted by applicable law, the Software is provided **"AS IS"** and **"AS AVAILABLE"**, with all faults and without warranty of any kind, whether express, implied, or statutory, including without limitation implied warranties of merchantability, fitness for a particular purpose, accuracy, reliability, non-infringement, or uninterrupted operation.

## 6. Limitation of Liability

To the maximum extent permitted by applicable law, in no event shall the authors, maintainers, or contributors be liable for any direct, indirect, incidental, special, exemplary, punitive, or consequential damages (including loss of data, system infection, business interruption, lost profits, legal costs, or reputational harm) arising from or relating to your use of, or inability to use, the Software, even if advised of the possibility of such damages.

Some jurisdictions do not allow the exclusion or limitation of certain statutory warranties or liabilities (for example, mandatory consumer rights or liability for willful misconduct or gross negligence where non-waivable). In such jurisdictions, liability is limited to the minimum extent permitted by law.

## 7. Indemnification

To the extent permitted by applicable law, you agree to indemnify and hold harmless the authors, maintainers, and contributors from any claims, liabilities, damages, losses, or expenses (including reasonable legal fees) arising out of your unlawful use, unauthorized analysis, breach of these Terms, or violation of any third-party rights or terms of service.

## 8. Export Control and Sanctions

Software involving security analysis may be subject to export-control, import, or sanctions regulations in certain countries. You are responsible for complying with all applicable export-control laws before transferring or using the Software internationally.

## 9. Changes and Severability

These Terms may be updated in future releases. If any provision is held unenforceable by a court of competent jurisdiction, the remaining provisions continue in full force and effect.
