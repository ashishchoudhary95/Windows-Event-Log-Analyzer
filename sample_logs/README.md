# Sample logs

Small, hand-crafted, **sanitized** samples used for demos and tests. They contain
no real data: hostnames and usernames are fictional, and IPs use the documentation
ranges reserved by RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
and RFC 1918 private ranges.

| File | Format | Purpose |
|---|---|---|
| `suspicious_sample.json` | JSON | Full multi-stage incident: brute force → success → account creation → privileged group → service install → PowerShell → process → scheduled task → log clear. |
| `benign_sample.json` | JSON | Normal activity (one mistyped password, notepad, a benign PowerShell listing). Must produce **no** medium+ findings — the false-positive guard. |
| `sample_security.xml` | XML | Simple `<Events>`-wrapped export. |
| `sample_events.csv` | CSV | CSV export with a service install and suspicious PowerShell. |
| `obfuscated_sample.json` | JSON | Five commands hiding the same download-and-execute payload (backticks, concatenation, base64 `-enc`, `[char]` codes, and one **novel payload with no known keyword**), plus two legitimate admin scripts that must NOT be flagged. Demonstrates the deobfuscation engine and its false-positive guard. |
| **`wevtutil_security_utf16.xml`** | XML | **The important one.** Mimics a *real* `wevtutil` export: bare concatenated `<Event>` fragments with no root element, full namespaced `<System>` nodes, duplicate `<Data Name>` elements, 100-nanosecond (7-digit) timestamps, encoded **UTF-16LE with a BOM** exactly as PowerShell's `>` redirection writes it. This file shape crashed v1 and then caused it to silently report "clean". It is now a permanent regression fixture. |

## Safety

- **Never commit real company or personal logs.** `.gitignore` blocks
  `real_*.xml`, `*.evtx`, and every generated `reports_*/` directory.
- Generated reports contain usernames, hostnames, SIDs, and IPs — review before
  sharing, and redact screenshots.
