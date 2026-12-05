# CA2 Forensics – Lumma Stealer traffic analysis

Evidence handling and network analysis for **CA2, Incident Analysis and Response** (MSc in Cybersecurity, CCT College Dublin), by Mohamed Louai Merdji (2026197).

This repository is the working record behind the CA2 report: chain of custody, notes, screenshots and the analysis script. The report itself is submitted through Moodle.

> **Safety:** the capture contains live malware traffic. The evidence files are not stored here, and domains and IPs below are defanged (`example[.]com`, `1.2.3[.]4`). Do not visit them.

## Findings at a glance

Scenario: SOC alert *"ET MALWARE Lumma Stealer Victim Fingerprinting Activity"*, 2026-01-27 23:05 UTC, for traffic to 153.92.1[.]49.

| Question | Answer | Confidence |
|---|---|---|
| Infected host IP / MAC | 10.1.21.58 / 00:21:5d:c8:0e:f2 | Established |
| Host name | DESKTOP-ES9F3ML | Established |
| User account / full name | `gwyatt` / Gabriel Wyatt | Established |
| C2 domain at 153.92.1[.]49 | `whitepepper[.]su` | Established |
| Delivery | Google → `hiyter[.]com` → `media.megafilehub4[.]lat` → 16 MB download from `arch.filemegahab4[.]sbs` | Suggested |
| Exfiltration | ~1.7 MB uploaded to the C2 over TLS, 23:05:44–23:06:05 UTC; content unknown | Established (volume) |
| Follow-on | `whooptm[.]cyou`, `holiday-forever[.]cc`, `communicationfirewall-security[.]cc` | Suggested |

**Established** = two independent artefacts agree. **Suggested** = one artefact or an inference. **Unknown** = no artefact. The attribution to Lumma rests on the IDS signature and matching behaviour, not on a recovered sample. Full timeline: [`Notes/02_analysis_findings.md`](Notes/02_analysis_findings.md).

## Evidence

| Item | Source | SHA-256 |
|---|---|---|
| `2026-01-31-traffic-analysis-exercise.pcap.zip` (21,724,195 bytes) | [malware-traffic-analysis.net, 2026-01-31 exercise](https://www.malware-traffic-analysis.net/2026/01/31/index.html) | `754B777A5CABE079B86B93663AD9D71E1767174D7CE513F19BC7710F8B0AA573` |
| `2026-01-31-traffic-analysis-exercise.pcap` (27,242,609 bytes, 51,181 packets, 23:04:03–23:14:27 UTC) | Extracted from the zip above | `F755444D0B6EAC847E07B73DEA0774084B232D8577F536547A12F39B959D7833` |

To verify: download the zip from the source and compare its SHA-256 with the value above.

## Chain of custody

[`custody_log.csv`](custody_log.csv) is append-only: errors are kept and corrected, never edited out.

| Entries | What they record |
|---|---|
| 1 | Zip acquired and hashed (size matches the published value) |
| 2–3 | **Invalid:** the extraction folder was hashed instead of the file, giving a false MATCH on empty values |
| 4–5 | Correction: pcap hashed properly; working copy created and verified (MATCH) |
| 6 | Zip restored from the Recycle Bin after accidental deletion; hash unchanged |
| 7–9 | Post-analysis checks, 2026-12-04 14:50 UTC: all hashes unchanged |

Wireshark's own Capture File Properties also computed the same SHA-256 mid-analysis (screenshot 20), giving a second independent tool. Wireshark was reopened on the evening of 4 December for two DNS checks (screenshots 30–31), after entries 7–9. The capture was opened read-only and not saved, but no further hash check was run after that session; this is a recorded gap in the chain of custody.

## Repository layout

| Path | Contents |
|---|---|
| `custody_log.csv` | Chain-of-custody log |
| `hash_evidence.ps1` | Hashing script (written by the analyst): appends a row to the custody log and can compare two files |
| `Notes/01_acquisition_notes.md` | Source, acquisition steps, tools, folder layout and safety precautions |
| `Notes/02_analysis_findings.md` | Analysis record: the six questions, destinations, data volumes, timeline, limits of the evidence, final integrity check |
| `Notes/streams/` | Text transcript of the plain-HTTP C2 exchange (contains attacker JavaScript – **do not open as HTML**) |
| `Screenshots/` | 31 numbered screenshots: 01–10 acquisition and hashing, 11–31 analysis |
| `Original_Evidence/` | Original zip and pcap (git-ignored, never analysed) |
| `Working_Copy/` | Verified copy, the only file opened in Wireshark (git-ignored) |
| `Exports/` | Analysis outputs (git-ignored; no files were exported from the capture) |

## Tools

- PowerShell 5.1 `Get-FileHash` (SHA-256, MD5), via `hash_evidence.ps1`
- Wireshark 4.6.8, time display set to UTC
- Windows File Explorer "Extract All"

## Usage

```powershell
# Hash a file and log it
.\hash_evidence.ps1 -File ".\Original_Evidence\<file>" -Action "Description of the step"

# Hash a copy and compare it with the original
.\hash_evidence.ps1 -File ".\Working_Copy\<file>.pcap" -Action "Post-analysis integrity check" -CompareTo ".\Original_Evidence\<file>.pcap"
```

If PowerShell blocks the script, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in the same window first.

## Ethics and AI use

- Public training dataset; hosts and users belong to a lab environment, not real data subjects.
- Antivirus stayed enabled; nothing was exported from the capture or executed.
- The publisher's answers page was not read before the analysis.
- The zip and pcap were never uploaded to an AI tool. An AI assistant (Claude) was used for step-by-step guidance and for drafting notes and report text; this is declared in the report's AI-use appendix.

All times are UTC.
