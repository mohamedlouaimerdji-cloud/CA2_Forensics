# CA2 Forensics – Lumma Stealer traffic analysis

Evidence handling and analysis record for CA2, Incident Analysis and Response
(MSc in Cybersecurity, CCT College Dublin).

## Evidence

| Item | Source | SHA-256 |
|---|---|---|
| `2026-01-31-traffic-analysis-exercise.pcap.zip` (21,724,195 bytes) | [malware-traffic-analysis.net, 2026-01-31 exercise](https://www.malware-traffic-analysis.net/2026/01/31/index.html) | `754B777A5CABE079B86B93663AD9D71E1767174D7CE513F19BC7710F8B0AA573` |
| `2026-01-31-traffic-analysis-exercise.pcap` (27,242,609 bytes) | Extracted from the zip above | `F755444D0B6EAC847E07B73DEA0774084B232D8577F536547A12F39B959D7833` |

The evidence files are **not** in this repository: they contain live malware
traffic and are redistributed only by the original publisher. To verify,
download the zip from the source and compare its SHA-256 with the value above.

## Layout

| Path | Contents |
|---|---|
| `custody_log.csv` | Chain-of-custody log (append-only; errors recorded as corrections) |
| `hash_evidence.ps1` | Hashing helper that appends rows to the custody log |
| `Notes/` | Acquisition notes, including the revision history |
| `Screenshots/` | Screenshots 01–10, numbered to match the custody log |
| `Original_Evidence/` | Original evidence (git-ignored, never analysed) |
| `Working_Copy/` | Verified working copy, the only file opened for analysis (git-ignored) |
| `Exports/` | Analysis outputs (git-ignored) |

## Usage

```powershell
.\hash_evidence.ps1 -File ".\Working_Copy\<file>.pcap" -Action "Post-analysis integrity check" -CompareTo ".\Original_Evidence\<file>.pcap"
```

All times are UTC.
