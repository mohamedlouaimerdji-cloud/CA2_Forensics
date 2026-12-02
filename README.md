# CA2 – Incident Investigation and Formal Report to the Competent Authority

Working repository for CA2 of the *Incident Analysis and Response* module
(MSc in Cybersecurity, CCT College Dublin). It holds the forensic case file
for a network-traffic investigation: chain-of-custody records, the integrity
script, screenshots and investigator notes.

> **Evidence files are not stored here.** The pcap contains live malware
> traffic. Its integrity is documented by the SHA-256 hashes below and in
> [`custody_log.csv`](custody_log.csv).

## Case

| | |
|---|---|
| Dataset | *2026-01-31 – Traffic Analysis Exercise: Lumma in the Room-ah* |
| Source | <https://www.malware-traffic-analysis.net/2026/01/31/index.html> |
| Evidence type | Packet capture (pcap) |
| Trigger | SOC alert *ET MALWARE Lumma Stealer Victim Fingerprinting Activity*, 2026-01-27 23:05 UTC |
| Environment | AD domain `win11office[.]com`, LAN `10.1.21.0/24` |
| Analysis tool | Wireshark 4.6.8 (on the verified working copy only) |

## Evidence integrity

| File | Size (bytes) | SHA-256 |
|---|---|---|
| `2026-01-31-traffic-analysis-exercise.pcap.zip` | 21,724,195 | `754B777A5CABE079B86B93663AD9D71E1767174D7CE513F19BC7710F8B0AA573` |
| `2026-01-31-traffic-analysis-exercise.pcap` | 27,242,609 | `F755444D0B6EAC847E07B73DEA0774084B232D8577F536547A12F39B959D7833` |

- The zip size matches the size published by the source.
- The pcap hash was confirmed with two independent tools: PowerShell 5.1
  `Get-FileHash` and GNU coreutils `sha256sum` 9.4.
- The working copy hash matches the original (custody log entry 5).

To verify a fresh download:

```powershell
Get-FileHash .\2026-01-31-traffic-analysis-exercise.pcap.zip -Algorithm SHA256
```

## Repository layout

```
CA2_Forensics/
├── custody_log.csv        Chain-of-custody log (append-only, 6 entries)
├── hash_evidence.ps1      Hashing + logging script (SHA-256 / MD5)
├── Notes/
│   └── 01_acquisition_notes.txt
├── Screenshots/           01–10, numbered to match the custody log
├── Original_Evidence/     (local only – not committed)
├── Working_Copy/          (local only – not committed)
└── Exports/               (local only – not committed)
```

## Chain of custody (summary)

| # | Time (UTC) | Action | Result |
|---|---|---|---|
| 1 | 2026-12-01 23:59:36 | Zip acquired and hashed | Size matches source |
| 2 | 2026-12-02 00:06:08 | Pcap hash attempted | **Invalid** – extraction folder hashed, not the file |
| 3 | 2026-12-02 00:07:06 | Working copy verified | **Invalid** – false match on empty hashes |
| 4 | 2026-12-02 00:11:42 | Correction: pcap hashed as a file | Valid hash recorded |
| 5 | 2026-12-02 00:12:08 | Working copy re-created | MATCH with original |
| 6 | 2026-12-02 00:24:01 | Source zip restored to evidence folder | Hash identical to entry 1 |

Entries 2–3 are kept, not deleted: the log is append-only, and the error was
detected (empty hash fields, 1-byte size) and corrected in entry 4. The script
was then changed to reject folders and empty hashes.

## Using the script

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\hash_evidence.ps1 -File ".\Working_Copy\<file>.pcap" -Action "Post-analysis integrity check" `
                    -CompareTo ".\Original_Evidence\<file>.pcap"
```

Each run appends a row (UTC time, analyst, action, size, SHA-256, MD5, tool,
integrity result) to `custody_log.csv`.

## Handling precautions

- Analysis is done only on the verified working copy.
- No objects exported from the capture are executed.
- Endpoint protection stays enabled.
- The exercise's answer page was not consulted before the analysis.

## AI use

AI assistance (Claude, Anthropic) was used for setup guidance, the hashing
script, the notes template and this README, in line with the module's AI
Fluency declaration. The analysis, findings and report are the student's own.
