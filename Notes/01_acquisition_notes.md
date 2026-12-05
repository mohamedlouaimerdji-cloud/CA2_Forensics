# CA2 – Evidence acquisition notes

| | |
|---|---|
| **Case** | Lumma Stealer traffic analysis (CA2, Incident Analysis & Response) |
| **Analyst**| Mohamed Louai Merdji / 2026197
| **Times** | UTC unless stated. Local time zone at acquisition: Europe/Paris (UTC+01:00) |
| **Compiled** | 2026-12-02, from the custody log, file metadata and screenshots 01–10 |


"TUF-DASH-F15" in `custody_log.csv` is the Windows account/host name of the analyst's laptop, recorded automatically by `hash_evidence.ps1`. Every action in the log was carried out by the analyst named above.

## 1. Source

| | |
|---|---|
| **Publisher** | malware-traffic-analysis.net (Brad Duncan) |
| **Exercise** | "2026-01-31 - Traffic Analysis Exercise: Lumma in the Room-ah" |
| **URL** | <https://www.malware-traffic-analysis.net/2026/01/31/index.html> |
| **Published file** | `2026-01-31-traffic-analysis-exercise.pcap.zip` |
| **Published size** | 21,724,195 bytes |
| **Zip password** | Per the site's published scheme on its "About" page (screenshot 03) |
| **Answers page** | Linked from the exercise page. **Not opened before analysis.** |
| **Source warnings** | The About page says pcaps may contain malware, may be flagged by antivirus, and carry an infection risk on Windows hosts (screenshot 03) |

### Scenario as given by the source (screenshots 01–02)

- SOC alert: ET MALWARE Lumma Stealer Victim Fingerprinting Activity
- Triggered on traffic from `153.92.1[.]49` over TCP port 80, 2026-01-27 23:05 UTC
- LAN `10.1.21.0/24`, domain `win11office[.]com`, AD name `WIN11OFFICE`
- DC `10.1.21.2` (`WIN-LU4L24X3UB7`), gateway `10.1.21.1`, broadcast `10.1.21.255`
- Task: identify infected client IP, MAC, host name, user account, user's full name, and the domain at `153.92.1[.]49` that triggered the alert.

### Why this dataset

Publicly published training set with a realistic AD/SOC scenario, a single capture of manageable size, and a credential-stealing malware family that raises a plausible GDPR Art. 33 / NIS2 reporting question. Users and hosts in the capture are part of a lab environment, not real data subjects.

## 2. Acquisition and handling

Matches `custody_log.csv`.

### Entry 1 – 2026-12-01 23:59:36 – Zip acquired

Zip hashed after download into `Original_Evidence`. Size 21,724,195 bytes = published size (first integrity check passed). *(screenshot 04)*

- SHA-256 `754B777A5CABE079B86B93663AD9D71E1767174D7CE513F19BC7710F8B0AA573`
- MD5 `C09C5FB1F414817D314DE4569ED9FFBF`

### Entry 2 – 2026-12-02 00:06:08 – INVALID

Hashed the extraction **folder**, not the pcap. Windows File Explorer "Extract All" created a folder named `2026-01-31-traffic-analysis-exercise.pcap` containing the file. Size shown as 1, hash fields empty. *(screenshot 05)*

> **Clarification:** the log's Action text reads "7-Zip/Explorer". The tool actually used was Windows File Explorer "Extract All" only; 7-Zip was not used. The log entry is left unedited and corrected here.

### Entry 3 – 2026-12-02 00:07:06 – INVALID

Same folder copied to `Working_Copy`; script reported a false MATCH because both hash values were empty. *(screenshot 06)*

- **Detection:** empty hash fields and an implausible size of 1 byte.
- **Fix:** script amended to refuse folders and empty hashes; pcap moved out of the extraction folder; empty folder copy removed from `Working_Copy`.

### Entry 4 – 2026-12-02 00:11:42 – CORRECTION

Pcap hashed as a file. Size 27,242,609 bytes. *(screenshot 07)*

- SHA-256 `F755444D0B6EAC847E07B73DEA0774084B232D8577F536547A12F39B959D7833`
- MD5 `C55EF41F34D6C20F5B2988A59835279E`

### Entry 5 – 2026-12-02 00:12:08 – Working copy verified

Working copy re-created and verified. SHA-256 identical to entry 4 → **MATCH**. *(screenshot 08)*

### Entry 6 – 2026-12-02 00:24:01 – Source zip restored

Source zip found missing from `Original_Evidence`; restored and re-hashed. SHA-256 identical to entry 1. *(screenshot 10)*

- **Cause:** zip deleted by mistake by the analyst (not removed by antivirus).
- **Restored from:** Windows Recycle Bin.
- Restored copy is bit-for-bit identical to the original (same SHA-256), so evidence integrity was not affected.

### Entry 7 – 2026-12-04 14:50:25 – Post-analysis check of working copy

Working copy re-hashed after Wireshark was closed without saving (14:49 UTC) and compared with the original pcap. SHA-256 `F755444D0B6EAC847E07B73DEA0774084B232D8577F536547A12F39B959D7833` → **MATCH**. *(screenshot 29)*

### Entry 8 – 2026-12-04 14:50:25 – Post-analysis check of original pcap

Original pcap re-hashed: SHA-256 identical to entries 4 and 5 (unchanged). *(screenshot 29)*

### Entry 9 – 2026-12-04 14:50:28 – Post-analysis check of original zip

Original zip re-hashed: SHA-256 `754B777A5CABE079B86B93663AD9D71E1767174D7CE513F19BC7710F8B0AA573`, identical to entries 1 and 6 (unchanged). *(screenshot 29)*

### After entry 9 – evening session, 4 December (no log entry)

The working copy was reopened in Wireshark on the evening of 2026-12-04 (about 21:15–21:30 UTC) for two DNS checks (screenshots 30–31). It was opened read-only and closed without saving, but **no hash check was run after that session**. This is a recorded gap in the chain of custody.

### Second-tool check (mid-analysis)

Wireshark's Capture File Properties (2026-12-03, screenshot 20) computed SHA-256 `f755444d…959d7833` for the working copy, matching PowerShell – an independent second tool.

Custody log entries were never edited or deleted; errors are recorded as corrections.

## 3. Tools and environment

| | |
|---|---|
| **Host** | Windows (x64) laptop, endpoint protection (Windows Defender) left enabled |
| **Hashing** | PowerShell 5.1.26100.9818 `Get-FileHash` (SHA-256 + MD5), via `hash_evidence.ps1` (script in appendix) |
| **Extraction** | Windows File Explorer "Extract All" (created the subfolder behind entries 2–3) |
| **Analysis** | Wireshark 4.6.8 (v4.6.8-0-ge677bf052328) |
| **Also installed** | Autopsy (disk images) – not used for this evidence type |

## 4. Folder layout

| Folder | Contents |
|---|---|
| `Original_Evidence` | Zip + extracted pcap (read-only by procedure, never analysed) |
| `Working_Copy` | Verified copy – the **only** file opened for analysis |
| `Screenshots` | 01–10, numbered to match the custody log |
| `Exports` | Analysis outputs |
| `Notes` | This file |

## 5. Safety and ethics precautions

- Analysis confined to the verified working copy.
- No files to be exported from the pcap and executed.
- Antivirus not disabled; if it quarantines evidence, record it and do not override.
- Answers page not consulted before own analysis; if checked afterwards, state this in the methodology.
- Public training data only; no real personal data processed.
- AI assistance (Claude) used for setup guidance and for drafting these notes; this chat to be included verbatim in Appendix A. `hash_evidence.ps1` was written by the analyst. No evidence files (zip or pcap) were uploaded to any AI tool.

## 6. Status

- Analysis completed in two sessions: 2026-12-03 from ~14:46 UTC and 2026-12-04 until 14:49 UTC (Wireshark closed without saving), plus the short evening DNS-check session above.
- Post-analysis hashes logged as entries 7–9 (all unchanged). No check after the evening session (see above).
- Analysis record: `Notes/02_analysis_findings.md`.
