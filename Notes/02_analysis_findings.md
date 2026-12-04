# CA2 – Analysis findings

| | |
|---|---|
| **Evidence analysed** | `Working_Copy/2026-01-31-traffic-analysis-exercise.pcap` (SHA-256 `F755444D...D7833`, verified in custody log entry 5) |
| **Tool** | Wireshark 4.6.8, time display set to UTC Date and Time of Day |
| **Analysis started (UTC)** | 2026-12-03 ~14:46 (working copy opened in Wireshark; earlier 2026-12-02 ~00:40 open was a load check only) |
| **Analysis finished (UTC)** | 2026-12-04 14:49 (Wireshark closed without saving; 15:49 local, UTC+1). Analysis ran in two sessions: 2026-12-03 from ~14:46 and 2026-12-04 |

## Confidence levels

| Level | Test |
|---|---|
| **Established** | Two or more independent artefacts agree, and integrity is verified |
| **Suggested** | One artefact, several that share a single source, or a reasonable inference |
| **Unknown** | No artefact covers it, or the artefacts conflict |

## 1. Capture overview

**Statistics → Capture File Properties**

| Item | Value |
|---|---|
| First packet (UTC) | 2026-01-27 23:04:03 (dialog shows 2026-01-28 00:04:03 – analyst's local time, UTC+1; matches frame 1) |
| Last packet (UTC) | 2026-01-27 23:14:27 (dialog shows 2026-01-28 00:14:27 local, UTC+1) |
| Duration | 00:10:23 (623.925 s) |
| Number of packets | 51,181 |
| Bytes | 26,423,689 |
| Wireshark-computed hashes of the working copy | SHA-256 `f755444d0b6eac847e07b73dea0774084b232d8577f536547a12f39b959d7833` (matches PowerShell, custody log entries 4–5 – second, independent tool); SHA-1 `3c97dcb124fb4b7f21b82bf6c356640d9528e4f4` |
| Source | Statistics → Capture File Properties, screenshot 20 |

> **Time zone note:** the Capture File Properties dialog displays times in the analyst's local time zone (Europe/Paris, UTC+1), while the packet list is set to UTC. All times in these notes are UTC.

## 2. The six exercise questions

| # | Question | Answer | Filter used | Frame(s) | Time (UTC) | Corroborated by (frame) | Confidence | Screenshot |
|---|---|---|---|---|---|---|---|---|
| 1 | Infected client IP | `10.1.21.58` | `ip.addr == 153.92.1.49 and http.request` | 24500 | 2026-01-27 23:05:39 | ARP frames 14/16/18 ("Tell 10.1.21.58" from the same MAC) | Established | 12, 11 |
| 2 | Infected client MAC | `00:21:5d:c8:0e:f2` (Intel) | Ethernet II Src in frame 24500 | 24500 | 2026-01-27 23:05:39 | ARP frames 14/16/18; DHCP frame 1 | Established | 13, 11 |
| 3 | Host name | `DESKTOP-ES9F3ML` | `dhcp` (frame 3, Option 12 Host Name) | 3 | 2026-01-27 23:04:03 | NBNS registrations frames 5, 7, 9, 11 (same name); Kerberos AS-REQ frame 214 addresses field; same frame also shows Client MAC `00:21:5d:c8:0e:f2` requesting 10.1.21.58 | Established | 14, 11 |
| 4 | User account | `gwyatt` (realm `WIN11OFFICE`) | `kerberos.CNameString and !(kerberos.CNameString contains "$")` | 214 | 2026-01-27 23:04:24 | SAMR QueryUserInfo response from DC, frame 28574: Account Name `gwyatt` (independent of Kerberos) | Established | 15, 18 |
| 5 | User's full name | Gabriel Wyatt | `frame contains 79:00:61:00:74:00:74:00` ("yatt" in UTF-16) → SAMR QueryUserInfo response from DC | 28574 | 2026-01-27 23:06:12 | Same response gives Account Name `gwyatt` (frame 28574), matching the Kerberos logon account (frame 214); LDAP not usable (encrypted, screenshot 16) | Established | 17, 18 |
| 6 | Domain at 153.92.1[.]49 | `whitepepper[.]su` | `ip.addr == 153.92.1.49 and http.request` (Host header) | 24500 | 2026-01-27 23:05:39 | DNS: query frame 23721 / response frame 23723 (23:05:36) – `whitepepper[.]su` A → 153.92.1[.]49, answered by DC/DNS 10.1.21.2; repeated at 23:05:38 and 23:05:46 | Established | 13, 19 |

## 3. External destinations (suspicious ones)

Filter: `http.request or tls.handshake.type == 1` (server name added as a column). Defang domains and IPs (`example[.]com`, `1.2.3[.]4`).

| First seen (UTC) | Destination domain | IP | Protocol / port | Frame | What it suggests | Confidence |
|---|---|---|---|---|---|---|
| 2026-01-27 23:04:49 | `media.megafilehub4[.]lat` | 104.21.48[.]156 (Cloudflare) | TLS 1.3 / TCP 443 | 2408 | File-hosting-style name on a `.lat` domain; preceded by `www.google.com` (frame 2332, 23:04:49.09) and followed by Cloudflare helper hosts – possible visit to a download page. Followed by ~20,000 frames (2789→22754, 23:04:52–23:05:06) with no new TLS hello – possible large download, to be checked in Conversations | Suggested (SNI only; content encrypted) |
| 2026-01-27 23:04:49 | `hiyter[.]com` (from DNS; TLS SNI shows only `cloudflare-ech.com`) | 104.21.22[.]231 (Cloudflare) | TLS 1.3 / TCP 443 | 2374/2377 (DNS), 2382 (TLS) | Contacted between `www.google.com` (23:04:49.09) and `media.megafilehub4[.]lat` (23:04:49.89); very little data – possible redirector in the delivery chain | Established (contact); Unknown (purpose) |
| 2026-01-27 23:04:52 | `arch.filemegahab4[.]sbs` (from DNS; TLS SNI shows only `cloudflare-ech.com`) | 104.21.46[.]67 (Cloudflare) | TLS 1.3 / TCP 443 | 2774 (DNS), 2789 (TLS) | ~16 MB download; look-alike of `megafilehub4`, `.sbs` domain | Suggested – strong |
| 2026-01-27 23:05:34 | `whooptm[.]cyou` | 62.72.32[.]156 | TLS 1.3 / TCP 443 | 23675 | `.cyou` domain contacted 2 s before first whitepepper DNS lookup – possible second malware server | Suggested (SNI only; content encrypted) |
| 2026-01-27 23:05:39 | `whitepepper[.]su` | 153.92.1[.]49 | HTTP / TCP 80 | 24500 | Malware check-in (`GET /api/set_agent?id=...`); User-Agent imitates Chrome 144 on Windows 10 | Established (traffic); Suggested (that it is Lumma C2) |
| 2026-01-27 23:06:06 | `holiday-forever[.]cc` | 80.97.160[.]24 | TLS 1.3 / TCP 443 | 27839 | Odd `.cc` name contacted seconds after the C2 upload; ~120 kB received | Suggested |
| 2026-01-27 23:06:10 | `communicationfirewall-security[.]cc` | 104.21.9[.]36 (Cloudflare) | TLS 1.3 / TCP 443 | 28013, 28182 | Security-themed lure name on `.cc`; ~137 kB received | Suggested |
| | | | | | | |

**After 23:06:12** (filter `(http.request or tls.handshake.type == 1) and !ssdp and frame.number > 28182`, screenshot 25): only 7 TLS connections, all to Microsoft services (`login.microsoftonline.com`, `settings-win.data.microsoft.com`, `v10/v20.events.data.microsoft.com`, `fd.api.iris.microsoft.com`, `ecs.office.com`) between 23:10:11 and 23:14:25. No further suspicious destinations observed. Limitation: this method sees only server names in TLS Client Hellos and plain HTTP; names hidden by ECH, QUIC sessions or direct-IP connections would need the Conversations table (screenshot 22) to spot.

### Content of the first C2 exchange (plain HTTP)

Follow → HTTP Stream on frame 24601 (`tcp.stream eq 99`, 16 kB, 3 turns; screenshot 28 shows the end of the POST and the `cant open archive` reply); full text in `Notes/streams/http_stream_whitepepper_frames24500-24601.txt`.

| Item | What the stream shows | Confidence |
|---|---|---|
| GET `/api/set_agent?id=3BF67EC0...&token=842e2802...` (frame 24500) | Browser-style request (`Accept: text/html`, `Upgrade-Insecure-Requests: 1`, Chrome 144 User-Agent) | Established |
| Server response (nginx/1.29.1, 23:05:39 GMT) | HTML page titled "test" containing JavaScript that collects a device/browser fingerprint (platform, User-Agent, language, WebGL GPU, canvas fingerprint, network, screen, CPU threads, fonts, WebRTC, audio, plugins), POSTs it back with `&act=log`, then redirects to `about:blank` | Established |
| POST `...&act=log` (frame 24601, `Content-Length: 8023`) | Fingerprint values: Win32 / Chrome 144 / en-US, 12 CPU threads, AMD Radeon R9 200 Series GPU, 1920×1080 screen, PDF-viewer plugins, timestamp `2026-01-27T23:05:40.634Z` (matches frame time). **No credentials, cookies or files in this POST** | Established |
| Server reply to the POST | `cant open archive 172.56.88.98-038485b1855ec7a1ba5bbda042ad17a1.zip` – C2 refers to a zip archive named after an IP address (likely the site's public IP) | Established (text); Suggested (that the C2 expected a stolen-data archive and could not open it at that moment) |
| Interpretation | Matches the alert name "Victim Fingerprinting". Fingerprint data linked to an identifiable user/device may be personal data (online identifiers) | Suggested |
| Where the rest of the upload went | See "TCP connections to the C2" below – the bulk upload is on TCP 443 (encrypted) | – |

### TCP connections to the C2 (153.92.1[.]49)

Filter `ip.addr == 153.92.1.49`, Statistics → Conversations → TCP (limit to display filter), screenshot 26. 24 TCP connections in total. Start = 23:04:03.909 + Rel Start.

| Start (UTC) | Client port → server port | Host → C2 | C2 → host | Duration | Note |
|---|---|---|---|---|---|
| 23:05:36 | 56198 → 443 | 4 kB | 38 kB | 8.1 s | First connection to the C2 – TLS Client Hello frame 23728 (23:05:36.43), `SNI=whitepepper.su`, 3 s before the plain-HTTP GET |
| 23:05:39 | 54492 → 80 | 10 kB | 4 kB | 4.1 s | Plain-HTTP fingerprint exchange (frames 24500–24601) |
| 23:05:44 | 63273 → 443 | **264 kB** | 12 kB | 1.8 s | Upload |
| 23:05:46 | 49295 → 80 | 10 kB | 4 kB | 4.1 s | Second plain-HTTP check-in (frames 25270–25286) |
| 23:05:54 | 61826 → 443 | **405 kB** | 14 kB | 2.2 s | Upload |
| 23:05:56 – 23:06:05 | 61827–61836 → 443 (10 connections) | ~2–3 kB each | ~3 kB each | ~0.7–0.9 s each | Regular short exchanges – beacon-like |
| 23:06:02 | 61834 → 443 | **~1 MB** | 43 kB | 2.8 s | Largest upload |
| (others) | various → 80 / 443 | ≤ 2 kB | ≤ 1 kB | < 4 s | Short / failed connections |

**Server name on the TLS connections:** filter `ip.addr == 153.92.1.49 and tls.handshake.type == 1` (screenshot 27) shows 16 Client Hellos from 23:05:36.43 (frame 23728) to 23:06:05.94 (frame 27817), every one with `SNI=whitepepper.su`. The encrypted uploads therefore went to the C2 domain itself (Established).

**Reading:** ~1.7 MB was uploaded to the C2 over TLS between 23:05:44 and 23:06:05 (Established – volume). This follows the C2's plain-HTTP reply at 23:05:40 referring to a zip archive named after an IP address, which **suggests** the stealer then uploaded its stolen-data archive in encrypted chunks (Suggested). The content of the uploads cannot be seen (Unknown) – the capture cannot show which credentials, cookies or files were taken.

## 4. Data volumes (exfiltration question)

**Statistics → Conversations → IPv4**

Screenshot 22 (display filter cleared). Start = first packet 23:04:03.909 + Rel Start.

| External IP | Bytes client → server | Bytes server → client | Start (UTC) | Duration | Note |
|---|---|---|---|---|---|
| 104.21.46[.]67 (Cloudflare; SNI `cloudflare-ech.com` – real host hidden by Encrypted Client Hello; DNS shows `arch.filemegahab4[.]sbs`) | 630 kB | **16 MB** | 23:04:52 | 22.4 s | Largest transfer in the capture: a ~16 MB download, seconds after `media.megafilehub4[.]lat`. DNS response frame 2774 (23:04:52.27) resolved `arch.filemegahab4[.]sbs` → 104.21.46[.]67 / 172.67.136[.]13, 0.04 s before the connection (frame 2789) – screenshot 30. Download: Established. Source = `arch.filemegahab4[.]sbs`: Suggested (strong – DNS + timing; Cloudflare IPs are shared). That it was the malware: Suggested |
| 153.92.1[.]49 (`whitepepper[.]su`, C2) | **2 MB** | 150 kB | 23:05:36 | 30.2 s | Host sent ~13× more than it received to the C2 server: Established. That it is stolen data: Suggested (HTTP, so content may be inspectable) |
| 104.21.48[.]156 (`media.megafilehub4[.]lat`) | 167 kB | 50 kB | 23:04:49 | 24.8 s | Download-page visit |
| 80.97.160[.]24 (`holiday-forever[.]cc`) | 6 kB | 120 kB | 23:06:06 | 3.7 s | Starts right after the C2 upload ends; SNI from frame 27839 (screenshot 23) |
| 104.21.9[.]36 (`communicationfirewall-security[.]cc`, Cloudflare) | 18 kB | 137 kB | 23:06:10 | 5.5 s | Starts right after the C2 upload ends; SNI from frames 28013, 28182 (screenshots 23–24) |
| 10.1.21[.]2 (internal DC) | 3 MB | 2 MB | 23:04:05 | whole capture | Internal traffic – not exfiltration |

## 5. Timeline

| Time (UTC) | Event | Source frames | Confidence | Note |
|---|---|---|---|---|
| 2026-01-27 23:04:03 | `DESKTOP-ES9F3ML` (MAC `00:21:5d:c8:0e:f2`) obtains 10.1.21.58 by DHCP (Discover/Offer/Request/ACK) | 1–4 | Established | Start of capture; host name in DHCP Option 12 |
| 2026-01-27 23:04:04 | Host registers NetBIOS names `DESKTOP-ES9F3ML` and domain `WIN11OFFICE` from temporary address 169.254.227.202 | 5–13 | Established | Link-local address used before DHCP completed |
| 2026-01-27 23:04:05 | MAC `00:21:5d:c8:0e:f2` announces itself as 10.1.21.58 (ARP) | 14, 16, 18 | Established | |
| 2026-01-27 23:04:24 | User `gwyatt` authenticates to the domain `WIN11OFFICE` from `DESKTOP-ES9F3ML` (Kerberos AS-REQ to DC 10.1.21.2) | 214, 222, 224 | Established (account confirmed by SAMR, frame 28574) | Logon ~75 s before the first malware check-in; AS-REQ also names `DESKTOP-ES9F3ML<20>` |
| 2026-01-27 23:04:24 | SAMR user lookup by the host during logon (LookupNames / QueryUserInfo) | 353, 358 | Established (traffic) | Routine at logon |
| 2026-01-27 23:04:49.26 | DNS: `hiyter[.]com` → 104.21.22[.]231; TLS connection 0.03 s later with ECH cover name `cloudflare-ech.com` | 2374, 2377, 2382; screenshot 31 | Established (contact); Unknown (purpose – possible redirector) | Between the Google visit and the download page |
| 2026-01-27 23:04:49 | Google visit, then TLS connection to `media.megafilehub4[.]lat` (104.21.48[.]156) and Cloudflare helper hosts | 2332, 2408–2789 | Suggested | Possible download page; content encrypted |
| 2026-01-27 23:04:52.27 | DNS: `arch.filemegahab4[.]sbs` resolves to 104.21.46[.]67 and 172.67.136[.]13 | 2768 (query), 2774 (response); screenshot 30 | Established | Look-alike of `megafilehub4`; `.sbs` domain |
| 2026-01-27 23:04:52 – 23:05:14 | ~16 MB downloaded from 104.21.46[.]67 (Cloudflare, SNI `cloudflare-ech.com`; name hidden by ECH, but DNS 0.04 s earlier points to `arch.filemegahab4[.]sbs`) | 2789–22754; Conversations (screenshot 22) | Established (download); Suggested – strong (source = `arch.filemegahab4[.]sbs`); Suggested (that it delivered the malware) | Pattern: Google → `hiyter[.]com` (possible redirector) → `media.megafilehub4[.]lat` (download page) → `arch.filemegahab4[.]sbs` (file) |
| 2026-01-27 23:05:34 | TLS connection to `whooptm[.]cyou` (62.72.32[.]156) | 23675 | Suggested | 2 s before first whitepepper lookup |
| 2026-01-27 23:05:36 | First observed contact with the C2 domain: host resolves `whitepepper[.]su` → 153.92.1[.]49 via internal DNS 10.1.21.2 | 23721, 23723 | Established | 3 s before first check-in; HTTPS-record queries return only an SOA from ns1.reg[.]ru. This is the first *observed* contact, not necessarily when the infection began: capture starts 23:04:03, and contact ~70 s after logon is also consistent with malware already present and launched at logon. Infection time and vector: Unknown unless evidence is found in 23:04:24–23:05:36 |
| 2026-01-27 23:05 | SOC alert fires: ET MALWARE Lumma Stealer Victim Fingerprinting Activity | Source scenario (screenshot 01–02) | Established (per source) | Alert time from scenario, not from the capture – check it against the matching frame |
| 2026-01-27 23:05:36.43 | First TLS connection to `whitepepper[.]su` (Client Hello, SNI) | 23728 | Established | Earliest observed connection to the C2; encrypted |
| 2026-01-27 23:05:39 | First plain-HTTP check-in: `GET /api/set_agent` to `whitepepper[.]su` | 24500 | Established | Matches the alert time; this is the traffic the IDS signature could read |
| 2026-01-27 23:05:40 | First `POST` (`&act=log`, 8,023 bytes): browser/device fingerprint sent to C2; C2 replies `cant open archive 172.56.88.98-...zip` | 24601 | Established (content); Suggested (archive reference = stealer log archive) | Fingerprint only – no credentials in this POST (HTTP stream text in Notes/streams) |
| 2026-01-27 23:05:47 | Second check-in: `GET` then `POST` to the same URL | 25270, 25286 | Established | Repeats the pattern ~8 s later |
| 2026-01-27 23:05:44 – 23:06:05 | ~1.7 MB uploaded from host to C2 153.92.1[.]49 over TLS (TCP 443) in three main transfers: 264 kB (23:05:44), 405 kB (23:05:54), ~1 MB (23:06:02); plus 10 short beacon-like TLS connections 23:05:56–23:06:05 | Conversations TCP (screenshot 26); SNI (screenshot 27) | Established (volume, to `whitepepper[.]su`); Suggested (stolen-data archive); Unknown (content) | Follows the C2 reply referring to a zip archive (23:05:40) |
| 2026-01-27 23:06:06 | TLS connection to `holiday-forever[.]cc` (80.97.160[.]24), ~120 kB received | 27839; screenshots 22–23 | Established (traffic); Suggested (follow-on malware infrastructure) | Seconds after the C2 upload ends |
| 2026-01-27 23:06:10 | TLS connections to `communicationfirewall-security[.]cc` (104.21.9[.]36), ~137 kB received | 28013, 28182; screenshots 22–24 | Established (traffic); Suggested (follow-on malware infrastructure) | Security-themed lure name; `.cc` |
| 2026-01-27 23:06:12 – 23:06:15 | Burst of 20+ SAMR/LSARPC account lookups from 10.1.21.58 to DC 10.1.21.2 (LookupNames, lsa_LookupNames3, QueryUserInfo, LookupRids) | 28336–47219 | Established (traffic); Suggested (purpose: possible domain account reconnaissance by the malware, or normal Windows activity) | ~25 s after the second check-in; purpose cannot be determined from the network alone |
| 2026-01-27 23:06:15 – 23:14:27 | No further suspicious destinations observed; only Microsoft background services from 23:10:11 | 50835–51165; screenshot 25 | Suggested (absence based on SNI/HTTP only) | Capture ends 23:14:27 |
| | | | | |

## 6. What the evidence cannot show

| Gap | Why | What would have answered it |
|---|---|---|
| Content of TLS sessions, including the ~1.7 MB uploaded to the C2 on TCP 443 | Encrypted | TLS session keys from host memory; the staged archive on a disk image; endpoint logs |
| Real destination of the 16 MB download – *partly recovered* | ECH hides the server name in TLS behind `cloudflare-ech.com`; the name leaked only through the preceding plain DNS lookup (`arch.filemegahab4[.]sbs`, frame 2774). With DNS-over-HTTPS even this would be invisible, and a shared Cloudflare IP means the link remains an inference | DNS server logs; browser history and the downloaded file on a disk image; memory image; proxy logs |
| LDAP directory queries/results between 10.1.21.58 and DC 10.1.21.2 (e.g. user's full name) | LDAP is protected by SASL GSS-API privacy, Kerberos ticket encrypted with AES256-CTS-HMAC-SHA1-96 (frame 22986); no readable searchResEntry (screenshot 16) | DC directory/audit logs, or a memory image of the host |
| Which process made the connections | Pcap has no host-side data | Memory image, EDR / Sysmon logs |
| What was stolen from the host | Only network traffic captured | Disk image (browser profiles, staging files) |
| | | |

## 7. Final integrity check

Run with `hash_evidence.ps1` after Wireshark was closed without saving (14:49 UTC). Screenshot 29; custody log entries 7–9.

| Time (UTC) | File | SHA-256 | Result | Custody log entry |
|---|---|---|---|---|
| 2026-12-04 14:50:25 | Working_Copy pcap | `F755444D0B6EAC847E07B73DEA0774084B232D8577F536547A12F39B959D7833` | MATCH with Original_Evidence pcap; identical to entries 4–5 | 7 |
| 2026-12-04 14:50:25 | Original_Evidence pcap | `F755444D0B6EAC847E07B73DEA0774084B232D8577F536547A12F39B959D7833` | Unchanged since entry 4 | 8 |
| 2026-12-04 14:50:28 | Original_Evidence zip | `754B777A5CABE079B86B93663AD9D71E1767174D7CE513F19BC7710F8B0AA573` | Unchanged since entries 1 and 6 | 9 |

Mid-analysis, Wireshark's own Capture File Properties also computed SHA-256 `f755444d...959d7833` for the working copy (screenshot 20) – a second, independent tool agreeing with PowerShell.

**Conclusion:** the evidence was not altered by the analysis.
