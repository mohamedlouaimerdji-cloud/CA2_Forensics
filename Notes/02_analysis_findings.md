# CA2 – Analysis findings

| | |
|---|---|
| **Evidence analysed** | `Working_Copy/2026-01-31-traffic-analysis-exercise.pcap` (SHA-256 `F755444D...D7833`, verified in custody log entry 5) |
| **Tool** | Wireshark 4.6.8, time display set to UTC Date and Time of Day |
| **Analysis started (UTC)** | |
| **Analysis finished (UTC)** | |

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
| First packet (UTC) | |
| Last packet (UTC) | |
| Duration | |
| Number of packets | |

## 2. The six exercise questions

| # | Question | Answer | Filter used | Frame(s) | Time (UTC) | Corroborated by (frame) | Confidence | Screenshot |
|---|---|---|---|---|---|---|---|---|
| 1 | Infected client IP | | `ip.addr == 153.92.1.49` | | | | | 11 |
| 2 | Infected client MAC | | `dhcp` / Ethernet src | | | | | |
| 3 | Host name | | `dhcp` (option 12) | | | `nbns` / `kerberos.CNameString contains "$"` | | |
| 4 | User account | | `kerberos.CNameString and !(kerberos.CNameString contains "$")` | | | | | |
| 5 | User's full name | | `ldap` | | | | | |
| 6 | Domain at 153.92.1[.]49 | | `ip.addr == 153.92.1.49 and http.request` | | | `dns.a == 153.92.1.49` | | |

## 3. External destinations after infection

Filter: `http.request or tls.handshake.type == 1` (server name added as a column). Defang domains and IPs (`example[.]com`, `1.2.3[.]4`).

| First seen (UTC) | Destination domain | IP | Protocol / port | Frame | What it suggests | Confidence |
|---|---|---|---|---|---|---|
| | | | | | | |

## 4. Data volumes (exfiltration question)

**Statistics → Conversations → IPv4**

| External IP | Bytes client → server | Bytes server → client | Start (UTC) | Duration | Note |
|---|---|---|---|---|---|
| | | | | | |

## 5. Timeline

| Time (UTC) | Event | Source frames | Confidence | Note |
|---|---|---|---|---|
| | | | | |
| 2026-01-27 23:05 | SOC alert fires: ET MALWARE Lumma Stealer Victim Fingerprinting Activity | Source scenario (screenshot 01–02) | Established (per source) | Alert time from scenario, not from the capture – check it against the matching frame |
| | | | | |

## 6. What the evidence cannot show

| Gap | Why | What would have answered it |
|---|---|---|
| Content of TLS sessions | Encrypted | TLS keys from memory / endpoint logs |
| Which process made the connections | Pcap has no host-side data | Memory image, EDR / Sysmon logs |
| What was stolen from the host | Only network traffic captured | Disk image (browser profiles, staging files) |
| | | |

## 7. Final integrity check

| Time (UTC) | File | SHA-256 | Result | Custody log entry |
|---|---|---|---|---|
| | Working_Copy pcap | | | |
| | Original_Evidence pcap | | | |
| | Original_Evidence zip | | | |
