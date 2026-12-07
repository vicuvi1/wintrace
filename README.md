<div align="center">

# 🪟 WinTrace

**Windows event log triage for SOC analysts**

Analyze EVTX, XML, and JSON locally in a browser or with a dependency-free Node CLI. Turn Windows events into an investigation timeline, review the records behind each finding, and export evidence for a case handoff.

[Open the real EVTX demo](https://vicuvi1.github.io/wintrace/#sample=08&tab=detections) · [Two-minute case review](docs/evtx-case-review.md) · [Run the tests](#tests)

![CI](https://github.com/vicuvi1/wintrace/actions/workflows/ci.yml/badge.svg)
![CodeQL](https://github.com/vicuvi1/wintrace/actions/workflows/codeql.yml/badge.svg)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![Privacy](https://img.shields.io/badge/logs-never%20leave%20your%20browser-34d399)
![License](https://img.shields.io/badge/license-MIT-blue)

![WinTrace traces an Administrators group change to its source Windows records](docs/evtx-correlation.png)

</div>

## Two-minute interview walkthrough

**Question.** Did a newly created account join local Administrators? Open the real Windows EVTX and follow Security records **51** and **58**. The account SIDs match on the same host. Then open the synthetic benign unlock control and compare the two outcomes. The case review shows exactly what to click, what the records establish, and what to verify before escalating.

[Read the case review](docs/evtx-case-review.md) · [Open raw record 58](https://vicuvi1.github.io/wintrace/#sample=08&record=58) · [See the exported handoff](docs/evtx-case-report.md)

[Read the completed Tier 1 SOC analyst handoff](docs/tier1-soc-handoff.md) — lab evidence, confirmed facts, authorization checks and Tier 2 escalation criteria.

For a second scenario, follow a [synthetic password spray](docs/password-spray-case-study.md) from 24 failures to a later network logon.

## Why it's interesting

- **I wrote the EVTX parser myself.** `.evtx` is a binary format: 64 KB chunks of "Binary XML" with shared templates, inline name tables and typed substitution values (SIDs, GUIDs, FILETIMEs, hex, nested XML). WinTrace decodes it in plain JavaScript and is checked for record counts and first-record parity against the [python-evtx](https://github.com/williballenthin/python-evtx) reference files: 1,601 / 2,261 records, 0 errors, identical first record.
- **It tells a story, not just a list of alerts.** Detections are ordered and phrased as *"The attacker guessed passwords… got in… created a backdoor admin… deleted shadow copies… cleared the Security log."*
- **Correlation, not just matching.** A failed-logon burst followed by a matching 4624 on the same host, source IP, account and logon type. Account creation and privileged group changes correlate by account SID on the same audit host.
- **It decodes what attackers hide.** Base64 `-EncodedCommand` PowerShell is decoded and re-checked: an encoded download cradle escalates to critical.
- **Private and dependency-free.** Everything runs in the browser tab; the same engine powers a CLI. 22 tests, CI on Node 20/22/24, CodeQL.

## What it detects

| Stage | Detections |
|---|---|
| **Initial access** | Brute force and password spraying (4625/4771), brute force that **succeeded**, RDP logons from the internet, Office apps spawning shells (macros) |
| **Execution** | Encoded PowerShell (**decoded**), download cradles, WMI process creation, PsExec, services and tasks running suspicious commands |
| **Persistence** | New services (7045/4697), scheduled tasks (4698), Run keys and Startup folder (Sysmon 12/13/11), new accounts, accounts added to admin groups, **backdoor admins** |
| **Defense evasion** | Security/System **log cleared** (1102/104, `wevtutil cl`), audit policy changes, Defender disabled or excluded, firewall disabled, AMSI bypass, mshta / regsvr32 / rundll32 abuse, certutil decode |
| **Credential access** | **LSASS access** (Sysmon 10), comsvcs MiniDump, procdump, **Mimikatz**, SAM/SYSTEM hive saving, **NTDS.dit** theft, **DCSync** (4662 replication rights), **Kerberoasting** (RC4 4769 bursts), **AS-REP roasting**, Rubeus |
| **Discovery** | BloodHound / AdFind, bursts of `whoami`, `net group /domain`, `nltest`, `systeminfo`… |
| **Lateral movement** | **Pass-the-hash** (logon type 9 seclogo, NTLM without session key), ADMIN$ / C$ access, PSEXESVC copied and installed |
| **C2 & impact** | PowerShell / LOLBins connecting to the internet, certutil / BITS downloads, **shadow copy deletion** (ransomware precursor), Defender malware detections |

Sources: Security, System, Sysmon, PowerShell Operational, Windows Defender, RDP (TerminalServices) and Task Scheduler logs.

## Screenshots

| | |
|---|---|
| ![Attack story](docs/story.png) **Attack story**: an RDP brute force that ends in ransomware preparation | ![Detections](docs/detections.png) **Detections**, with the encoded PowerShell decoded |
| ![MITRE](docs/mitre.png) **ATT&CK matrix**, coloured by worst severity | ![Timeline](docs/timeline.png) **Timeline**: search, filter, expand any event's raw fields |
| ![Entities](docs/entities.png) **Accounts, hosts and IPs**: who failed, who got in | ![Kerberoasting](docs/kerberoast.png) **Kerberoasting and AS-REP roasting** on a domain controller |
| ![Clean](docs/clean.png) **Synthetic normal-workday control** stays at 0/100 | ![Light](docs/light.png) **Light theme** |

## Use it

**In the browser:** open the [live demo](https://vicuvi1.github.io/wintrace/) and drop logs from `C:\Windows\System32\winevt\Logs\` (Security.evtx, System.evtx, `Microsoft-Windows-Sysmon%4Operational.evtx`…). Drop several files from the same host and they are merged into one timeline.

**From the terminal** (Node 20+, no `npm install`):

```bash
git clone https://github.com/vicuvi1/wintrace.git && cd wintrace
node cli.js samples/01-rdp-bruteforce-ransomware-prep.xml
node cli.js Security.evtx System.evtx Sysmon.evtx        # one merged timeline
node cli.js Security.evtx --md > incident-report.md       # Markdown incident report
node cli.js Security.evtx --csv --notable > evidence.csv  # timeline of the evidence
node cli.js Security.evtx --navigator > layer.json        # MITRE ATT&CK Navigator layer
node cli.js Security.evtx --fail-above 49                 # exit code 2 when an attack is found
```

### Tune authentication detections

Save a JSON policy file and pass it to `node cli.js Security.evtx --auth-policy policy.json`. The browser uses the same built-in defaults. An override file can include just the settings you want to change.

```json
{
  "guessAttempts": 10,
  "guessMinutes": 10,
  "sprayAttempts": 10,
  "sprayAccounts": 5,
  "sprayMinutes": 30,
  "followUpMinutes": 60
}
```

A successful logon after a burst is a lead for investigation. Validate it with gateway, identity or endpoint telemetry before attributing the session. The risk score is a triage heuristic across the imported logs.

Export a live machine's logs as XML if you prefer: `wevtutil qe Security /f:xml /c:5000 > security.xml`.

## Samples

[`samples/`](samples) contains seven synthetic incidents generated by [`tools/make_samples.py`](tools/make_samples.py). They follow the real Windows and Sysmon event schemas; the domain is `corp.example`, attacker addresses are RFC 5737 documentation IPs, and no real malware is involved.

| Sample | Story | Risk score |
|---|---|---|
| `01-rdp-bruteforce-ransomware-prep` | RDP brute force from the internet → success → recon → backdoor admin → Defender off → shadow copies deleted → log cleared | 🟥 99 |
| `02-kerberoasting-asrep-roasting` | Rubeus requests RC4 tickets for 5 service accounts + AS-REP roasting | 🟧 66 |
| `03-phishing-macro-mimikatz-lsass` | Word macro → encoded PowerShell → AMSI bypass → Mimikatz → LSASS MiniDump → Run key | 🟥 99 |
| `04-pass-the-hash-psexec-lateral` | runas /netonly pass-the-hash → NTLM logon → PSEXESVC over ADMIN$ → scheduled task | 🟥 93 |
| `05-dcsync-ntds-theft` | DCSync replication by a user account, NTDS.dit and SYSTEM hive copied | 🟥 85 |
| `06-password-spraying-internet` | 12 accounts sprayed from one IP, one password works | 🟧 51 |
| `07-normal-workday-clean` | Logons, Office, Chrome, Teams: the control sample | 🟩 0 |

Real logs work too: on python-evtx's `security.evtx` WinTrace spots an account that was created and immediately added to Administrators; on `system.evtx` it finds PsExec and the BCWipe wiping tool being installed as services.

## How it works

```mermaid
flowchart LR
    A[.evtx bytes] --> B[EVTX parser<br/>chunks · BinXML · templates]
    X[XML / JSON] --> N
    B --> N[Normalizer<br/>one event shape]
    N --> D[Describer<br/>plain-English timeline]
    D --> R[Rules<br/>single-event + correlations]
    R --> S[Score · verdict · attack story<br/>entities · ATT&CK]
    S --> U[Web UI · CLI · Markdown · CSV · Navigator]
```

```
src/
├── evtx.js       EVTX binary parser: file/chunk headers, BinXML tokens, templates, typed values
├── xml.js        safe mini XML reader for Event Viewer / wevtutil exports (no DTDs, no external entities)
├── events.js     format detection + normalization (EVTX, XML, Winlogbeat/ECS JSON, NDJSON, Get-WinEvent JSON)
├── describe.js   plain-English line + user/IP/process for ~70 event types
├── rules.js      30+ detections: command-line rules, single-event rules, time-window correlations
├── analyze.js    scoring, verdict, attack story, entities (SIDs resolved to names), histogram
├── mitre.js      ATT&CK techniques and tactics
├── auth.js      scoped, configurable authentication correlation
└── report.js     Markdown report, CSV timeline (formula-injection safe), JSON, ATT&CK Navigator layer
```

### Security of the tool itself

Event logs are attacker-controlled (an attacker can write anything into a command line or a username), so:

- log content is only rendered with `textContent` / DOM APIs, never `innerHTML`;
- strict page CSP: `script-src 'self'`, no inline scripts or styles, no network connections at all (`connect-src 'self'`);
- the XML reader ignores DTDs and external entities, so XXE-style tricks can't work;
- CSV exports are guarded against formula injection.

## Tests

```bash
node --test
```

22 tests cover authentication correlation and negative controls, EVTX header and chunk values, record counts and the first record compared with python-evtx, SID/hex decoding, a malformed real-world file, every attack sample, the clean control, real-log detections, JSON input flavours, IP classification and all exports.

## Roadmap

- [ ] Sigma rule import (run community Sigma rules on the same timeline)
- [ ] Web Worker + streaming for very large (GB) logs
- [ ] Golden/silver ticket heuristics, more Sysmon coverage (DNS, WMI events)

## License

MIT © Victor Bărbuță. EVTX test fixtures come from python-evtx (Apache-2.0); see [`test/fixtures/NOTICE.md`](test/fixtures/NOTICE.md).
