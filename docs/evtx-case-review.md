# Windows Security EVTX case review

**Question.** Did a newly created account join the local Administrators group, and what would justify escalation?

[Open the captured EVTX in WinTrace](https://vicuvi1.github.io/wintrace/#sample=08&tab=detections) · [Open raw record 58](https://vicuvi1.github.io/wintrace/#sample=08&record=58) · [Read the exported incident report](evtx-case-report.md)

## Two-minute walkthrough

1. **Find the change.** In **Detections**, expand **New account added to a privileged group**. The source is the public `security.evtx` fixture contributed by Carlos Dias to [python-evtx](https://github.com/williballenthin/python-evtx). It contains genuine Windows events from a prior capture. The underlying activity and its authorization are unknown.
2. **Verify the join.** Expand **Show fields used in this finding**. Event 4720, record **51**, creates `fsir`. Event 4732, record **58**, adds the same SID to the built-in local Administrators group on the same host about **31 ms** later. Select **Open record #58** to inspect the original fields in the timeline.
3. **Compare a look-alike.** [Record 54](https://vicuvi1.github.io/wintrace/#sample=08&record=54) is also event 4732 for the same account. It adds the account to built-in **Users** (`S-1-5-32-545`) and does not trigger a privileged-group finding. The separate [synthetic workstation control](https://vicuvi1.github.io/wintrace/#sample=07&record=4006) shows a benign failed unlock followed by a successful unlock in record **4007**. Both are type 7, with no remote source. WinTrace returns zero findings.
4. **Make the handoff.** Export an incident report or send the evidence record IDs with the host and channel. Check whether this account and membership change were approved. If ownership or purpose is unclear, correlate with provisioning and endpoint records before determining intent.

![WinTrace shows the account creation and group membership fields in the finding](evtx-correlation.png)

![Raw Windows event 4732 expanded after opening record 58](evtx-raw-record.png)

![Synthetic unlock control with no matching detection rules](evtx-benign-control.png)

## Verify with Windows and WinTrace

From the repository root, run these commands in PowerShell. They read the bundled public file.

```powershell
$fixture = (Resolve-Path test/fixtures/security.evtx).Path
@(Get-WinEvent -Path $fixture -Oldest).Count
Get-WinEvent -Path $fixture -Oldest -FilterXPath '*[System[(EventRecordID=51 or EventRecordID=54 or EventRecordID=58)]]' |
  ForEach-Object { $_.ToXml() }

node cli.js test/fixtures/security.evtx --json
node cli.js test/fixtures/security.evtx --md
node cli.js samples/07-normal-workday-clean.xml --fail-above 0
node --test
```

| What to compare | Observed result |
| --- | --- |
| Native Windows reader and WinTrace | Both read 2,261 records. |
| 4720 record 51 | `TargetUserName=fsir` and account SID ending in `-1000`. |
| 4732 record 54 | Same member SID, but the group is built-in Users (`S-1-5-32-545`). No privileged-group finding cites this record. |
| 4732 record 58 | `MemberSid` matches record 51. The group SID is `S-1-5-32-544`, the built-in Administrators group. |
| Benign comparison | Nine synthetic events, including an unlock failure and success. Zero detections. |
| Regression | A matching SID on a different host and a similar account name with a different SID cannot trigger the join. |

To compare the same data visually, open `test/fixtures/security.evtx` in Event Viewer via **Action → Open Saved Log** and compare the **Details → XML View** fields for records 51 and 58. The verification above used the Windows native PowerShell reader.

## Repeat on an isolated Windows VM

Use a disposable VM that you administer. In Local Security Policy, verify that successful user-account and security-group management auditing and failed logon auditing are enabled. In **Computer Management → Local Users and Groups**, create a throwaway account and add it to local Administrators. Record the start time and the account name. Use a separate standard test account to mistype its password once at the lock screen and then unlock normally. Export the Security log from Event Viewer as EVTX, open it locally in WinTrace, and compare the event IDs, SIDs, record IDs, and timestamps. Keep the capture local unless you have reviewed the account and host data for disclosure.

The walkthrough above uses the public EVTX for the real capture and a separate synthetic control. The VM procedure is provided so you can collect your own labeled evidence.
