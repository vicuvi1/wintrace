# Tier 1 SOC analyst handoff — local administrator membership

**LAB DATA — defensive portfolio exercise.** This review uses the bundled public Windows capture, not a customer incident. [Fixture provenance](../test/fixtures/NOTICE.md): `security.evtx`, contributed by Carlos Dias to python-evtx. The original activity and authorization are unknown.

## Alert summary

Windows Security logs record creation of local account `WIN-03DLIIOFRRA\fsir`, followed 31 ms later by addition to built-in Administrators. **Disposition: authorization validation pending.** The privileged change warrants review; it does not establish compromise. WinTrace's generated severity/score is a triage aid, not proof of malicious intent.

## Evidence timeline

Source: [`test/fixtures/security.evtx`](../test/fixtures/security.evtx); host `WIN-03DLIIOFRRA`; channel `Security`; provider `Microsoft-Windows-Security-Auditing`. Times below are UTC, normalized by WinTrace to milliseconds, on **2016-07-08**.

| Time (UTC) | Record / event | What the record establishes |
| --- | --- | --- |
| 18:15:23.398 | **51 / 4720** | Account `fsir` created; `TargetSid` is the account SID below. |
| 18:15:23.413 | **54 / 4732** | Same account's `MemberSid` added to **Users**, group SID `S-1-5-32-545`. This ordinary-group comparison does not establish administrator membership. |
| 18:15:23.429 | **58 / 4732** | Same account's `MemberSid` added to **Administrators**, group SID `S-1-5-32-544`. |

Account SID: `S-1-5-21-2603537626-3982775912-406486804-1000`. Correlation uses the matching SID **and host**, not the account name or event ID alone. [Original walkthrough and verification commands](evtx-case-review.md) · [Generated incident report](evtx-case-report.md).

## Confirmed facts, unknowns and confidence

- **Confirmed:** the captured records document account creation and both group additions. All three record `SubjectUserSid=S-1-5-18` (SYSTEM), `SubjectLogonId=0x3e7`, and subject `WORKGROUP\WIN-03DLIIOFRRA$`. That execution context does not identify the initiating human or establish approval.
- **Unknown:** account owner, business purpose, initiating person/process, approved provisioning/change record, whether membership was intended or remains current, and whether this sequence was malicious. No approval evidence is supplied in this case.
- **Confidence:** high that the captured account-creation/Administrators correlation is supported; authorization and compromise remain undetermined. The public fixture is historical evidence, not a live endpoint assessment.

## Exact next step and Tier 2 escalation

**Next step:** in an operational case, preserve these records and request validation from the host owner or identity/provisioning team: an approved request naming this host and account, the requested administrator access, approver, and authorized time window. Compare it with the recorded times and provisioning/endpoint telemetry to establish who or what initiated the change. A SYSTEM subject alone cannot validate authorization. This lab contains no such response; status stays pending.

**Escalate to Tier 2** if the owner denies approval, the request conflicts with the evidence, correlated telemetry suggests abuse, or authorization remains unresolved within the applicable triage SLA (not provided here). Send the fixture reference, host/channel, full account SID, records 51/54/58, timestamps, validation attempts and unresolved questions. Do not disable the account or isolate the host solely on this lab finding; any operational containment follows the authorized response process.
