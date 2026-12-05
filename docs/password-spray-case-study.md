# Investigating a password spray with WinTrace

This case uses a bundled synthetic Windows Security log from `RDGW01.corp.example`. The IP is reserved for documentation. The screenshots and linked record IDs come from running the app on that fixture.

## Walk through the case

1. Start the app with `npm start`, open [the local investigation](http://localhost:5180/#sample=06), and select **Detections**.
2. Review **Possible password spray**. WinTrace groups 24 bad-credential failures across 12 account names from `198.51.100.200`. Open the finding to see the first and last evidence records and the source file.
3. Open **Successful logon after credential failures**. Security record **4014** (event 4625, 08:16:36 UTC) shows a failed logon for `m.popescu`. Record **4025** (event 4624, 08:19:06 UTC) shows a successful logon for `CORP\m.popescu`, from the same source on the same host, with network logon type 3. The failure has no account domain. That missing field is visible in the finding.
4. Export the JSON alerts for the full evidence references, the Markdown report for the handoff, or the notable-events CSV to work through the records in a spreadsheet.
5. Before escalating, pivot on the successful account and host in identity or endpoint telemetry. Check whether the IP is a shared VPN or NAT address, tie the 4624 logon ID to subsequent activity, and review the account owner's expected access.

![WinTrace showing the password spray in its investigation timeline](auth-investigation.png)

![WinTrace showing the password spray and linked Windows Security records](auth-evidence.png)

## Reproduce the evidence

[Open the Markdown report exported from this sample](password-spray-example-report.md).

Run from the repository root with Node 20 or later.

```text
node --test
node cli.js samples/06-password-spraying-internet.xml --json
node cli.js samples/06-password-spraying-internet.xml --md
node cli.js samples/06-password-spraying-internet.xml --csv --notable
node cli.js samples/07-normal-workday-clean.xml
node cli.js test/fixtures/security.evtx
```

| Check | Observed result |
|---|---|
| Synthetic spray | 25 events, two high-severity findings, risk 51/100. Report links records 4014 and 4025. |
| Synthetic normal workday | Zero findings and risk 0/100. |
| Regression controls | Tests reject unrelated successes on the same IP, out-of-order successes, expired follow-up windows, duplicated failures, and lockout or password-expiry noise. |
| Binary parser | Reference fixtures contain 2,261 Security and 1,601 System records. The test suite checks counts, the first record against a reference, and malformed-file handling. |

## Engineering decisions

- A shared IP alone is weak evidence. A follow-up link requires a later success, the same host, IP, account name, and logon type, and a matching domain when the failure supplies one. A follow-up is a high-severity lead for analyst review.
- Guessing uses a rolling window per account and logon type. Spraying uses a separate, longer window and a distinct-account threshold. Duplicate authentication records with matching provenance count once.
- Analysts can tune windows and thresholds using a CLI policy file. Each finding keeps record references that can be checked against the source log.
- The correlation is deliberately host scoped. Domain-controller event 4771 can contribute wrong-password Kerberos evidence but has no Windows logon type and cannot form the 4625-to-4624 link. The supplied fixtures cover specific patterns and cannot estimate field precision or recall.

For an interview, open with the failure mode: “A shared IP made an unrelated success look like a compromise. I can show the records we require now, the negative controls that enforce that decision, and how I’d validate the lead.”
