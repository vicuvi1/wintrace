import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeLogs } from "../src/analyze.js";
import { toAlertsJson, toMarkdown, toTimelineCsv } from "../src/report.js";

const epoch = Date.parse("2026-01-01T08:00:00Z");
const event = (id, minute, record, fields = {}) => ({
  EventID: id, EventRecordID: record, Channel: "Security", Computer: "RDGW01",
  TimeCreated: new Date(epoch + minute * 60_000).toISOString(),
  TargetUserName: "victor", TargetDomainName: "CORP", IpAddress: "198.51.100.20",
  LogonType: "3", Status: "0xc000006d", SubStatus: "0xc000006a", ...fields,
});
const inspect = (events, authPolicy) => analyzeLogs(JSON.stringify(events), { filename: "security.json", authPolicy });
const burst = (start = 0) => Array.from({ length: 10 }, (_, i) => event(4625, start + i / 2, (start * 10) + i + 1));

test("matches only a later successful logon for the same host, account, realm, source and logon type", () => {
  const result = inspect([
    ...burst(),
    event(4624, 2, 20), // too early
    event(4624, 5, 21, { Computer: "RDGW02" }),
    event(4624, 5, 22, { TargetUserName: "helpdesk" }),
    event(4624, 5, 23, { TargetDomainName: "LAB" }),
    event(4624, 5, 24, { LogonType: "10" }),
    event(4624, 5, 25, { IpAddress: "198.51.100.21" }),
    event(4624, 6, 26, { IpAddress: "::ffff:198.51.100.20", TargetUserName: "VICTOR" }),
  ]);
  const linked = result.alerts.filter((alert) => alert.rule === "bruteforce_success");
  assert.equal(linked.length, 1);
  assert.equal(linked[0].severity, "high");
  assert.deepEqual(linked[0].evidence.map((e) => [e.eventId, e.recordId, e.file]), [
    [4625, 10, "security.json"], [4624, 26, "security.json"],
  ]);
  assert.match(toMarkdown(result), /event 4624 · record #26 · security.json/);
  assert.match(toMarkdown(result), /LogonType · 3/);
  assert.match(toTimelineCsv(result), /,yes,26,security.json/);
  assert.equal(JSON.parse(toAlertsJson(result)).find((a) => a.rule === "bruteforce_success").evidence[1].recordId, 26);
});

test("excludes duplicate records, lockouts, expired passwords and events without source or clock", () => {
  const seed = burst().slice(0, 9);
  const result = inspect([
    ...seed, ...seed,
    event(4625, 5, 20, { SubStatus: "0xc0000234" }),
    event(4625, 5, 21, { SubStatus: "0xc0000071" }),
    event(4625, 5, 22, { IpAddress: "-" }),
    event(4625, 5, 23, { TimeCreated: "invalid" }),
  ]);
  assert.equal(result.alerts.length, 0);
});

test("detects a rolling 30-minute spray and respects policy overrides", () => {
  const events = Array.from({ length: 10 }, (_, i) => event(4625, i * 3, i + 1, { TargetUserName: `user${i % 5}` }));
  events.push(event(4624, 29, 11, { TargetUserName: "user0" }));
  const alerts = inspect(events).alerts;
  assert.deepEqual(alerts.map((a) => a.rule), ["password_spray", "bruteforce_success"]);
  assert.deepEqual(alerts[1].mitre, ["T1110.003", "T1078"]);
  assert.deepEqual(inspect(events, { followUpMinutes: 10 }).alerts.map((a) => a.rule), ["password_spray"]);
  assert.equal(inspect(events, { sprayMinutes: 20 }).alerts.length, 0);
  assert.throws(() => inspect(events, { sprayMinutes: 0 }), /Invalid auth policy/);
});

test("preserves distinct episodes and excludes a late success", () => {
  const result = inspect([...burst(), ...burst(120), event(4624, 185, 2500)]);
  assert.deepEqual(result.alerts.map((a) => a.rule), ["brute_force", "brute_force"]);
  assert.deepEqual(result.alerts.map((a) => a.evidence.length), [10, 10]);
});
