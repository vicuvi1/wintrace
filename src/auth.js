import { field as f, isSecurity } from "./describe.js";

const MINUTE = 60_000;
const DEFAULTS = {
  guessAttempts: 10, guessMinutes: 10,
  sprayAttempts: 10, sprayAccounts: 5, sprayMinutes: 30,
  followUpMinutes: 60,
};
const BAD_CREDENTIALS = new Set(["0xc0000064", "0xc000006a", "0xc000006d"]);

function policy(overrides) {
  const settings = { ...DEFAULTS, ...overrides };
  for (const [key, value] of Object.entries(settings)) {
    const minimum = key.endsWith("Minutes") ? 1 : 2;
    if (!Object.hasOwn(DEFAULTS, key) || !Number.isSafeInteger(value) || value < minimum || value > 1440) {
      throw new Error(`Invalid auth policy setting: ${key} (expected an integer ${minimum}–1440)`);
    }
  }
  if (settings.sprayAccounts > settings.sprayAttempts) throw new Error("sprayAccounts must be at most sprayAttempts");
  return settings;
}

// Merge only overlapping qualifying windows. Gaps outside the window start a new episode.
function bursts(attempts, minutes, minimum, accounts) {
  const counts = new Map();
  const result = [];
  let left = 0;
  for (let right = 0; right < attempts.length; right++) {
    const current = attempts[right];
    counts.set(current.name, (counts.get(current.name) ?? 0) + 1);
    while (current.event.ts - attempts[left].event.ts > minutes * MINUTE) {
      const name = attempts[left++].name;
      if (counts.get(name) === 1) counts.delete(name);
      else counts.set(name, counts.get(name) - 1);
    }
    if (right - left + 1 < minimum || counts.size < accounts) continue;
    const last = result.at(-1);
    if (last && left <= last.end) last.end = right;
    else result.push({ start: left, end: right, qualified: current.event.ts });
  }
  return result.map(({ start, end, qualified }) => ({ attempts: attempts.slice(start, end + 1), qualified }));
}

export function correlateAuth(events, described, add, overrides) {
  const settings = policy(overrides);
  const groups = new Map();
  const seen = new Set();
  for (const event of events) {
    if (!isSecurity(event) || ![4624, 4625, 4771].includes(event.id) || !event.ts || !event.computer) continue;
    const host = event.computer.toLowerCase();
    const ip = described[event.idx].ip.toLowerCase().replace(/^::ffff:(?=\d+\.)/, "");
    const name = f(event, "TargetUserName").toLowerCase();
    const domain = f(event, "TargetDomainName").toLowerCase();
    const type = f(event, "LogonType");
    if (!ip || /^(?:::|::1|0\.0\.0\.0)$|^127\./.test(ip) || !name || /\$$/.test(name)) continue;

    if (event.id === 4625) {
      const substatus = f(event, "SubStatus").toLowerCase();
      const status = f(event, "Status").toLowerCase();
      if (!BAD_CREDENTIALS.has(substatus && substatus !== "0x0" ? substatus : status)) continue;
    } else if (event.id === 4771 && !/^0x0*18$/i.test(f(event, "Status"))) continue;
    else if (event.id === 4624 && !type) continue;

    if (event.recordId) {
      const identity = JSON.stringify([host, event.channel, event.recordId, event.id, event.ts, ip, name, domain, type]);
      if (seen.has(identity)) continue;
      seen.add(identity);
    }
    const key = JSON.stringify([host, ip]);
    if (!groups.has(key)) groups.set(key, { ip, failures: [], successes: new Map() });
    const group = groups.get(key);
    const attempt = { event, name, domain, type };
    if (event.id !== 4624) group.failures.push(attempt);
    else {
      if (!group.successes.has(name)) group.successes.set(name, []);
      group.successes.get(name).push(attempt);
    }
  }

  const linkedSuccesses = new Set();
  for (const { ip, failures, successes } of groups.values()) {
    const episodes = bursts(failures, settings.sprayMinutes, settings.sprayAttempts, settings.sprayAccounts)
      .map((episode) => ({ ...episode, spray: true }));
    const byAccount = new Map();
    for (const attempt of failures) {
      const key = JSON.stringify([attempt.name, attempt.domain, attempt.type]);
      if (!byAccount.has(key)) byAccount.set(key, []);
      byAccount.get(key).push(attempt);
    }
    for (const attempts of byAccount.values()) {
      episodes.push(...bursts(attempts, settings.guessMinutes, settings.guessAttempts, 1));
    }
    for (const { attempts, qualified, spray } of episodes) {
      const first = attempts[0].event;
      const names = [...new Set(attempts.map((a) => a.name))];
      const technique = spray ? "T1110.003" : "T1110.001";
      const pattern = spray ? "Possible password spray" : "Possible password guessing";
      add({
        rule: spray ? "password_spray" : "brute_force",
        title: `${pattern}: ${spray ? names.length + " accounts" : names[0]} from ${ip}`,
        severity: "high", mitre: [technique], events: attempts.map((a) => a.event.idx),
        time: first.time, ts: first.ts, host: first.computer, ip, user: names.slice(0, 5).join(", "),
        detail: `${attempts.length} bad-credential failures across ${names.length} account(s). First: ${first.time}. Last: ${attempts.at(-1).event.time}.`,
        story: `recorded ${attempts.length} bad-credential failures consistent with ${spray ? "password spraying" : "password guessing"} from ${ip}`,
      });

      const candidates = new Map();
      for (const attempt of attempts) {
        // 4771 is logged by a domain controller and carries no logon type.
        if (attempt.event.id !== 4625 || !attempt.type) continue;
        if (!candidates.has(attempt.name)) candidates.set(attempt.name, []);
        candidates.get(attempt.name).push(attempt);
      }
      for (const [name, prior] of candidates) {
        let next = 0;
        const latest = new Map();
        for (const ok of successes.get(name) ?? []) {
          while (next < prior.length && prior[next].event.ts < ok.event.ts) {
            const failure = prior[next++];
            latest.set(JSON.stringify([failure.type, failure.domain]), failure);
          }
          if (ok.event.ts <= qualified || linkedSuccesses.has(ok.event.idx)) continue;
          const exact = latest.get(JSON.stringify([ok.type, ok.domain]));
          const unknownDomain = latest.get(JSON.stringify([ok.type, ""]));
          const matched = exact && (!unknownDomain || exact.event.ts >= unknownDomain.event.ts) ? exact : unknownDomain;
          if (!matched || ok.event.ts - matched.event.ts > settings.followUpMinutes * MINUTE) continue;
          linkedSuccesses.add(ok.event.idx);
          const actor = described[ok.event.idx].actor;
          add({
            rule: "bruteforce_success", title: `Successful logon after credential failures: ${actor}`,
            severity: "high", mitre: [technique, "T1078"], events: [matched.event.idx, ok.event.idx],
            time: ok.event.time, ts: ok.event.ts, host: ok.event.computer, ip, user: actor,
            detail: `Matched account, host, source IP and logon type ${ok.type}. ${matched.domain ? "Account domains match." : "The failed logon did not supply an account domain."} Validate the successful session with endpoint or identity telemetry.`,
            story: `recorded a successful logon for ${actor} after matching credential failures from ${ip}`,
          });
          break;
        }
      }
    }
  }
}
