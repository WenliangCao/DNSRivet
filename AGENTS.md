# Working on DNSRivet

DNSRivet takes over a Mac's system DNS. A defect can cut the machine off the
network or send private queries in plaintext. Recoverability comes first, then
correct answers, then speed, then features. It is macOS only, configured by one
file, and small on purpose: no telemetry, no hot reload, no new dependency
unless the task asks for it.

## Before you call a change done

Run `scripts/check.sh`. Add `--negative` if you touched a module listed in
`verification/check.py`. It covers format, lints, tests and the wiring between
them, so this file does not repeat those rules.

For a defect: reproduce it with a test that fails. Then look for the same mistake
in every other place that handles the same fact (three parsers read an answer
section, for example) and fix those in the same change. Last, add the fix to
`verification/history.py`. That file undoes each past fix and expects a test to
notice. If nothing notices, the test is not testing the defect.

## What the checks cannot decide

- **Only a tried and failed upstream has failed.** Our own overload, a cancelled
  task, a route change or a shared connection closing says nothing about the
  upstream. None of them may back it off or reach plaintext system DNS.
- **Changing system DNS is a transaction.** Validate everything, save, change,
  read back, commit. Undo in reverse: restore, read back, and only then stop the
  service and discard the backup. When the evidence is unclear, keep the backup
  and keep the service running.
- **Evidence is read before the act it certifies.** A stamp, generation or route
  sampled after a check hides whatever changed during it.
- **A fix can be the next outage.** In one batch of 37 fixes, 14 had to be
  reworked, often because they caused a new defect. Try the largest legal
  message (64 KiB), TTL 0, twenty concurrent callers and a cancelled caller, and
  list the valid input the fix now rejects.
- **One thread serves every query.** Work per message must be linear in its size.
  A loop that retries must wait on something that can change.
- **Error text is public.** It may name a category or a config key. It never
  holds an endpoint, a peer's certificate or text, or a queried domain.
- **Do not weaken a test to make it pass.** Replacing a real socket or handshake
  with a mock counts as weakening it.

## Performance

Freeze the baseline binary first. Compare instructions per query, with the same
binary against itself as a control: throughput on a Mac varies by 20% between
identical runs. Report the end-to-end effect, not the microbenchmark. Drop the
change if the effect is inside the control's spread.

## What needs the user

Anything that needs root, changes this Mac's DNS, or publishes. Prepare the exact
command and say what it proves. Until it has run, report it as not verified.

## Where to look

| Touching | Read first |
| --- | --- |
| cache, proxy, wire, probe, upstream, restore | the matching `.agents/skills/verify-dnsrivet-*` |
| takeover, restart, sleep or network changes on a real Mac | `scripts/macos-lifecycle.md` |
| logs, errors, trust boundaries | `SECURITY.md` |
| a release | `scripts/build-release.sh` |
