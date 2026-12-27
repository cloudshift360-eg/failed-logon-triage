# failed-logon-triage

Triage a failed-logon export and find the three things that matter in it: who is being hammered, which addresses are doing the hammering, and whether anyone got in anyway.

A day of Windows Security events is thousands of rows of 4625. Reading it by eye means either missing the pattern or staring at it for an hour. This reads the export and puts the three patterns in front of you with the timestamps and counts attached.

## What it looks for

| Pattern | What it means | Default threshold |
| --- | --- | --- |
| Password spray | One source address failing against many different accounts inside a short window | 5 accounts in 10 minutes |
| Repeated failures per account | One account taking many failures, possibly from several addresses | 10 failures |
| Success after a run of failures | A successful logon that follows several failures for the same account, inside the window. This is the one to check by hand | 5 failures before the success |

Every threshold is a flag, so you can tighten or loosen it for the environment you are looking at.

## Input

- CSV with a header row, or JSON (a list of objects, or `{"events": [...]}`).
- Works with what you already have: Event Viewer "Save All Events As CSV", a Defender XDR advanced hunting export, a SIEM query exported to CSV.
- Columns are matched by common names (`TimeCreated`, `EventID`, `TargetUserName`, `IpAddress`, and similar), and `--map` overrides any of them when your export uses different names.
- Outcome comes from the event id (4624 success, 4625 failure, 4740 lockout). If the export has no event id, it falls back to the status field (`0x0` is success).
- Times: ISO 8601, `YYYY-MM-DD HH:MM:SS`, `MM/DD/YYYY HH:MM:SS`, or a unix timestamp.

## Requirements

Python 3.8 or newer. Standard library only.

## Usage

```bash
python3 failedlogon.py events.csv
python3 failedlogon.py events.json --json
python3 failedlogon.py events.csv --window 15 --spray-accounts 6 --brute-failures 20
python3 failedlogon.py events.csv --map account=TargetUserName --map time=TimeCreated
```

`--json` prints the same findings as JSON. Exit code 0 means it ran; 2 means it could not read the file or could not find the columns it needs.

Example run against the bundled sample export:

```
$ python3 failedlogon.py sample-events.csv
Read 34 event(s) from sample-events.csv: 28 failure(s), 5 success(es), 1 lockout(s)
11 account(s), 6 source address(es)

Password spray (one address, many accounts, inside 10 minutes):
  203.0.113.45     8 account(s), 8 failure(s), 2026-12-20 11:20:10 UTC to 2026-12-20 11:21:11 UTC

Repeated failures per account (>= 10):
  svc-backup                 13 failure(s) from 3 address(es), 2026-12-20 09:12:01 UTC to 2026-12-20 09:14:43 UTC

Success after a run of failures (check these by hand):
  j.reed                   success at 2026-12-20 10:04:02 UTC from 203.0.113.45 after 7 failure(s) (7 from the same address)
```

Read that as: a service account took 13 failures from three addresses and then locked out, an address tried 8 different accounts inside a minute, and one account failed 7 times and then logged in successfully from the same address. The third one is the one worth opening the tickets for.

## What it does not do

- **It does not read the event log for you.** You export, it reads. Nothing here touches a domain controller or a SIEM API.
- **It does not know your environment.** A service account with 13 failures might be a broken scheduled task, and a successful logon after failures might be the user finally typing the right password. The output says "check these by hand" because it cannot tell the difference; you can.
- **It does not detect spray spread across many addresses** one or two attempts each, which is the pattern designed to stay under exactly these thresholds. That needs the whole authentication log joined across sources, not one export.
- **It does not look at what happened after the logon.** No process, network or lateral-movement correlation. Success after failures is the end of this tool's story.
- **It does not handle every export format.** If the columns are unusual, use `--map`; if the file is not CSV or JSON, convert it first.
- **It is not a detection rule.** It is an investigation aid for a person reading an export.

## Tests

```bash
python3 -m unittest test_failedlogon
```

26 unit tests, standard library only, using synthetic events built in the tests plus the bundled sample export. Run on Python 3.10.12: 26 tests, all passing. The sample export is synthetic: documentation-range IPs, invented accounts, and a hand-built pattern so the output above is reproducible. It has not been run against a real domain controller export, because there is no domain here to export from.

---

Written while doing security-operations work: https://www.fiverr.com/cloudshift360
