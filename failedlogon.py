#!/usr/bin/env python3
"""failedlogon - triage a failed-logon export and point at the few things that matter.

A Windows Security export of 4624/4625 events is thousands of rows and three
questions: who is being hammered, which addresses are doing it, and did anyone
get in anyway. This reads the export and answers those three.

Input: CSV with a header row, or JSON (a list of objects, or {"events": [...]}).
Typical exports: Event Viewer "Save All Events As CSV", a Defender XDR advanced
hunting export, or a SIEM query exported to CSV.

Usage:
    python3 failedlogon.py events.csv
    python3 failedlogon.py events.json --window 15 --spray-accounts 6
    python3 failedlogon.py events.csv --json
    python3 failedlogon.py events.csv --map account=TargetUserName --map time=TimeCreated

Exit codes:
    0  ran (findings or not)
    2  usage problem, unreadable file, or a file with no usable events

Standard library only. Tested on Python 3.10.
"""

import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

SUCCESS_IDS = {"4624"}
FAILURE_IDS = {"4625"}
LOCKOUT_IDS = {"4740"}

ALIASES = {
    "time": ["time", "timestamp", "timecreated", "date", "eventtime", "datetime"],
    "event_id": ["eventid", "id", "eventcode"],
    "account": ["account", "user", "targetusername", "username", "subjectusername", "targetuser"],
    "source_ip": ["sourceip", "ip", "ipaddress", "srcip", "remoteip", "clientip"],
    "status": ["status", "substatus", "result", "outcome"],
    "logon_type": ["logontype", "type"],
    "workstation": ["workstation", "workstationname", "host", "computer", "device", "hostname"],
}


def normalize_key(text):
    return "".join(character for character in (text or "").lower() if character.isalnum())


def parse_time(value):
    """Accept ISO 8601, 'YYYY-MM-DD HH:MM:SS', or a unix timestamp."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit() and len(text) >= 9:
        try:
            return datetime.fromtimestamp(int(text), timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    candidate = text.replace("Z", "+00:00")
    for parser in (
        lambda item: datetime.fromisoformat(item),
        lambda item: datetime.strptime(item, "%Y-%m-%d %H:%M:%S"),
        lambda item: datetime.strptime(item, "%m/%d/%Y %H:%M:%S"),
        lambda item: datetime.strptime(item, "%Y/%m/%d %H:%M:%S"),
    ):
        try:
            parsed = parser(candidate)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    return None


def build_column_map(headers, overrides):
    mapping = {}
    normalized = {normalize_key(header): header for header in headers}
    for field, names in ALIASES.items():
        for name in names:
            if normalize_key(name) in normalized:
                mapping[field] = normalized[normalize_key(name)]
                break
    for field, header in (overrides or {}).items():
        if header not in headers:
            raise ValueError("--map %s=%s: no such column (columns: %s)" % (field, header, ", ".join(headers)))
        mapping[field] = header
    return mapping


def classify(event_id, status):
    """Decide success / failure / lockout from the event id, else from the status field."""
    if event_id:
        if event_id in SUCCESS_IDS:
            return "success"
        if event_id in FAILURE_IDS:
            return "failure"
        if event_id in LOCKOUT_IDS:
            return "lockout"
        return None
    if status:
        text = status.strip().lower()
        if text in ("success", "ok", "true", "0"):
            return "success"
        if text.startswith("0x0") and text in ("0x0", "0x00000000"):
            return "success"
        return "failure"
    return None


def load_events(path, overrides=None):
    if path.lower().endswith(".json"):
        return _load_json(path, overrides)
    return _load_csv(path, overrides)


def _rows_to_events(rows, mapping, skipped):
    events = []
    for row in rows:
        when = parse_time(row.get(mapping.get("time"))) if mapping.get("time") else None
        event_id = str(row.get(mapping.get("event_id"), "") or "").strip()
        status = row.get(mapping.get("status")) if mapping.get("status") else None
        outcome = classify(event_id, status)
        account = (row.get(mapping.get("account")) or "").strip() if mapping.get("account") else ""
        source = (row.get(mapping.get("source_ip")) or "").strip() if mapping.get("source_ip") else ""
        if when is None or outcome is None:
            skipped["rows"] += 1
            continue
        events.append({
            "time": when,
            "event_id": event_id,
            "outcome": outcome,
            "account": account or "unknown",
            "source_ip": source or "unknown",
            "workstation": (row.get(mapping.get("workstation")) or "").strip() if mapping.get("workstation") else "",
            "logon_type": (row.get(mapping.get("logon_type")) or "").strip() if mapping.get("logon_type") else "",
        })
    return events


def _load_csv(path, overrides):
    skipped = {"rows": 0}
    try:
        with open(path, newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            headers = reader.fieldnames or []
            if not headers:
                raise ValueError("%s has no header row" % path)
            mapping = build_column_map(headers, overrides)
            if "time" not in mapping or ("event_id" not in mapping and "status" not in mapping):
                raise ValueError(
                    "%s: cannot find a time column and an event id or status column. "
                    "Use --map to name them. Columns found: %s" % (path, ", ".join(headers))
                )
            events = _rows_to_events(reader, mapping, skipped)
    except OSError as exc:
        raise ValueError("cannot read %s: %s" % (path, exc))
    return events, skipped


def _load_json(path, overrides):
    skipped = {"rows": 0}
    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except OSError as exc:
        raise ValueError("cannot read %s: %s" % (path, exc))
    except json.JSONDecodeError as exc:
        raise ValueError("%s is not valid JSON: %s" % (path, exc))
    if isinstance(payload, dict):
        payload = payload.get("events", [])
    if not isinstance(payload, list) or not payload:
        raise ValueError("%s holds no events" % path)
    headers = sorted({key for row in payload if isinstance(row, dict) for key in row})
    mapping = build_column_map(headers, overrides)
    if "time" not in mapping or ("event_id" not in mapping and "status" not in mapping):
        raise ValueError(
            "%s: cannot find a time field and an event id or status field. Use --map. Fields found: %s"
            % (path, ", ".join(headers))
        )
    return _rows_to_events(payload, mapping, skipped), skipped


def analyse(events, window_minutes=10, spray_accounts=5, brute_failures=10, success_after=5):
    failures = [event for event in events if event["outcome"] == "failure"]
    successes = [event for event in events if event["outcome"] == "success"]
    lockouts = [event for event in events if event["outcome"] == "lockout"]

    per_account = defaultdict(list)
    per_source = defaultdict(list)
    for event in failures:
        per_account[event["account"]].append(event)
        per_source[event["source_ip"]].append(event)

    window = timedelta(minutes=window_minutes)

    spray = []
    for source, items in per_source.items():
        items = sorted(items, key=lambda item: item["time"])
        best = {"accounts": 0, "start": None, "end": None}
        start_index = 0
        for end_index in range(len(items)):
            while items[end_index]["time"] - items[start_index]["time"] > window:
                start_index += 1
            accounts = {item["account"] for item in items[start_index:end_index + 1]}
            if len(accounts) > best["accounts"]:
                best = {
                    "accounts": len(accounts),
                    "start": items[start_index]["time"],
                    "end": items[end_index]["time"],
                    "events": end_index - start_index + 1,
                }
        if best["accounts"] >= spray_accounts:
            spray.append({
                "source_ip": source,
                "accounts": best["accounts"],
                "events": best.get("events", 0),
                "start": best["start"],
                "end": best["end"],
            })
    spray.sort(key=lambda item: item["accounts"], reverse=True)

    brute = []
    for account, items in per_account.items():
        if len(items) < brute_failures:
            continue
        items = sorted(items, key=lambda item: item["time"])
        brute.append({
            "account": account,
            "failures": len(items),
            "sources": sorted({item["source_ip"] for item in items}),
            "first": items[0]["time"],
            "last": items[-1]["time"],
        })
    brute.sort(key=lambda item: item["failures"], reverse=True)

    compromise = []
    for event in successes:
        account = event["account"]
        earlier = [
            item for item in per_account.get(account, [])
            if item["time"] <= event["time"] and event["time"] - item["time"] <= window
        ]
        same_source = [item for item in earlier if item["source_ip"] == event["source_ip"]]
        if len(earlier) >= success_after or (same_source and len(same_source) >= success_after):
            compromise.append({
                "account": account,
                "time": event["time"],
                "source_ip": event["source_ip"],
                "failures_before": len(earlier),
                "failures_same_source": len(same_source),
            })
    compromise.sort(key=lambda item: item["time"])

    return {
        "totals": {
            "events": len(events),
            "failures": len(failures),
            "successes": len(successes),
            "lockouts": len(lockouts),
            "accounts": len({event["account"] for event in events}),
            "sources": len({event["source_ip"] for event in events}),
        },
        "top_failing_accounts": sorted(
            ({"account": account, "failures": len(items)} for account, items in per_account.items()),
            key=lambda item: item["failures"], reverse=True,
        )[:10],
        "top_failing_sources": sorted(
            ({"source_ip": source, "failures": len(items)} for source, items in per_source.items()),
            key=lambda item: item["failures"], reverse=True,
        )[:10],
        "spray": spray,
        "brute_force": brute,
        "success_after_failures": compromise,
        "thresholds": {
            "window_minutes": window_minutes,
            "spray_accounts": spray_accounts,
            "brute_failures": brute_failures,
            "success_after_failures": success_after,
        },
    }


def _stamp(value):
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "?"


def format_text(findings, source_name, skipped_rows):
    totals = findings["totals"]
    lines = [
        "Read %d event(s) from %s: %d failure(s), %d success(es), %d lockout(s)"
        % (totals["events"], source_name, totals["failures"], totals["successes"], totals["lockouts"]),
        "%d account(s), %d source address(es)%s"
        % (totals["accounts"], totals["sources"],
           ("  (%d row(s) skipped: no usable time or outcome)" % skipped_rows) if skipped_rows else ""),
    ]

    if findings["spray"]:
        lines.append("")
        lines.append("Password spray (one address, many accounts, inside %d minutes):"
                     % findings["thresholds"]["window_minutes"])
        for item in findings["spray"]:
            lines.append("  %-16s %d account(s), %d failure(s), %s to %s"
                         % (item["source_ip"], item["accounts"], item["events"],
                            _stamp(item["start"]), _stamp(item["end"])))

    if findings["brute_force"]:
        lines.append("")
        lines.append("Repeated failures per account (>= %d):" % findings["thresholds"]["brute_failures"])
        for item in findings["brute_force"]:
            lines.append("  %-24s %4d failure(s) from %d address(es), %s to %s"
                         % (item["account"], item["failures"], len(item["sources"]),
                            _stamp(item["first"]), _stamp(item["last"])))

    if findings["success_after_failures"]:
        lines.append("")
        lines.append("Success after a run of failures (check these by hand):")
        for item in findings["success_after_failures"]:
            lines.append("  %-24s success at %s from %s after %d failure(s) (%d from the same address)"
                         % (item["account"], _stamp(item["time"]), item["source_ip"],
                            item["failures_before"], item["failures_same_source"]))

    lines.append("")
    lines.append("Top failing accounts:")
    if findings["top_failing_accounts"]:
        for item in findings["top_failing_accounts"]:
            lines.append("  %-24s %4d" % (item["account"], item["failures"]))
    else:
        lines.append("  none")
    lines.append("Top failing source addresses:")
    if findings["top_failing_sources"]:
        for item in findings["top_failing_sources"]:
            lines.append("  %-24s %4d" % (item["source_ip"], item["failures"]))
    else:
        lines.append("  none")

    if not (findings["spray"] or findings["brute_force"] or findings["success_after_failures"]):
        lines.append("")
        lines.append("No spray, no repeated-failure account and no success-after-failure pattern "
                     "at the thresholds used. That is not proof the export is clean: see the README "
                     "for what this cannot see.")
    return "\n".join(lines)


def to_json(findings, source_name, skipped_rows):
    payload = dict(findings)
    payload["source"] = source_name
    payload["skipped_rows"] = skipped_rows
    payload["spray"] = [
        {**item, "start": item["start"].isoformat(), "end": item["end"].isoformat()}
        for item in findings["spray"]
    ]
    payload["brute_force"] = [
        {**item, "first": item["first"].isoformat(), "last": item["last"].isoformat()}
        for item in findings["brute_force"]
    ]
    payload["success_after_failures"] = [
        {**item, "time": item["time"].isoformat()}
        for item in findings["success_after_failures"]
    ]
    return payload


def main(argv):
    parser = argparse.ArgumentParser(
        description="Triage a failed-logon export: spray, brute force, and success after failures.",
        epilog="Example: python3 failedlogon.py events.csv --window 15 --spray-accounts 6",
    )
    parser.add_argument("path", help="CSV or JSON export of logon events")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument("--window", type=int, default=10, help="minutes to look back for a spray or a success (default 10)")
    parser.add_argument("--spray-accounts", type=int, default=5, help="distinct accounts from one address that count as a spray (default 5)")
    parser.add_argument("--brute-failures", type=int, default=10, help="failures for one account that count as brute force (default 10)")
    parser.add_argument("--success-after", type=int, default=5, help="failures before a success that flag a possible compromise (default 5)")
    parser.add_argument("--map", action="append", default=[], metavar="FIELD=COLUMN",
                        help="map a field to a column name, e.g. --map account=TargetUserName")
    args = parser.parse_args(argv)

    for name in ("window", "spray_accounts", "brute_failures", "success_after"):
        if getattr(args, name) <= 0:
            sys.stderr.write("--%s must be positive\n" % name.replace("_", "-"))
            return 2

    overrides = {}
    for item in args.map:
        if "=" not in item:
            sys.stderr.write("--map needs FIELD=COLUMN, got %s\n" % item)
            return 2
        field, _, column = item.partition("=")
        overrides[field.strip()] = column.strip()

    try:
        events, skipped = load_events(args.path, overrides)
    except ValueError as exc:
        sys.stderr.write("%s\n" % exc)
        return 2

    if not events:
        sys.stderr.write("No usable events in %s (%d row(s) skipped).\n" % (args.path, skipped["rows"]))
        return 2

    findings = analyse(events, args.window, args.spray_accounts, args.brute_failures, args.success_after)
    if args.json:
        print(json.dumps(to_json(findings, args.path, skipped["rows"]), indent=2))
    else:
        print(format_text(findings, args.path, skipped["rows"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
