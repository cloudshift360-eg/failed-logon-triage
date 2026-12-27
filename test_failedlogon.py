#!/usr/bin/env python3
"""Tests for failedlogon. Run with: python3 -m unittest test_failedlogon"""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone

import failedlogon


BASE = datetime(2026, 12, 20, 9, 0, 0, tzinfo=timezone.utc)


def event(minutes, account, source, outcome="failure", event_id=None):
    return {
        "time": BASE + timedelta(minutes=minutes),
        "event_id": event_id or ("4625" if outcome == "failure" else "4624"),
        "outcome": outcome,
        "account": account,
        "source_ip": source,
        "workstation": "",
        "logon_type": "",
    }


class ClassifyTests(unittest.TestCase):
    def test_event_ids(self):
        self.assertEqual(failedlogon.classify("4625", None), "failure")
        self.assertEqual(failedlogon.classify("4624", None), "success")
        self.assertEqual(failedlogon.classify("4740", None), "lockout")

    def test_other_event_ids_are_ignored(self):
        self.assertIsNone(failedlogon.classify("4688", None))

    def test_status_field_when_no_event_id(self):
        self.assertEqual(failedlogon.classify(None, "0x0"), "success")
        self.assertEqual(failedlogon.classify(None, "0xc000006d"), "failure")
        self.assertEqual(failedlogon.classify(None, "Success"), "success")


class TimeTests(unittest.TestCase):
    def test_iso_with_z(self):
        parsed = failedlogon.parse_time("2026-12-20T09:12:01Z")
        self.assertEqual(parsed.year, 2026)
        self.assertEqual(parsed.hour, 9)
        self.assertEqual(parsed.tzinfo, timezone.utc)

    def test_space_separated(self):
        self.assertEqual(failedlogon.parse_time("2026-12-20 09:12:01").hour, 9)

    def test_unix_epoch(self):
        self.assertIsNotNone(failedlogon.parse_time("1766221921"))

    def test_garbage(self):
        self.assertIsNone(failedlogon.parse_time("not a time"))
        self.assertIsNone(failedlogon.parse_time(""))


class AnalyseTests(unittest.TestCase):
    def test_spray_detected_across_accounts(self):
        events = [event(index, "user%d" % index, "203.0.113.5") for index in range(6)]
        findings = failedlogon.analyse(events, window_minutes=10, spray_accounts=5)
        self.assertEqual(len(findings["spray"]), 1)
        self.assertEqual(findings["spray"][0]["source_ip"], "203.0.113.5")
        self.assertEqual(findings["spray"][0]["accounts"], 6)

    def test_spray_not_flagged_when_spread_out(self):
        events = [event(index * 30, "user%d" % index, "203.0.113.5") for index in range(6)]
        findings = failedlogon.analyse(events, window_minutes=10, spray_accounts=5)
        self.assertEqual(findings["spray"], [])

    def test_spray_counts_distinct_accounts_not_events(self):
        events = [event(index, "same.user", "203.0.113.5") for index in range(12)]
        findings = failedlogon.analyse(events, window_minutes=10, spray_accounts=5)
        self.assertEqual(findings["spray"], [])

    def test_brute_force_threshold(self):
        events = [event(index, "svc-backup", "198.51.100.%d" % (index % 3)) for index in range(12)]
        findings = failedlogon.analyse(events, brute_failures=10)
        self.assertEqual(len(findings["brute_force"]), 1)
        self.assertEqual(findings["brute_force"][0]["account"], "svc-backup")
        self.assertEqual(findings["brute_force"][0]["failures"], 12)
        self.assertEqual(len(findings["brute_force"][0]["sources"]), 3)

    def test_brute_force_below_threshold(self):
        events = [event(index, "someone", "198.51.100.9") for index in range(4)]
        self.assertEqual(failedlogon.analyse(events, brute_failures=10)["brute_force"], [])

    def test_success_after_failures_is_flagged(self):
        events = [event(index, "j.reed", "203.0.113.45") for index in range(6)]
        events.append(event(7, "j.reed", "203.0.113.45", outcome="success"))
        findings = failedlogon.analyse(events, window_minutes=10, success_after=5)
        self.assertEqual(len(findings["success_after_failures"]), 1)
        flagged = findings["success_after_failures"][0]
        self.assertEqual(flagged["account"], "j.reed")
        self.assertEqual(flagged["failures_before"], 6)
        self.assertEqual(flagged["failures_same_source"], 6)

    def test_success_without_failures_is_not_flagged(self):
        events = [event(0, "maria", "192.0.2.14", outcome="success")]
        findings = failedlogon.analyse(events, success_after=5)
        self.assertEqual(findings["success_after_failures"], [])

    def test_failures_outside_the_window_do_not_flag(self):
        events = [event(index * 20, "j.reed", "203.0.113.45") for index in range(6)]
        events.append(event(200, "j.reed", "203.0.113.45", outcome="success"))
        findings = failedlogon.analyse(events, window_minutes=10, success_after=5)
        self.assertEqual(findings["success_after_failures"], [])

    def test_totals(self):
        events = [
            event(0, "a", "1.1.1.1"),
            event(1, "a", "1.1.1.1"),
            event(2, "b", "1.1.1.1", outcome="success"),
            event(3, "b", "1.1.1.1", outcome="lockout"),
        ]
        totals = failedlogon.analyse(events)["totals"]
        self.assertEqual(totals["events"], 4)
        self.assertEqual(totals["failures"], 2)
        self.assertEqual(totals["successes"], 1)
        self.assertEqual(totals["lockouts"], 1)
        self.assertEqual(totals["accounts"], 2)
        self.assertEqual(totals["sources"], 1)


class LoadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_csv_column_aliases(self):
        path = self.write("e.csv", "TimeCreated,EventID,TargetUserName,IpAddress\n"
                                    "2026-12-20 09:12:01,4625,svc-backup,198.51.100.9\n")
        events, skipped = failedlogon.load_events(path)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["account"], "svc-backup")
        self.assertEqual(events[0]["source_ip"], "198.51.100.9")
        self.assertEqual(events[0]["outcome"], "failure")
        self.assertEqual(skipped["rows"], 0)

    def test_map_override(self):
        path = self.write("e.csv", "When,Kind,Who,Where\n"
                                    "2026-12-20 09:12:01,4625,svc-backup,198.51.100.9\n")
        with self.assertRaises(ValueError):
            failedlogon.load_events(path)
        events, _ = failedlogon.load_events(path, {
            "time": "When", "event_id": "Kind", "account": "Who", "source_ip": "Where",
        })
        self.assertEqual(events[0]["account"], "svc-backup")

    def test_json_input(self):
        payload = [{"time": "2026-12-20T09:12:01Z", "event_id": 4625,
                    "account": "svc-backup", "source_ip": "198.51.100.9"}]
        path = self.write("e.json", json.dumps(payload))
        events, _ = failedlogon.load_events(path)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["outcome"], "failure")

    def test_json_with_events_key(self):
        payload = {"events": [{"time": "2026-12-20T09:12:01Z", "event_id": 4624,
                               "account": "maria", "source_ip": "192.0.2.14"}]}
        path = self.write("e.json", json.dumps(payload))
        events, _ = failedlogon.load_events(path)
        self.assertEqual(events[0]["outcome"], "success")

    def test_rows_without_time_are_skipped(self):
        path = self.write("e.csv", "TimeCreated,EventID,TargetUserName,IpAddress\n"
                                    "not-a-time,4625,a,1.1.1.1\n"
                                    "2026-12-20 09:12:01,4625,b,1.1.1.2\n")
        events, skipped = failedlogon.load_events(path)
        self.assertEqual(len(events), 1)
        self.assertEqual(skipped["rows"], 1)

    def test_missing_columns_raise(self):
        path = self.write("e.csv", "foo,bar\n1,2\n")
        with self.assertRaises(ValueError):
            failedlogon.load_events(path)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_sample_file_finds_all_three_patterns(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample-events.csv")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = failedlogon.main([path])
        text = buffer.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Password spray", text)
        self.assertIn("svc-backup", text)
        self.assertIn("Success after a run of failures", text)

    def test_json_output(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample-events.csv")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = failedlogon.main([path, "--json"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["totals"]["failures"], 28)
        self.assertTrue(payload["spray"])
        self.assertTrue(payload["brute_force"])
        self.assertTrue(payload["success_after_failures"])

    def test_empty_file_exits_two(self):
        path = os.path.join(self.tmp, "e.csv")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("TimeCreated,EventID,TargetUserName,IpAddress\n")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(failedlogon.main([path]), 2)

    def test_bad_threshold_exits_two(self):
        path = os.path.join(self.tmp, "e.csv")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("TimeCreated,EventID,TargetUserName,IpAddress\n"
                         "2026-12-20 09:12:01,4625,a,1.1.1.1\n")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(failedlogon.main([path, "--window", "0"]), 2)


if __name__ == "__main__":
    unittest.main()
