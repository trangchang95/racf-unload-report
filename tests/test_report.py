import contextlib
import io
import tempfile
import unittest
from datetime import date
from pathlib import Path

from make_sample import LINES, dataset, resource, user
from racf_unload_report.__main__ import main
from racf_unload_report.checks import run_all
from racf_unload_report.parser import parse_file, parse_line

SAMPLE = Path(__file__).parent.parent / "sample" / "unload.txt"
AS_OF = date(2026, 12, 1)


def put(line, position, text):
    """Place text at a 1-based column, without using layouts.py."""
    line = line.ljust(position - 1 + len(text))
    return line[:position - 1] + text + line[position - 1 + len(text):]


def parse_text(text):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "unload.txt"
        path.write_bytes(text)
        return parse_file(path)


def findings(extra=(), **options):
    records, _ = parse_text("\n".join([*LINES, *extra]).encode())
    return {tuple(f) for f in run_all(records, AS_OF, **options)}


class Columns(unittest.TestCase):
    """Columns typed here from IBM's tables, so a wrong layout entry fails."""

    def check(self, kind, values):
        line = kind
        for position, text, _ in values:
            line = put(line, position, text)
        _, fields = parse_line(line)
        for _, text, field in values:
            self.assertEqual(fields[field], text, field)

    def test_user(self):
        self.check("0200", [(6, "TESTUSER", "NAME"), (40, "YES", "SPECIAL"), (45, "NO", "OPER"),
                            (50, "YES", "REVOKE"), (114, "2026-01-02", "LASTJOB_DATE"),
                            (386, "YES", "AUDITOR"), (391, "PRO", "NOPWD"), (634, "NO", "ROAUDIT")])

    def test_group_and_connect(self):
        self.check("0100", [(6, "TESTGRP1", "NAME"), (15, "PARENT01", "SUPGRP_ID"), (44, "NONE", "UACC")])
        self.check("0205", [(6, "TESTUSER", "NAME"), (15, "TESTGRP1", "GRP_ID"), (84, "YES", "GRP_SPECIAL"),
                            (89, "NO", "GRP_OPER"), (94, "YES", "REVOKE"), (109, "NO", "GRP_AUDIT")])

    def test_dataset(self):
        self.check("0400", [(6, "A.B.**", "NAME"), (51, "VOL001", "VOL"), (129, "CONTROL", "UACC"),
                            (484, "YES", "WARNING")])
        self.check("0404", [(6, "A.B.**", "NAME"), (51, "VOL001", "VOL"), (58, "TESTUSER", "AUTH_ID"),
                            (67, "EXECUTE", "ACCESS")])

    def test_general_resource(self):
        self.check("0500", [(6, "X.Y", "NAME"), (253, "FACILITY", "CLASS_NAME"), (337, "READ", "UACC"),
                            (660, "YES", "WARNING")])
        self.check("0505", [(6, "X.Y", "NAME"), (253, "FACILITY", "CLASS_NAME"), (262, "TESTUSER", "AUTH_ID"),
                            (271, "ALTER", "ACCESS")])


class Reading(unittest.TestCase):
    def test_trailing_blanks_crlf_and_skipped_types(self):
        records, skipped = parse_text(b"0100 GRPA\r\n\r\n0270 USERA\r\n")
        self.assertEqual(records["0100"][0]["NAME"], "GRPA")
        self.assertEqual(records["0100"][0]["UACC"], "")
        self.assertEqual(skipped, {"0270": 1})

    def test_odd_byte_does_not_shift_columns(self):
        line = put(put("0200 USERA", 75, "\x85\xe9"), 386, "YES")
        records, _ = parse_text(line.encode("latin-1"))
        self.assertEqual(records["0200"][0]["AUDITOR"], "YES")

    def test_bad_line_names_its_number(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            parse_text(b"0100 GRPA\nnot a record\n")


class Checks(unittest.TestCase):
    def test_sample_gives_exactly_the_planted_findings(self):
        self.assertEqual(findings(), {
            ("privileged-user", "ALICE01", "SPECIAL"),
            ("privileged-user", "ERIN05", "OPERATIONS, AUDITOR"),
            ("privileged-connect", "BOB02", "group-SPECIAL in PAYTEAM"),
            ("inactive-user", "CAROL03", "last logon 2026-03-02, 274 days ago"),
            ("inactive-user", "BATCH06", "protected ID, no last logon date recorded"),
            ("revoked-with-access", "DAVE04", "ALTER on DATASET DEMO.PAY.**"),
            ("unknown-id", "FRANK07", "READ on DATASET DEMO.OLD.**"),
            ("broad-access", "DATASET DEMO.PUBLIC.**", "UACC(READ)"),
            ("broad-access", "FACILITY DEMO.ADMIN.RESET", "ID(*) has UPDATE"),
            ("warning-mode", "DATASET DEMO.OLD.**", "access is logged but not blocked"),
        })

    def test_sample_file_matches_generator(self):
        self.assertEqual(SAMPLE.read_text().splitlines(), LINES)

    def test_inactive_limit_is_exclusive(self):
        new = findings([user("EDGE90", "2026-09-02"), user("EDGE91", "2026-09-01")]) - findings()
        self.assertEqual({f[1] for f in new}, {"EDGE91"})

    def test_floor(self):
        base = findings(floor="UPDATE")
        self.assertNotIn(("broad-access", "DATASET DEMO.PUBLIC.**", "UACC(READ)"), base)
        self.assertIn(("broad-access", "FACILITY DEMO.ADMIN.RESET", "ID(*) has UPDATE"), base)

    def test_certificate_trust_is_not_access(self):
        self.assertEqual(findings([resource("DIGTCERT", "DEMO.CERT", uacc="TRUST")]), findings())

    def test_partial_unload_is_refused(self):
        records, _ = parse_text(dataset("DEMO.X.**").encode())
        with self.assertRaisesRegex(ValueError, "full unload"):
            run_all(records, AS_OF)


class CommandLine(unittest.TestCase):
    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_csv(self):
        code, out, _ = self.run_main(str(SAMPLE), "--as-of", "2026-12-01", "--csv")
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 11)

    def test_missing_file(self):
        code, _, err = self.run_main("does-not-exist.txt")
        self.assertEqual(code, 2)
        self.assertIn("error:", err)


if __name__ == "__main__":
    unittest.main()
