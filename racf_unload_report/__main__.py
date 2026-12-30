import argparse
import csv
import sys
from datetime import date

from .checks import ACCESS_ORDER, Finding, run_all
from .parser import parse_file

TITLES = {
    "privileged-user": "System-wide privilege",
    "privileged-connect": "Group-level privilege",
    "inactive-user": "Active IDs with no recent logon",
    "revoked-with-access": "Revoked IDs still on access lists",
    "unknown-id": "Access list entries with no matching user or group",
    "broad-access": "Access open to everyone",
    "warning-mode": "Profiles in WARNING mode",
}


def write_text(findings, records, skipped, as_of, out):
    counts = {"groups": "0100", "users": "0200", "data set profiles": "0400", "general resource profiles": "0500"}
    print(f"Access review as of {as_of}", file=out)
    print("Read: " + ", ".join(f"{len(records[kind])} {name}" for name, kind in counts.items()), file=out)
    if skipped:
        print("Not read: " + ", ".join(f"{n} of type {kind}" for kind, n in sorted(skipped.items())), file=out)
    for check, title in TITLES.items():
        rows = [f for f in findings if f.check == check]
        print(f"\n{title}: {len(rows)}", file=out)
        for row in rows:
            print(f"  {row.subject}: {row.detail}", file=out)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="racf_unload_report", description="Access review findings from a RACF database unload")
    parser.add_argument("unload", help="IRRDBU00 output, transferred as text")
    parser.add_argument("--as-of", type=date.fromisoformat, default=date.today(), help="review date, yyyy-mm-dd")
    parser.add_argument("--inactive-days", type=int, default=90)
    parser.add_argument("--floor", choices=ACCESS_ORDER[1:], default="READ", help="lowest open access to report")
    parser.add_argument("--csv", action="store_true", help="print findings as CSV")
    args = parser.parse_args(argv)
    try:
        records, skipped = parse_file(args.unload)
        findings = run_all(records, args.as_of, args.inactive_days, args.floor)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.csv:
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(Finding._fields)
        writer.writerows(findings)
    else:
        write_text(findings, records, skipped, args.as_of, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
