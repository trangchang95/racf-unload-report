"""Write sample/unload.txt. Every name in it is made up."""

from pathlib import Path

from racf_unload_report.layouts import LAYOUTS


def record(kind, **values):
    layout = LAYOUTS[kind]
    line = [" "] * max(end for _, end in layout.values())
    line[:4] = kind
    for field, value in values.items():
        start, end = layout[field]
        if len(value) > end - start + 1:
            raise ValueError(f"{field} too long: {value}")
        line[start - 1:start - 1 + len(value)] = value
    return "".join(line)


def user(name, last, **extra):
    base = dict(SPECIAL="NO", OPER="NO", REVOKE="NO", AUDITOR="NO", ROAUDIT="NO", NOPWD="NO", LASTJOB_DATE=last)
    return record("0200", NAME=name, **{**base, **extra})


def connect(name, group, **extra):
    base = dict(GRP_SPECIAL="NO", GRP_OPER="NO",
                REVOKE="NO", GRP_AUDIT="NO")
    return record("0205", NAME=name, GRP_ID=group, **{**base, **extra})


def dataset(name, uacc="NONE", warning="NO"):
    return record("0400", NAME=name,
                  UACC=uacc, WARNING=warning)


def resource(cls, name, uacc="NONE", warning="NO"):
    return record("0500", NAME=name, CLASS_NAME=cls, UACC=uacc, WARNING=warning)


LINES = [
    record("0100", NAME="DEMOGRP", SUPGRP_ID="SYS1", UACC="NONE"),
    record("0100", NAME="PAYTEAM", SUPGRP_ID="DEMOGRP", UACC="NONE"),
    user("ALICE01", "2026-11-28", SPECIAL="YES"),
    user("BOB02", "2026-11-30"),
    user("CAROL03", "2026-03-02"),
    user("DAVE04", "2025-12-19", REVOKE="YES"),
    user("ERIN05", "2026-11-25", AUDITOR="YES", OPER="YES"),
    user("BATCH06", "", NOPWD="PRO"),
    connect("ALICE01", "DEMOGRP"),
    connect("BOB02", "PAYTEAM", GRP_SPECIAL="YES"),
    connect("CAROL03", "PAYTEAM"),
    connect("DAVE04", "PAYTEAM"),
    connect("ERIN05", "DEMOGRP"),
    connect("BATCH06", "DEMOGRP"),
    dataset("DEMO.PAY.**"),
    dataset("DEMO.PUBLIC.**", uacc="READ"),
    dataset("DEMO.OLD.**", warning="YES"),
    record("0404", NAME="DEMO.PAY.**", AUTH_ID="PAYTEAM", ACCESS="UPDATE"),
    record("0404", NAME="DEMO.PAY.**", AUTH_ID="DAVE04", ACCESS="ALTER"),
    record("0404", NAME="DEMO.OLD.**", AUTH_ID="FRANK07", ACCESS="READ"),
    resource("FACILITY", "DEMO.ADMIN.RESET"),
    resource("FACILITY", "DEMO.ADMIN.LIST"),
    record("0505", NAME="DEMO.ADMIN.RESET", CLASS_NAME="FACILITY", AUTH_ID="*", ACCESS="UPDATE"),
    record("0505", NAME="DEMO.ADMIN.LIST", CLASS_NAME="FACILITY", AUTH_ID="ALICE01", ACCESS="READ"),
]

if __name__ == "__main__":
    path = Path(__file__).parent / "sample" / "unload.txt"
    path.write_text("\n".join(LINES) + "\n", encoding="ascii")
    print(f"wrote {len(LINES)} records to {path.name}")
