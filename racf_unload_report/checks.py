"""Access review checks. Each finding is a question for an owner, not a verdict."""

from datetime import date
from typing import NamedTuple

ACCESS_ORDER = ["NONE", "EXECUTE", "READ", "UPDATE", "CONTROL", "ALTER"]


class Finding(NamedTuple):
    check: str
    subject: str
    detail: str


def yes(value):
    return value.upper() == "YES"


def at_least(access, floor):
    # Values outside the list (TRUST on DIGTCERT, for example) are not access levels.
    return access in ACCESS_ORDER and ACCESS_ORDER.index(access) >= ACCESS_ORDER.index(floor)


def profiles(records):
    """Yield (label, fields) for data set and general resource profiles."""
    for item in records["0400"]:
        yield dataset_label(item), item
    for item in records["0500"]:
        yield f"{item['CLASS_NAME']} {item['NAME']}", item


def access_entries(records):
    for item in records["0404"]:
        yield dataset_label(item), item
    for item in records["0505"]:
        yield f"{item['CLASS_NAME']} {item['NAME']}", item


def dataset_label(item):
    # Discrete profiles can share a name on different volumes.
    return f"DATASET {item['NAME']}" + (f" on {item['VOL']}" if item["VOL"] else "")


def privileged_users(records):
    names = {"SPECIAL": "SPECIAL", "OPER": "OPERATIONS", "AUDITOR": "AUDITOR", "ROAUDIT": "ROAUDIT"}
    for user in records["0200"]:
        held = [label for field, label in names.items() if yes(user[field])]
        if held:
            state = " (revoked)" if yes(user["REVOKE"]) else ""
            yield Finding("privileged-user", user["NAME"], ", ".join(held) + state)


def privileged_connects(records):
    names = {"GRP_SPECIAL": "group-SPECIAL", "GRP_OPER": "group-OPERATIONS", "GRP_AUDIT": "group-AUDITOR"}
    for item in records["0205"]:
        held = [label for field, label in names.items() if yes(item[field])]
        if held:
            state = " (connection revoked)" if yes(item["REVOKE"]) else ""
            yield Finding("privileged-connect", item["NAME"], f"{', '.join(held)} in {item['GRP_ID']}{state}")


def inactive_users(records, as_of, days):
    for user in records["0200"]:
        if yes(user["REVOKE"]):
            continue
        # A protected ID (NOPWD = PRO) has no password; it usually runs work, not a person.
        kind = "protected ID, " if user["NOPWD"].upper() == "PRO" else ""
        if not user["LASTJOB_DATE"]:
            yield Finding("inactive-user", user["NAME"], kind + "no last logon date recorded")
            continue
        try:
            idle = (as_of - date.fromisoformat(user["LASTJOB_DATE"])).days
        except ValueError:
            yield Finding("inactive-user", user["NAME"], f"{kind}unreadable last logon date {user['LASTJOB_DATE']!r}")
            continue
        if idle > days:
            yield Finding("inactive-user", user["NAME"], f"{kind}last logon {user['LASTJOB_DATE']}, {idle} days ago")


def revoked_with_access(records):
    revoked = {user["NAME"] for user in records["0200"] if yes(user["REVOKE"])}
    for label, item in access_entries(records):
        if item["AUTH_ID"] in revoked:
            yield Finding("revoked-with-access", item["AUTH_ID"], f"{item['ACCESS']} on {label}")


def unknown_ids(records):
    known = {item["NAME"] for kind in ("0100", "0200") for item in records[kind]}
    for label, item in access_entries(records):
        # "*" and names starting with "&" (such as &RACUID) are not IDs.
        if item["AUTH_ID"] not in known and item["AUTH_ID"][:1] not in ("*", "&"):
            yield Finding("unknown-id", item["AUTH_ID"], f"{item['ACCESS']} on {label}")


def broad_access(records, floor):
    for label, item in profiles(records):
        if at_least(item["UACC"], floor):
            yield Finding("broad-access", label, f"UACC({item['UACC']})")
    for label, item in access_entries(records):
        if item["AUTH_ID"] == "*" and at_least(item["ACCESS"], floor):
            yield Finding("broad-access", label, f"ID(*) has {item['ACCESS']}")


def warning_mode(records):
    for label, item in profiles(records):
        if yes(item["WARNING"]):
            yield Finding("warning-mode", label, "access is logged but not blocked")


def run_all(records, as_of, inactive_days=90, floor="READ"):
    # Without users and groups, every access entry would look unknown.
    if not records["0100"] or not records["0200"]:
        raise ValueError("no group (0100) or no user (0200) records: is this a full unload?")
    return [
        *privileged_users(records),
        *privileged_connects(records),
        *inactive_users(records, as_of, inactive_days),
        *revoked_with_access(records),
        *unknown_ids(records),
        *broad_access(records, floor),
        *warning_mode(records),
    ]
