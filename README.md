# racf-unload-report

A small Python tool that reads a RACF database unload (the text file written by IBM's IRRDBU00 utility) and lists things an access review should ask about.

No dependencies. All data in this repo is synthetic: every user, group and resource name is made up.

## Try it

```
python3 -m racf_unload_report sample/unload.txt --as-of 2026-12-01
```

Add `--csv` for a spreadsheet, `--inactive-days 60` to change the logon limit, or `--floor UPDATE` to ignore open READ access.

## What it reports

| Section | What it looks for |
|---|---|
| System-wide privilege | Users with SPECIAL, OPERATIONS, AUDITOR or ROAUDIT |
| Group-level privilege | Connections with group-SPECIAL, group-OPERATIONS or group-AUDITOR |
| Active IDs with no recent logon | Not revoked, and last logon is older than the limit or not recorded |
| Revoked IDs still on access lists | Access that would come back if the ID were resumed |
| Unknown IDs | Access list entries that match no user or group in the file |
| Access open to everyone | UACC or ID(*) at READ or above |
| WARNING mode | Profiles that log a failed check but still allow the access |

Each line is a question for the owner, not a verdict. Open READ on a public data set can be correct.

## How it reads the file

Each record starts with a four-digit type, and every field sits in fixed columns. The positions are in `racf_unload_report/layouts.py`, taken from the z/OS 3.1 edition of IBM's [RACF Macros and Interfaces](https://www.ibm.com/docs/en/SSLTBW_3.1.0/com.ibm.zos.v3r1.icha300/format.htm). It reads types 0100, 0200, 0205, 0400, 0404, 0500 and 0505. Other types are counted and shown as "Not read".

## Limits

- Tested on synthetic files only, never on output from a real system.
- The file must already be text, not EBCDIC.
- Conditional access lists (types 0402 and 0507) are not read, so access granted that way is missing.
- It does not work out effective access. Group membership, profile matching, global access checking and OPERATIONS can all change what a user can really do.
- Revoke and resume dates are not checked, only the revoke flag.
- A missing last logon date can mean the ID was never used, or that the logon was not recorded.

A real unload describes who can reach what on a system. Treat it as sensitive and keep it out of public repos.

## Tests

```
python3 -m unittest
```

`make_sample.py` rebuilds the sample file. The column tests type their positions in by hand instead of importing them from `layouts.py`, so a wrong entry there makes a test fail.

This is a personal learning project, written with AI assistance. It is not affiliated with IBM.
