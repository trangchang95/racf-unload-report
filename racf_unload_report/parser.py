"""Turn fixed-width unload lines into dictionaries."""

from collections import Counter, defaultdict

from .layouts import LAYOUTS


def parse_line(line):
    """Return (record_type, fields). fields is None for types we do not read."""
    record_type = line[:4]
    if len(record_type) != 4 or not (record_type.isascii() and record_type.isdigit()):
        raise ValueError("line does not start with a 4-digit record type")
    layout = LAYOUTS.get(record_type)
    if layout is None:
        return record_type, None
    # Slicing past the end gives "", so lines with trailing blanks cut off still work.
    fields = {name: line[start - 1:end].strip() for name, (start, end) in layout.items()}
    if not fields["NAME"]:
        raise ValueError(f"record {record_type} has no name")
    return record_type, fields


def parse_file(path, encoding="latin-1"):
    """Return (records by type, count of skipped types).

    latin-1 maps one byte to one character, so an odd byte in a text field
    cannot shift the columns after it.
    """
    records, skipped = defaultdict(list), Counter()
    with open(path, encoding=encoding, newline="\n") as handle:
        for number, line in enumerate(handle, 1):
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            try:
                record_type, fields = parse_line(line)
            except ValueError as error:
                raise ValueError(f"{path}, line {number}: {error}") from None
            if fields is None:
                skipped[record_type] += 1
            else:
                records[record_type].append(fields)
    return records, skipped
