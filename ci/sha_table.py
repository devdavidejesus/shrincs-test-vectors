#!/usr/bin/env python3
"""Check the SHA-256 table of README.md against the files in the repository.

Usage:  python3 -I ci/sha_table.py [README.md]

Every table row of the form | `path` | `64 hex digits` | is checked. The exit
status is 0 if every listed file exists and matches, 1 otherwise, and 2 if the
README has no such row.
"""
import hashlib, os, re, sys

ROW = re.compile(r"^\| `([^`]+)` \| `([0-9a-fA-F]{64})` \|\s*$")


def main(argv):
    readme = argv[1] if len(argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "README.md")
    root = os.path.dirname(os.path.abspath(readme))
    with open(readme, encoding="utf-8") as f:
        rows = [m.groups() for m in map(ROW.match, f.read().splitlines()) if m]
    if not rows:
        print("sha_table.py: no SHA-256 rows in %s" % readme, file=sys.stderr)
        return 2
    ok = True
    for path, expected in rows:
        try:
            with open(os.path.join(root, path), "rb") as f:
                got = hashlib.sha256(f.read()).hexdigest()
        except OSError as e:
            print("%-40s MISSING (%s)" % (path, e.strerror))
            ok = False
            continue
        same = got == expected.lower()
        ok &= same
        print("%-40s %s" % (path, "OK" if same else "MISMATCH: %s, README %s" % (got, expected)))
    print("%d files: %s" % (len(rows), "OK" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
