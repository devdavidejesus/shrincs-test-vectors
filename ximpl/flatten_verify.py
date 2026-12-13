#!/usr/bin/env python3
"""Flatten the verification cases of the vectors, for the test suites and
drivers of other SHRINCS implementations (see ximpl/).

Usage:  python3 -I ximpl/flatten_verify.py [--hashcover] OUT FILE.json [FILE.json ...]

The cases are the signatures of valid_tests, which must verify, and the
verify_pass_tests and verify_fail_tests of every group of
sign_verify_vectors.json files, in file order.

Without an option, OUT is a TSV file with one line per case: id, pubkey,
msg, ctx, signature, expected ("1" valid, "0" invalid).

With --hashcover, OUT is a JSON list in the format and layout of
src/test/data/shrincs_vectors.json of bitcoin-hashcover/bitcoin (one field
per line, no final newline): one object per case with "pubkey", "msg",
"ctx", "sig", "valid" and "comment", where the comment is the case id
followed by the case comment.

Every byte field is in lower-case hex (possibly empty).
"""
import json, sys


def cases(path):
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    msgs, ctxs = d["msgs"], d["ctxs"]
    for g in d["test_groups"]:
        pks = g.get("pubkeys", [])
        for t in g.get("valid_tests", []):
            yield (f'{g["tg_id"]}/{t["tc_name"]}', pks[t["pubkey_index"]],
                   msgs[t["msg_index"]], ctxs[t["ctx_index"]], t["expected"], True,
                   t.get("comment", ""))
        for kind, valid in (("verify_pass_tests", True), ("verify_fail_tests", False)):
            for t in g.get(kind, []):
                yield (f'{g["tg_id"]}/{t["tc_name"]}', pks[t["pubkey_index"]],
                       msgs[t["msg_index"]], ctxs[t["ctx_index"]], t["signature"], valid,
                       t.get("comment", ""))


def main(argv):
    args = argv[1:]
    hashcover = bool(args) and args[0] == "--hashcover"
    if hashcover:
        args = args[1:]
    if len(args) < 2 or args[0].startswith("-"):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    rows = [c for f in args[1:] for c in cases(f)]
    with open(args[0], "w", encoding="ascii", newline="\n") as fh:
        if hashcover:
            out = [{"pubkey": r[1].lower(), "msg": r[2].lower(), "ctx": r[3].lower(),
                    "sig": r[4].lower(), "valid": r[5],
                    "comment": r[0] + (": " + r[6] if r[6] else "")} for r in rows]
            fh.write(json.dumps(out, indent=0))
        else:
            for r in rows:
                fh.write("\t".join([r[0]] + [x.lower() for x in r[1:5]] + ["1" if r[5] else "0"]) + "\n")
    print("%d cases, %d valid, %d invalid" % (len(rows), sum(r[5] for r in rows), sum(not r[5] for r in rows)))
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
