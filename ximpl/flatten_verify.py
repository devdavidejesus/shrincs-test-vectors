#!/usr/bin/env python3
"""Flatten the verification cases of the vectors into one TSV line per case,
for the drivers of other SHRINCS implementations (see ximpl/).

Usage:  python3 -I ximpl/flatten_verify.py OUT.tsv FILE.json [FILE.json ...]

Each line is: id, pubkey, msg, ctx, signature, expected ("1" valid, "0" invalid),
with every byte field in lower-case hex (possibly empty). The cases are the
signatures of valid_tests, which must verify, and the verify_pass_tests and
verify_fail_tests of every group of sign_verify_vectors.json files.
"""
import json, sys


def cases(path):
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    msgs, ctxs = d["msgs"], d["ctxs"]
    for g in d["test_groups"]:
        pks = g.get("pubkeys", [])
        for t in g.get("valid_tests", []):
            sig = t.get("expected")
            if not isinstance(sig, str):
                continue
            yield (f'{g["tg_id"]}/{t["tc_name"]}', pks[t["pubkey_index"]],
                   msgs[t["msg_index"]], ctxs[t["ctx_index"]], sig, True)
        for kind, valid in (("verify_pass_tests", True), ("verify_fail_tests", False)):
            for t in g.get(kind, []):
                yield (f'{g["tg_id"]}/{t["tc_name"]}', pks[t["pubkey_index"]],
                       msgs[t["msg_index"]], ctxs[t["ctx_index"]], t["signature"], valid)


def main(argv):
    if len(argv) < 3:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    rows = [c for f in argv[2:] for c in cases(f)]
    with open(argv[1], "w", encoding="ascii") as fh:
        for r in rows:
            fh.write("\t".join([r[0]] + [x.lower() for x in r[1:5]] + ["1" if r[5] else "0"]) + "\n")
    print("%d cases, %d valid, %d invalid" % (len(rows), sum(r[5] for r in rows), sum(not r[5] for r in rows)))
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
