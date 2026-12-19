#!/usr/bin/env python3
"""Tell which FXMSS index rule a verifier follows, from the output of its driver.

Usage:  python3 -I ci/rules.py CASES.tsv DRIVER_OUTPUT

CASES.tsv is written by ximpl/flatten_verify.py; DRIVER_OUTPUT is what one of
the drivers of ximpl/ printed for it (one line per case: OK, MISMATCH, SKIP or
MALFORMED, then the case id).

On 2026-12-15 BIP-363 cut the FXMSS index from 64 to 32 bits
(SHRINCS/shrincs-bip#167): a leaf deeper than 32 has a 4-byte index instead of
ceildiv(min(depth, 64), 8) bytes, and the largest stateful signature is 4615
bytes instead of 4619. The output passes in two cases:

  * BIP-363: every case that was run matches its expected result;
  * the 64-bit rule used before BIP-363: the cases that differ are exactly those
    where that rule gives the other result, computed with impl/shrincs_indep.py
    under the 64-bit constants (gen_vectors_v3.rule64), and each one reports
    the result of that rule.

Anything else fails. SKIP lines (the C driver skips keys that are not 48 bytes
long) are left out of both sets. The rule found is printed, and added to the
GitHub step summary, with the names of CASES.tsv and DRIVER_OUTPUT, when
GITHUB_STEP_SUMMARY is set.
Exit status 0 if the output follows one of the two rules, 1 otherwise, 2 on a
usage error.

On the verification cases of this repository (cases.tsv in ci/check.sh) the two
rules disagree on 21 cases; on the upstream vectors (upstream.tsv: the valid,
invalid and verify-only CSVs of tools/reproduce_upstream_fp.py --branch and
--pr170) on 4, the valid signatures at leaf depths 39, 63, 65 and 255, which the
64-bit rule rejects. No upstream invalid signature is accepted by that rule.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "impl"))
import shrincs_indep as S       # noqa: E402
import gen_vectors_v3 as V3     # noqa: E402

RULE_NEW = "BIP-363 (32-bit FXMSS index)"
RULE_OLD = "the 64-bit FXMSS index used before BIP-363"


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    rows = [l.rstrip("\n").split("\t") for l in open(argv[1], encoding="ascii")]
    out = [l.rstrip("\n").split("\t") for l in open(argv[2], encoding="utf-8", errors="replace")]
    expected = {r[0]: r[5] == "1" for r in rows}
    problems = []
    if len(out) != len(rows) or [o[1] if len(o) > 1 else None for o in out] != [r[0] for r in rows]:
        problems.append("the output does not have one line per case, in order")
    status = {o[1]: o for o in out if len(o) > 1}
    malformed = [i for i, o in status.items() if o[0] == "MALFORMED"]
    if malformed:
        problems.append("MALFORMED: %s" % ", ".join(malformed[:10]))
    odd = [i for i, o in status.items() if o[0] not in ("OK", "MISMATCH", "SKIP", "MALFORMED")
           or (o[0] == "OK" and (i not in expected or o[2:4] != ["1" if expected[i] else "0"] * 2))]
    if odd:
        problems.append("lines that are not OK, MISMATCH, SKIP or MALFORMED, or OK with other results: %s"
                        % ", ".join(odd[:10]))
    run = [r for r in rows if r[0] in status and status[r[0]][0] != "SKIP"]
    mism = {i for i, o in status.items() if o[0] == "MISMATCH"}

    with V3.rule64():
        old = {r[0]: S.shrincs_verify(*(bytes.fromhex(x) for x in (r[2], r[4], r[3], r[1]))) for r in run}
    lag = {i for i, v in old.items() if v != expected[i]}
    for r in run:      # the model itself must give the expected result of every case, so lag is where the rules differ
        assert S.shrincs_verify(*(bytes.fromhex(x) for x in (r[2], r[4], r[3], r[1]))) == expected[r[0]], r[0]

    rule = None
    if not problems and not mism:
        rule = RULE_NEW
    elif not problems and mism == lag:
        bad = [i for i in mism if status[i][2:4] != ["1" if expected[i] else "0", "1" if old[i] else "0"]]
        if bad:
            problems.append("cases that differ with another result than the 64-bit rule: %s" % ", ".join(sorted(bad)[:10]))
        else:
            rule = RULE_OLD
    else:
        if mism - lag:
            problems.append("differences that neither rule explains: %s" % ", ".join(sorted(mism - lag)[:10]))
        if lag - mism and mism & lag:
            problems.append("cases where the 64-bit rule differs but the output matches BIP-363: %s"
                            % ", ".join(sorted(lag - mism)[:10]))

    skipped = len(rows) - len(run)
    print("  %d cases run%s; %d of them differ between the two rules" % (
        len(run), " (%d skipped)" % skipped if skipped else "", len(lag)))
    for p in problems:
        print("  PROBLEM: " + p)
    if rule is None:
        print("  rule: NEITHER")
        return 1
    n = len(mism)
    print("  rule: %s%s" % (rule, "" if n == 0 else ", %d cases differ from the vectors, exactly as that rule predicts" % n))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("Rule followed on %s (%s): %s%s\n\n" % (os.path.basename(argv[1]), os.path.basename(argv[2]), rule,
                    "" if n == 0 else " (%d cases differ, as that rule predicts)" % n))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
