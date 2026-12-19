#!/usr/bin/env python3
"""Test of ci/rules.py: it must name the rule of a driver output only when the output
follows it exactly.

Usage:  python3 -I ci/rules_test.py CASES.tsv

CASES.tsv is written by ximpl/flatten_verify.py from the verification cases of this
repository; the test uses every case where the two rules differ and one in eight of the
others. It writes the output that a driver would print for a verifier that follows
BIP-363, and for one that follows the 64-bit index used before it (each case verified
with impl/shrincs_indep.py under those constants, gen_vectors_v3.rule64), and requires
that ci/rules.py names that rule, also with some cases skipped, with the lines and the
summary it documents; then it changes those outputs (a result, a status, lines missing,
more or out of order, one difference more or less than the rule predicts, more than ten
of a kind) and requires that ci/rules.py names no rule and prints exactly the problems
found. A wrong expectation in CASES.tsv must stop it too, as must a usage error, also
when it runs as a script. Exit status 0 if every check passes, 1 otherwise, 2 on a
usage error.
"""
import contextlib, io, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rules as RU      # noqa: E402
S, V3 = RU.S, RU.V3


def main(argv):
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    with open(argv[1], encoding="ascii") as f:
        rows = [l.rstrip("\n").split("\t") for l in f]
    exp = {r[0]: r[5] for r in rows}
    with V3.rule64():
        old = {r[0]: "1" if S.shrincs_verify(*(bytes.fromhex(x) for x in (r[2], r[4], r[3], r[1]))) else "0"
               for r in rows}
    n_lag_all = sum(old[i] != exp[i] for i in exp)
    # Every case where the rules differ and one case in eight of the others (valid and invalid).
    rows = [r for k, r in enumerate(rows) if old[r[0]] != exp[r[0]] or k % 8 == 0]
    ids = [r[0] for r in rows]
    lag = [i for i in ids if old[i] != exp[i]]
    same = [i for i in ids if old[i] == exp[i]]
    problems = []
    if not ({exp[i] for i in lag} == {"0", "1"} == {exp[i] for i in same} and len(same) > 2):
        problems.append("the cases do not hold cases that each rule accepts alone, and others")
        lag = lag or ids[:1]

    def line(status, i, a=None, b=None):
        return "\t".join([status, i] + ([a, b] if a is not None else []))

    new_out = [line("OK", i, exp[i], exp[i]) for i in ids]
    old_out = [line("MISMATCH", i, exp[i], old[i]) if i in lag else line("OK", i, exp[i], exp[i]) for i in ids]
    pos = {i: k for k, i in enumerate(ids)}
    a, b, z = same[0], same[1], lag[0]

    def at(out, i, text):
        out = list(out)
        out[pos[i]] = text
        return out

    def skip(out, which):
        return ["SKIP\t%s\tkey length 0" % i if i in which else o for o, i in zip(out, ids)]

    flip = {"0": "1", "1": "0"}
    some = set(same[::3])
    twelve, lag12 = same[:12], lag[:12]

    def prob(kind, items):
        text = {"order": "the output does not have one line per case, in order",
                "malformed": "MALFORMED: ",
                "odd": "lines that are not OK, MISMATCH, SKIP or MALFORMED, or OK with other results: ",
                "bad": "cases that differ with another result than the 64-bit rule: ",
                "neither": "differences that neither rule explains: ",
                "part": "cases where the 64-bit rule differs but the output matches BIP-363: "}[kind]
        return text + ", ".join(items[:10])

    def many(out, which, f):
        for i in which:
            out = at(out, i, f(i))
        return out
    S_ = sorted
    cases = [
        # (name, driver output, exit status, rule or the problems printed in order[, CASES.tsv rows])
        ("BIP-363", new_out, 0, RU.RULE_NEW),
        ("64-bit rule", old_out, 0, RU.RULE_OLD),
        ("BIP-363, some cases skipped", skip(new_out, some), 0, RU.RULE_NEW),
        ("64-bit rule, some cases skipped", skip(old_out, some), 0, RU.RULE_OLD),
        ("64-bit rule, the differing cases skipped", skip(old_out, set(lag)), 0, RU.RULE_NEW),
        ("64-bit rule, one differing case skipped", skip(old_out, {z}), 0, RU.RULE_OLD),
        ("64-bit rule, a differing case with a fifth field", at(old_out, z, line("MISMATCH", z, exp[z], old[z]) +
                                                                "\tcheck"), 0, RU.RULE_OLD),
        ("BIP-363, an OK line with a fifth field", at(new_out, a, line("OK", a, exp[a], exp[a]) + "\tx"), 0,
         RU.RULE_NEW),
        ("BIP-363, an OK line with the other result", at(new_out, a, line("OK", a, exp[a], flip[exp[a]])), 1,
         [prob("odd", [a])]),
        ("BIP-363, an OK line with the other expectation", at(new_out, a, line("OK", a, flip[exp[a]], exp[a])), 1,
         [prob("odd", [a])]),
        ("BIP-363, an OK line without results", at(new_out, a, line("OK", a)), 1, [prob("odd", [a])]),
        ("BIP-363, 12 OK lines with the other result",
         many(new_out, twelve, lambda i: line("OK", i, exp[i], flip[exp[i]])), 1, [prob("odd", twelve)]),
        ("BIP-363, an OK line with an unknown case id", at(new_out, a, line("OK", "unknown", "1", "1")), 1,
         [prob("order", []), prob("odd", ["unknown"])]),
        ("BIP-363, one MISMATCH more", at(new_out, a, line("MISMATCH", a, exp[a], flip[exp[a]])), 1,
         [prob("neither", [a])]),
        ("BIP-363, 12 MISMATCH more", many(new_out, twelve, lambda i: line("MISMATCH", i, exp[i], flip[exp[i]])), 1,
         [prob("neither", S_(twelve))]),
        ("BIP-363, one MALFORMED", at(new_out, a, line("MALFORMED", a)), 1, [prob("malformed", [a])]),
        ("BIP-363, 12 MALFORMED", many(new_out, twelve, lambda i: line("MALFORMED", i)), 1,
         [prob("malformed", twelve)]),
        ("BIP-363, another status", at(new_out, a, line("PASS", a, exp[a], exp[a])), 1, [prob("odd", [a])]),
        ("BIP-363, a line without a case id", at(new_out, a, "OK"), 1, [prob("order", [])]),
        ("BIP-363, the last line missing", new_out[:-1], 1, [prob("order", [])]),
        ("BIP-363, a line more", new_out + new_out[-1:], 1, [prob("order", [])]),
        ("BIP-363, two lines swapped", at(at(new_out, a, new_out[pos[b]]), b, new_out[pos[a]]), 1,
         [prob("order", [])]),
        ("no output", [], 1, [prob("order", [])]),
        ("BIP-363 with only one differing case", at(new_out, z, line("MISMATCH", z, exp[z], old[z])), 1,
         [prob("part", S_(set(lag) - {z}))]),
        ("64-bit rule, one differing case reported OK", at(old_out, z, line("OK", z, exp[z], exp[z])), 1,
         [prob("part", [z])]),
        ("64-bit rule, a differing case with the BIP-363 result",
         at(old_out, z, line("MISMATCH", z, exp[z], exp[z])), 1, [prob("bad", [z])]),
        ("64-bit rule, a differing case with another expectation",
         at(old_out, z, line("MISMATCH", z, old[z], old[z])), 1, [prob("bad", [z])]),
        ("64-bit rule, 12 differing cases with the BIP-363 result",
         many(old_out, lag12, lambda i: line("MISMATCH", i, exp[i], exp[i])), 1, [prob("bad", S_(lag12))]),
        ("64-bit rule, one MISMATCH more", at(old_out, a, line("MISMATCH", a, exp[a], flip[exp[a]])), 1,
         [prob("neither", [a])]),
        ("64-bit rule, one MALFORMED more", at(old_out, a, line("MALFORMED", a)), 1, [prob("malformed", [a])]),
        ("64-bit rule, one differing case MALFORMED", at(old_out, z, line("MALFORMED", z)), 1,
         [prob("malformed", [z]), prob("part", [z])]),
    ]
    # A wrong expectation in CASES.tsv that the output follows: the model check must stop it.
    wrong = [r[:5] + [flip[r[5]]] + r[6:] if r[0] == a else r for r in rows]
    cases.append(("BIP-363 on a wrong expectation", at(new_out, a, line("OK", a, flip[exp[a]], flip[exp[a]])), 1,
                  ["the model gives another result than CASES.tsv: %s" % a], wrong))
    n = 0
    with tempfile.TemporaryDirectory() as d:
        tsv, out_path, summary = (os.path.join(d, x) for x in ("cases.tsv", "driver.out", "summary.md"))
        for name, out, want_rc, want, *tsv_rows in cases:
            n += 1
            tsv_rows = tsv_rows[0] if tsv_rows else rows
            with open(tsv, "w", encoding="ascii") as f:
                f.write("".join("\t".join(r) + "\n" for r in tsv_rows))
            with open(out_path, "w", encoding="utf-8") as f:
                f.write("".join(o + "\n" for o in out))
            if os.path.exists(summary):
                os.remove(summary)
            os.environ["GITHUB_STEP_SUMMARY"] = summary
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                try:
                    rc = RU.main(["rules.py", tsv, out_path])
                except AssertionError as e:      # the model check, with the case id
                    rc = 1
                    print("  PROBLEM: the model gives another result than CASES.tsv: %s" % e)
                    print("  rule: NEITHER")
            del os.environ["GITHUB_STEP_SUMMARY"]
            lines = buf.getvalue().splitlines()
            status = {o.split("\t")[1]: o.split("\t")[0] for o in out if len(o.split("\t")) > 1}
            run = [r[0] for r in tsv_rows if r[0] in status and status[r[0]] != "SKIP"]
            n_skip, n_lag = len(tsv_rows) - len(run), sum(1 for i in run if i in lag)
            run_line = "  %d cases run%s; %d of them differ between the two rules" % (
                len(run), " (%d skipped)" % n_skip if n_skip else "", n_lag)
            got_problems = [l[len("  PROBLEM: "):] for l in lines if l.startswith("  PROBLEM: ")]
            if isinstance(want, str):
                n_diff = sum(o.startswith("MISMATCH") for o in out)
                more = "" if n_diff == 0 else \
                    ", %d cases differ from the vectors, exactly as that rule predicts" % n_diff
                with open(summary, encoding="utf-8") if os.path.exists(summary) else io.StringIO() as f:
                    sm = f.read()
                ok = rc == want_rc and lines == [run_line, "  rule: %s%s" % (want, more)] and sm == \
                    "Rule followed on cases.tsv (driver.out): %s%s\n\n" % (
                        want, "" if n_diff == 0 else " (%d cases differ, as that rule predicts)" % n_diff)
            elif tsv_rows is not rows:
                ok = rc == want_rc and got_problems == want and lines[-1] == "  rule: NEITHER"
            else:
                ok = rc == want_rc and lines == [run_line] + ["  PROBLEM: " + p for p in want] + ["  rule: NEITHER"] \
                    and not os.path.exists(summary)
            print("%-4s %s (exit %d, %s)" % ("ok" if ok else "MISS", name, rc, lines[-1].strip() if lines else ""))
            if not ok:
                problems.append(name)
        usage = RU.__doc__.strip().split("\n\n")[1]
        for args in ([], [tsv], [tsv, out_path, out_path]):
            n += 1
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = RU.main(["rules.py"] + args)
            if rc != 2 or err.getvalue().strip() != usage:
                problems.append("usage error with %d argument(s): exit %d" % (len(args), rc))
        n += 1
        p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "rules.py")], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True)
        if (p.returncode, p.stderr.strip()) != (2, usage):
            problems.append("run as a script, a usage error exits %d" % p.returncode)
    for p in problems:
        print("PROBLEM: " + p)
    print("rules test: %s" % ("OK (%d checks on %d cases, %d of the %d of CASES.tsv differ between the rules)"
                              % (n, len(ids), n_lag_all, len(exp)) if not problems
                              else "%d of %d checks failed" % (len(problems), n)))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
