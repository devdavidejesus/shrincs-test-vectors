#!/usr/bin/env python3
"""Test of ci/upstream_fp.py: it must accept exactly the known states of SHRINCS main.

Usage:  python3 -I ci/upstream_fp_test.py DIR

DIR holds the CSV files of the negative-test-vectors branch at b53ebe2, as written by
tools/reproduce_upstream_fp.py --branch (their fingerprints are checked); they stand in
for the regeneration of that state, and the other states are regenerated, each once.
The test builds the vectors/ directory of a checkout in a temporary directory and runs
ci/upstream_fp.py on it: each known state must pass, print each fingerprint and write
exactly its files with OUTPUT_DIR (also when it exists); a file missing, a file more, a
value of another state (the branch as at 1b72f16 included) or an unreadable entry must
fail, naming for each known state the files where it differs, and so must a regenerated
file that no longer matches; a usage error must exit 2, also when it runs as a script.
Then, with a fixed seed, directories made at random from the names and values of the
known states must pass exactly when they hold one of them. Exit status 0 if every
check passes, 1 otherwise, 2 on a usage error.
"""
import contextlib, hashlib, io, os, random, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import upstream_fp as U     # noqa: E402
R = U.R

# The known states, written out here from the pins of tools/reproduce_upstream_fp.py.
KG, VALID, INVALID, ONLY = "keygen.csv.fp", "signatures_valid.csv.fp", "signatures_invalid.csv.fp", \
    "signatures_verify_only.csv.fp"
MAIN = {KG: R.EXPECTED["keygen.csv"], VALID: R.EXPECTED["signatures_valid.csv"]}
BRANCH = {KG: R.EXPECTED_BRANCH["keygen.csv"], VALID: R.EXPECTED_BRANCH["signatures_valid.csv"],
          INVALID: R.EXPECTED_BRANCH["signatures_invalid.csv"]}
PR170 = {ONLY: R.EXPECTED_PR170["signatures_verify_only.csv"]}
STATES = {"main": MAIN, "branch": BRANCH, "main+pr170": dict(MAIN, **PR170), "branch+pr170": dict(BRANCH, **PR170)}
LABELS = {"main": "main before SHRINCS/shrincs-bip#144 (since 74180e3)",
          "branch": "main with SHRINCS/shrincs-bip#144 as at b53ebe2",
          "main+pr170": "main with SHRINCS/shrincs-bip#170 as at 1ad8847",
          "branch+pr170": "main with SHRINCS/shrincs-bip#144 as at b53ebe2 and #170 as at 1ad8847"}
OLD = {VALID: R.EXPECTED_1B72F16["signatures_valid.csv"], INVALID: R.EXPECTED_1B72F16["signatures_invalid.csv"]}


def fail(msg):
    raise AssertionError(msg)


def regenerator(branch_dir):
    """R.regenerate, each state once, with the branch read from branch_dir."""
    real, memo = R.regenerate, {}

    def regenerate(state):
        if state not in memo:
            if state == "branch":
                memo[state] = []
                for name, (_, expected) in R.STATES[state][3].items():
                    with open(os.path.join(branch_dir, name), "rb") as f:
                        data = f.read()
                    if hashlib.sha256(data).hexdigest() != expected:
                        fail("%s/%s does not match its pinned fingerprint" % (branch_dir, name))
                    memo[state].append((name, data, expected))
            else:
                memo[state] = real(state)
        return list(memo[state])
    return regenerate


def checkout(root, files):
    """A checkout whose vectors/ holds files {name: text}; a value None makes a directory."""
    d = tempfile.mkdtemp(dir=root)
    os.mkdir(os.path.join(d, "vectors"))
    for name, text in files.items():
        p = os.path.join(d, "vectors", name)
        if text is None:
            os.mkdir(p)
        else:
            with open(p, "w", encoding="ascii") as f:
                f.write(text)
    return d


def state_line(out):
    return next((l[len("state: "):] for l in out.splitlines() if l.startswith("state: ")), None)


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = U.main(["upstream_fp.py"] + list(args))
    return rc, out.getvalue() + err.getvalue()


def accepted(files):
    """The state that files {name: text} hold, read without ci/upstream_fp.py, or None."""
    clean = {n: (v.strip() if v is not None else None) for n, v in files.items()}
    return next((s for s, want in STATES.items() if clean == want), None)


def listing(files):
    """The lines that list vectors/, in the order of the names."""
    return ["upstream vectors/:"] + ["  %-26s %s" % (n, files[n].strip() if files[n] is not None else
                                                     "(unreadable: Is a directory)") for n in sorted(files)]


def check_state(root, state, regen):
    files = {n: v + "\n" for n, v in STATES[state].items()}
    out_dir = os.path.join(root, "out-" + state, "nested")
    if state == "main":       # OUTPUT_DIR may exist already
        os.makedirs(out_dir)
    rc, out = run(checkout(root, files), out_dir)
    if rc != 0 or state_line(out) != LABELS[state]:
        fail("%s: exit %d, not accepted as %s" % (state, rc, LABELS[state]))
    regenerated = [f for s in (("branch",) if state.startswith("branch") else ("main",))
                   + (("pr170",) if state.endswith("pr170") else ()) for f in regen(s)]
    lines = listing(files) + ["state: " + LABELS[state]]
    for name, data, expected in regenerated:
        lines += ["%-26s regenerated %s" % (name, hashlib.sha256(data).hexdigest()),
                  "%-26s pinned      %s" % ("", expected), "%-26s upstream    %s" % ("", files[name + ".fp"].strip())]
    lines += ["regenerated files written to %s" % out_dir, "upstream fingerprints: UNCHANGED (%s)" % LABELS[state]]
    if out.splitlines() != lines:
        fail("%s: the output is not the listing, the state, each fingerprint and the verdict" % state)
    want = {name: data for name, data, _ in regenerated}
    got = {}
    for name in os.listdir(out_dir):
        with open(os.path.join(out_dir, name), "rb") as f:
            got[name] = f.read()
    if got != want:
        fail("%s: OUTPUT_DIR holds %s, expected %s" % (state, sorted(got), sorted(want)))
    rc, out = run(checkout(root, files))
    if rc != 0 or "written" in out:
        fail("%s: without OUTPUT_DIR, exit %d" % (state, rc))


def check_rejected(root, name, files):
    if accepted(files):      # e.g. main with the verify-only file, without it: main
        return
    out_dir = os.path.join(root, "out-rejected")
    rc, out = run(checkout(root, files), out_dir)
    if rc != 1 or os.path.exists(out_dir):
        fail("%s: exit %d, expected 1 and nothing written" % (name, rc))
    # the listing, then every known state with the files where it differs
    clean = {n: (v.strip() if v is not None else "(unreadable: Is a directory)") for n, v in files.items()}
    lines = listing(files) + ["UPSTREAM CHANGED: vectors/ matches no known state of main:"]
    for s, want in STATES.items():
        lines.append("  %s: differs in %s" % (LABELS[s], ", ".join(sorted(n for n in set(want) | set(clean)
                                                                         if want.get(n) != clean.get(n)))))
    if out.splitlines() != lines + ["upstream fingerprints: CHANGED"]:
        fail("%s: the output is not the listing, the differences of each known state and the verdict" % name)


def main(argv):
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    regen = regenerator(argv[1])
    R.regenerate = regen
    for p, n in ((MAIN[VALID], "7db1e210"), (BRANCH[VALID], "369a02b9"), (BRANCH[INVALID], "2a6b60b4"),
                 (PR170[ONLY], "07d15cac")):
        if not p.startswith(n):
            fail("the pin %s is not the one documented (%s...)" % (p, n))
    checks = 0
    with tempfile.TemporaryDirectory() as root:
        for state in STATES:
            check_state(root, state, regen)
            checks += 1
            files = {n: v + "\n" for n, v in STATES[state].items()}
            for name in files:
                check_rejected(root, "%s without %s" % (state, name), {k: v for k, v in files.items() if k != name})
                for other in (v for s in STATES.values() for v in s.values()):
                    if other.strip() != files[name].strip():
                        check_rejected(root, "%s with another %s" % (state, name), dict(files, **{name: other}))
                check_rejected(root, "%s with %s unreadable" % (state, name), dict(files, **{name: None}))
                checks += 3
            for extra in ("signatures_invalid.csv", "README.md", INVALID, ONLY):
                if extra not in files:
                    check_rejected(root, "%s with %s more" % (state, extra), dict(files, **{extra: "x\n"}))
                    checks += 1
        old = {KG: MAIN[KG], VALID: OLD[VALID], INVALID: OLD[INVALID]}
        check_rejected(root, "main with the branch as at 1b72f16", old)
        check_rejected(root, "main with the branch as at 1b72f16 and the verify-only file", dict(old, **PR170))
        check_rejected(root, "an empty vectors/", {})
        checks += 3

        # The separate implementation no longer gives a pinned fingerprint: fails, nothing written.
        for state, bad in (("main", "keygen.csv"), ("branch", "signatures_invalid.csv"),
                           ("pr170", "signatures_verify_only.csv")):
            R.regenerate = lambda s, state=state, bad=bad: [
                (n, d + (b"\n" if s == state and n == bad else b""), e) for n, d, e in regen(s)]
            for st in (s for s in STATES if state in s):
                out_dir = os.path.join(root, "out-mismatch")
                rc, out = run(checkout(root, {n: v + "\n" for n, v in STATES[st].items()}), out_dir)
                if rc != 1 or "REGENERATION MISMATCH" not in out or os.path.exists(out_dir):
                    fail("%s, %s regenerated otherwise: exit %d, expected 1 and nothing written" % (st, bad, rc))
                checks += 1
        R.regenerate = regen

        usage = U.__doc__.strip().split("\n\n")[1]
        for args in ((), ("a", "b", "c")):
            rc, out = run(*args)
            if (rc, out.strip()) != (2, usage):
                fail("usage error %s: exit %d" % (list(args), rc))
        for d in (os.path.join(root, "no-such-checkout"), tempfile.mkdtemp(dir=root)):
            rc, out = run(d)
            if (rc, out.strip()) != (2, "upstream_fp.py: %s is not a directory" % os.path.join(d, "vectors")):
                fail("a checkout without vectors/: exit %d" % rc)
        p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "upstream_fp.py")], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True)
        if (p.returncode, p.stderr.strip()) != (2, usage):
            fail("run as a script, a usage error exits %d" % p.returncode)
        checks += 5

        # Random directories near the known states: only the known states pass.
        rng = random.Random(20261218)
        names = [KG, VALID, INVALID, ONLY, "keygen.csv", "signatures_valid.csv", "notes.txt"]
        values = sorted({v for s in STATES.values() for v in s.values()} | set(OLD.values())
                        | {R.EXPECTED_RULE64["signatures_valid.csv"]})
        n_ok = 0
        for _ in range(400):
            files = {n: v + rng.choice(("", "\n", " \n", "\r\n")) for n, v in rng.choice(list(STATES.values())).items()}
            for _ in range(rng.choice((0, 0, 1, 1, 2, 3))):
                op, name = rng.randrange(5), rng.choice(names)
                if op == 0:
                    files.pop(name, None)
                elif op == 1:
                    files[name] = rng.choice(values) + "\n"
                elif op == 2:
                    files[name] = "%064x\n" % rng.getrandbits(256)
                elif op == 3 and name in files and files[name]:
                    v = files[name].strip()
                    files[name] = rng.choice((v.upper(), v[:-1], v + "0", "x" + v))
                else:
                    files[name] = None
            want = accepted(files)
            rc, out = run(checkout(root, files))
            if rc != (0 if want else 1) or state_line(out) != (LABELS[want] if want else None):
                fail("random directory %s: exit %d, expected %s" % (
                    {k: (v or "")[:12] for k, v in files.items()}, rc, want or "rejected"))
            n_ok += want is not None
        if not 40 <= n_ok <= 360:
            fail("the random directories hit a known state %d times in 400" % n_ok)
        checks += 1
    print("upstream_fp test: OK (%d checks, %d of 400 random directories in a known state)" % (checks, n_ok))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except AssertionError as e:
        print("upstream_fp test: FAILED: %s" % e)
        sys.exit(1)
