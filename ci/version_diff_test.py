#!/usr/bin/env python3
"""Test of tools/version_diff.py --appended: it must flag every change of a version beyond
the cases it appends to the version before.

Usage:  python3 -I ci/version_diff_test.py OLD_VECTORS_JSON NEW_VECTORS_JSON

OLD and NEW are impl/vectors.json of versions 3 (git show bc36456:impl/vectors.json) and
3.3 (git show 2430ef3:impl/vectors.json), or of versions 3.3 and 3.4. The unchanged pair
must pass, also through the command line, and a usage error must exit 2. Each change
below, made to a copy, must fail: a byte of an old case, a JSON type (true for 1, an
integer for a float), the order of the keys of a case, two cases swapped, an old case
removed, a case appended or left out or the appended cases reordered, a section removed,
and meta changed beyond its version and the isolating cases listed, or with its version
of another type. The comparison with == misses the changes of type and of key order; the
test checks that it does, so that it tests the comparison of tools/version_diff.py and
not only its list of cases.

Exit status 0 if every check passes, 1 otherwise, 2 on a usage error.
"""
import contextlib, copy, io, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import version_diff as V    # noqa: E402


def run(old, new):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = V.appended(old, new)
    return rc, out.getvalue()


def first(cases, cond):
    return next(i for i, c in enumerate(cases) if cond(c))


def changes(old_v, new_v):
    """(name, the changed copy of OLD or None, the changed copy of NEW or None, missed by ==)"""
    n_sign, n_verify = len(old_v["sign"]), len(old_v["verify"])

    def new(f):
        x = copy.deepcopy(new_v)
        f(x)
        return x

    def old(f):
        x = copy.deepcopy(old_v)
        f(x)
        return x

    def flip_hex(x):
        i = first(x["sign"][:n_sign], lambda c: isinstance(c.get("signature"), str) and c["signature"])
        s = x["sign"][i]["signature"]
        x["sign"][i]["signature"] = ("1" if s[0] != "1" else "2") + s[1:]

    def true_to_1(x):
        x["verify"][first(x["verify"][:n_verify], lambda c: c.get("expected") is True)]["expected"] = 1

    def int_to_float(x):
        i = first(x["sign"][:n_sign], lambda c: type(c.get("state_ctr")) is int)
        x["sign"][i]["state_ctr"] = float(x["sign"][i]["state_ctr"])

    def key_order(x):
        x["keygen"][0] = dict(reversed(list(x["keygen"][0].items())))

    def swap(x):
        x["verify"][0], x["verify"][1] = x["verify"][1], x["verify"][0]

    def drop_old(x):
        del x["sign"][n_sign - 1]

    def extra(x):
        x["keygen"].append(dict(x["keygen"][0], id="keygen-extra"))

    def drop_added(x):
        del x["verify"][-1]

    def reorder_added(x):
        x["verify"][n_verify], x["verify"][n_verify + 1] = x["verify"][n_verify + 1], x["verify"][n_verify]

    def drop_section(x):
        del x["primitives"]

    def meta_key(x):
        x["meta"]["note"] = "x"

    def meta_value(x):
        k = sorted(x["meta"]["messages"])[0]
        x["meta"]["messages"][k] = dict(x["meta"]["messages"][k], label="other")

    def isolating(x):
        x["meta"]["v2_isolation"]["isolating_cases"]["sf-root"].pop()

    def setv(value):
        return lambda x: x["meta"].__setitem__("version", value)

    # the versions as JSON values of another type
    old_ver, new_ver = old_v["meta"]["version"], new_v["meta"]["version"]
    if old_ver == 3:
        old_versions = [("meta.version of OLD as the number 3.0", old(setv(3.0)), None, True),
                        ("meta.version of OLD as true", old(setv(True)), None, False)]
    else:
        old_versions = [("meta.version of OLD as a number", old(setv(float(old_ver))), None, False),
                        ("meta.version of OLD as the integer 3", old(setv(3)), None, False)]
    return [
        ("a byte of an old signature", None, new(flip_hex), False),
        ("expected true written as 1", None, new(true_to_1), True),
        ("an integer state_ctr written as a float", None, new(int_to_float), True),
        ("the keys of an old case in another order", None, new(key_order), True),
        ("two old cases swapped", None, new(swap), False),
        ("an old case removed", None, new(drop_old), False),
        ("a case appended that is not listed", None, new(extra), False),
        ("a listed case left out", None, new(drop_added), False),
        ("the appended cases reordered", None, new(reorder_added), False),
        ("a section removed", None, new(drop_section), False),
        ("a key added to meta", None, new(meta_key), False),
        ("a message of meta changed", None, new(meta_value), False),
        ("an isolating case left out of meta", None, new(isolating), False),
        ("meta.version of NEW as a number", None, new(setv(float(new_ver))), False),
        ("meta.version of NEW as the integer 3", None, new(setv(3)), False),
    ] + old_versions


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    old_v, new_v = (json.load(open(p)) for p in argv[1:])
    checks = 0
    rc, out = run(old_v, new_v)
    assert rc == 0 and out.rstrip("\n").endswith(
        "version diff %s -> %s: only appended, as specified" % (old_v["meta"]["version"], new_v["meta"]["version"])), out
    checks += 1
    with contextlib.redirect_stdout(io.StringIO()):
        assert V.main(["version_diff.py", "--appended", argv[1], argv[2]]) == 0, "the command line rejects the unchanged pair"
    checks += 1
    with contextlib.redirect_stderr(io.StringIO()):
        assert V.main(["version_diff.py", "--appended", argv[1]]) == 2, "a usage error does not exit 2"
    checks += 1
    names = []
    for name, o, n, missed_by_eq in changes(old_v, new_v):
        o = old_v if o is None else o
        n = new_v if n is None else n
        assert (o, n) != (old_v, new_v) or missed_by_eq, "%s: the change was not made" % name
        if missed_by_eq:
            # == sees no change; only a comparison of the JSON text does
            assert o == old_v and n == new_v, "%s: == already tells the change" % name
        rc, out = run(o, n)
        assert rc == 1 and "PROBLEM:" in out and out.rstrip("\n").endswith("problem(s)"), \
            "%s: not flagged (exit %d)" % (name, rc)
        names.append(name)
        checks += 1
    assert (old_v, new_v) == tuple(json.load(open(p)) for p in argv[1:]), "the test changed its inputs"
    print("version_diff test: OK (%d checks; %d changes, each flagged)" % (checks, len(names)))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except AssertionError as e:
        print("version_diff test: FAILED: %s" % e)
        sys.exit(1)
