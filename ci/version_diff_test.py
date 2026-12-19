#!/usr/bin/env python3
"""Test of tools/version_diff.py --appended: it must flag every change of version 3.3
beyond the cases it appends to version 3.

Usage:  python3 -I ci/version_diff_test.py V3_VECTORS_JSON V3_3_VECTORS_JSON

V3_VECTORS_JSON is impl/vectors.json of version 3 (git show bc36456:impl/vectors.json),
V3_3_VECTORS_JSON the one of version 3.3. The unchanged pair must pass, also through the
command line, and a usage error must exit 2. Each change below, made to a copy, must
fail: a byte of a version 3 case, a JSON type (true for 1, an integer for a float), the
order of the keys of a case, two cases swapped, a case of version 3 removed, a case
appended or left out or the appended cases reordered, a section removed, and meta
changed beyond its version or with its version of another type. The comparison with ==
misses the changes of type and of key order; the test checks that it does, so that it
tests the comparison of tools/version_diff.py and not only its list of cases.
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


def changes(v3, v33):
    """(name, the changed copy of version 3 or None, the changed copy of version 3.3, missed by ==)"""
    n_sign, n_verify = len(v3["sign"]), len(v3["verify"])

    def new(f):
        x = copy.deepcopy(v33)
        f(x)
        return x

    def old(f):
        x = copy.deepcopy(v3)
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

    def drop_v3(x):
        del x["sign"][n_sign - 1]

    def extra(x):
        x["keygen"].append(dict(x["keygen"][0], id="keygen-extra"))

    def drop_added(x):
        del x["verify"][-1]

    def reorder_added(x):
        x["sign"][n_sign], x["sign"][n_sign + 1] = x["sign"][n_sign + 1], x["sign"][n_sign]

    def drop_section(x):
        del x["primitives"]

    def meta_key(x):
        x["meta"]["note"] = "x"

    def meta_value(x):
        k = sorted(x["meta"]["messages"])[0]
        x["meta"]["messages"][k] = dict(x["meta"]["messages"][k], label="other")

    def setv(value):
        return lambda x: x["meta"].__setitem__("version", value)

    return [
        ("a byte of a version 3 signature", None, new(flip_hex), False),
        ("expected true written as 1", None, new(true_to_1), True),
        ("an integer state_ctr written as a float", None, new(int_to_float), True),
        ("the keys of a version 3 case in another order", None, new(key_order), True),
        ("two version 3 cases swapped", None, new(swap), False),
        ("a version 3 case removed", None, new(drop_v3), False),
        ("a case appended that is not listed", None, new(extra), False),
        ("a listed case left out", None, new(drop_added), False),
        ("the appended cases reordered", None, new(reorder_added), False),
        ("a section removed", None, new(drop_section), False),
        ("a key added to meta", None, new(meta_key), False),
        ("a message of meta changed", None, new(meta_value), False),
        ("meta.version of version 3.3 as the number 3.3", None, new(setv(3.3)), False),
        ("meta.version of version 3.3 as the integer 3", None, new(setv(3)), False),
        ("meta.version of version 3 as the number 3.0", old(setv(3.0)), None, True),
        ("meta.version of version 3 as true", old(setv(True)), None, False),
    ]


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    v3, v33 = (json.load(open(p)) for p in argv[1:])
    checks = 0
    rc, out = run(v3, v33)
    assert rc == 0 and out.rstrip("\n").endswith("version diff 3 -> 3.3: only appended, as specified"), out
    checks += 1
    with contextlib.redirect_stdout(io.StringIO()):
        assert V.main(["version_diff.py", "--appended", argv[1], argv[2]]) == 0, "the command line rejects the unchanged pair"
    checks += 1
    with contextlib.redirect_stderr(io.StringIO()):
        assert V.main(["version_diff.py", "--appended", argv[1]]) == 2, "a usage error does not exit 2"
    checks += 1
    names = []
    for name, o, n, missed_by_eq in changes(v3, v33):
        o = v3 if o is None else o
        n = v33 if n is None else n
        assert (o, n) != (v3, v33) or missed_by_eq, "%s: the change was not made" % name
        if missed_by_eq:
            # == sees no change; only a comparison of the JSON text does
            assert o == v3 and n == v33, "%s: == already tells the change" % name
        rc, out = run(o, n)
        assert rc == 1 and "PROBLEM:" in out and out.rstrip("\n").endswith("problem(s)"), \
            "%s: not flagged (exit %d)" % (name, rc)
        names.append(name)
        checks += 1
    assert (v3, v33) == tuple(json.load(open(p)) for p in argv[1:]), "the test changed its inputs"
    print("version_diff test: OK (%d checks; %d changes, each flagged)" % (checks, len(names)))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except AssertionError as e:
        print("version_diff test: FAILED: %s" % e)
        sys.exit(1)
