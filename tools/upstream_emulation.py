#!/usr/bin/env python3
"""Emulation of the upstream SHRINCS vectors, for the comparison in MUTATIONS.md.

Usage:
    python3 -I tools/upstream_emulation.py build OUT.json
    python3 -I tools/upstream_emulation.py IMPL.py SET.json [--fail-fast] [-q]

This emulation belongs to version 2 of the vectors: that branch still follows
the 64-bit FXMSS index used before BIP-363, so `build` runs under that rule
(gen_vectors_v3.rule64), and the second form needs an implementation of the
64-bit rule (impl/shrincs_indep.py at df802df, for example).

`build` writes, with impl/shrincs_indep.py under the 64-bit rule:
  * the rows of keygen.csv and signatures_valid.csv of the upstream
    negative-test-vectors branch at eec73d1 (the same inputs as the eec73d1
    part of tools/reproduce_upstream_fp.py --rule64, whose fingerprints match);
  * invalid signatures rebuilt by category on the same 9 base signatures, with
    the builders of impl/gen_vectors_v2.py. Bit positions and padding bytes
    differ from the upstream signatures_invalid.csv (since version 3.1,
    tools/reproduce_upstream_fp.py --rule64 reproduces that file itself).
The second form runs an implementation against such a file, with the command
line and exit statuses of tests.py (0 pass, 1 a check failed, 3 load error),
so that it can serve as `tools/mutate.py run --runner`.
"""
import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GENERIC = {"msg-flip", "slroot-flip", "sfroot-flip", "pk-empty", "R-flip", "body-last-flip", "trailing-00",
           "trailing-16", "sig-empty", "ctx-missing", "ctx-extra"}


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def build(out_path):
    U = load(os.path.join(HERE, "reproduce_upstream_fp.py"), "upstream_inputs")   # loads shrincs_indep first
    sys.path.insert(0, os.path.join(ROOT, "impl"))
    import shrincs_indep as S
    import gen_vectors_v2 as G
    assert S is U.S
    with U.V3.rule64():
        return _build(out_path, S, G, U)


def _build(out_path, S, G, U):
    out = {"keygen": [], "valid": [], "invalid": []}
    for seed, balanced, depth in U.KEYGEN:
        st = bytes([1 if balanced else 0, depth])
        d = hashlib.sha256(seed + b"1").digest() + hashlib.sha256(seed + b"2").digest()
        sk, pk = S.shrincs_keygen(d[:48], st)
        out["keygen"].append({"seed": d[:48].hex(), "st": st.hex(), "sk": sk.hex(), "pk": pk.hex()})
    for n, (_, _, sk, ctr, _) in enumerate(U.SIGN_EEC73D1):
        sig = S.shrincs_sign(b"hello", b"", sk, ctr, None)
        pk = S.shrincs_pubkey_from_seckey(sk)
        out["valid"].append({"sk": sk.hex(), "pk": pk.hex(), "ctr": ctr, "sig": sig.hex()})
        fx = G.Fixture("authors-%d" % n, sk, b"hello", b"", ctr, None, sig)
        cases = [c for c in G.generic_cases(fx, sig[1:17], "itself") if c[0] in GENERIC]
        if fx.stateful:
            depth = 255 - sig[0]
            idx = "index-out-of-range" if (depth < 64 and depth % 8 != 0) else "index-other"
            cases += [c for c in G.stateful_cases(fx) if c[0] in
                      ("indicator-xor2", "counter-plus1", "chains-over-incremented", "wots-c-constsum", idx)]
        else:
            cases += [c for c in G.stateless_cases(fx) if c[0] == "wots-tw-over-incremented"]
        for name, sg, p, m, c, _, _ in cases:
            assert not S.shrincs_verify(m, sg, c, p)
            out["invalid"].append({"name": "%d-%s" % (n, name), "pk": p.hex(), "msg": m.hex(), "ctx": c.hex(),
                                   "sig": sg.hex()})
    with open(out_path, "w") as f:
        json.dump(out, f, indent=0)
    print("wrote %s: %s" % (out_path, {k: len(v) for k, v in out.items()}))
    return 0


def run(impl, set_path):
    try:
        M = load(impl, "impl_under_test")
    except Exception as e:
        print("LOAD ERROR: %s: %s" % (type(e).__name__, e))
        return 3
    with open(set_path) as f:
        V = json.load(f)
    H = bytes.fromhex

    def call(fn, *a):
        try:
            return fn(*a)
        except Exception as e:
            return "raised %s" % type(e).__name__

    def fail(label):
        print("  FAIL  %s" % label)
        return 1
    for i, c in enumerate(V["keygen"]):
        if call(M.shrincs_keygen, H(c["seed"]), H(c["st"])) != (H(c["sk"]), H(c["pk"])):
            return fail("keygen %d" % i)
        if call(M.shrincs_pubkey_from_seckey, H(c["sk"])) != H(c["pk"]):
            return fail("keygen %d pubkey_from_seckey" % i)
    for i, c in enumerate(V["valid"]):
        if call(M.shrincs_pubkey_from_seckey, H(c["sk"])) != H(c["pk"]):
            return fail("valid %d pubkey_from_seckey" % i)
        if call(M.shrincs_sign, b"hello", b"", H(c["sk"]), c["ctr"], None) != H(c["sig"]):
            return fail("valid %d sign" % i)
        if call(M.shrincs_verify, b"hello", H(c["sig"]), b"", H(c["pk"])) is not True:
            return fail("valid %d verify" % i)
    for c in V["invalid"]:
        if call(M.shrincs_verify, H(c["msg"]), H(c["sig"]), H(c["ctx"]), H(c["pk"])) is not False:
            return fail("invalid %s" % c["name"])
    print("PASS: %d keygen, %d valid, %d invalid" % (len(V["keygen"]), len(V["valid"]), len(V["invalid"])))
    return 0


def main(argv):
    if len(argv) == 3 and argv[1] == "build":
        return build(argv[2])
    args = [a for a in argv[1:] if a not in ("--fail-fast", "-q")]
    if len(args) != 2:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    return run(*args)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
