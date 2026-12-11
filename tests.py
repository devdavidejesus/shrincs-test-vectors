#!/usr/bin/env python3
"""Run a SHRINCS implementation against the per-API test vectors.

Usage:
    python3 -I tests.py path/to/implementation.py [vectors_dir] [-q]

vectors_dir defaults to the `vectors` directory next to this script. With -q
only failing cases and the totals are printed.

The implementation is loaded from the given file and must provide:

    shrincs_keygen(seed, sf_structure) -> (seckey, pubkey) | error
    shrincs_pubkey_from_seckey(seckey) -> pubkey
    shrincs_sf_leaf_select(sf_structure, state_ctr) -> (leaf_index, leaf_height) | None
    shrincs_sign(message, ctx, seckey, state_ctr, opt_rand) -> signature | error
    shrincs_verify(message, signature, ctx, pubkey) -> bool
    wots_tw_message_to_indexes(message) -> list of ints
    PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, M), PRF_msg_sl(sk_prf, opt_rand, M)
    H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, M), H_msg_sl(R, pk_seed, sl_root, M)
    and the tweakable hashes in either of two forms:
      - module functions F(pk_seed, ADRS, M_1), PRF(pk_seed, sk_seed, ADRS) and
        H_grind(pk_seed, ADRS, digest, counter), where ADRS is an object whose
        serialize() returns the 22-byte address (the form used by the spec's
        reference code); or
      - _Hasher(pk_seed) with methods F(adrs, m1), PRF(sk_seed, adrs) and
        H_grind(adrs, digest, counter), taking the 22 address bytes.

Byte strings are `bytes`. An error is a returned `Err` object, either one whose
`error` field holds an instance of the error type (the spec's `Err(error)`) or
one whose `name` attribute equals the error type, or a raised exception whose
class name is the error type.

Every case of the four JSON files is run. A valid case of
sign_verify_vectors.json holds two checks (signing gives `expected`, and
verifying it returns true), so the files hold 198 checks in all, one per case
of the original vectors.json. Some extra consistency checks run too (keys
against `shrincs_pubkey_from_seckey`, `leaf` against `shrincs_sf_leaf_select`,
and `intermediates` against the signature bytes and the message functions);
they are reported apart and must also pass.
"""

import importlib.util
import json
import os
import sys
import time

# Specification constants used to read signatures and digests
FXMSS_HEIGHT = 255
FXMSS_INDEX_BITS = 64
SF_WOTS_C_GRIND = 22                 # ADRS type of H_grind (ADRS Types)
WOTS_C_CONSTANT_SUM = 240
FORS_DIGEST_SIZE = 17
SPHX_DIGEST_TREE_INDEX_SIZE = 5
SPHX_DIGEST_LEAF_INDEX_SIZE = 2
SPHX_TREE_INDEX_BITS = 36
SPHX_XMSS_HEIGHT = 9


def load_module(path):
    spec = importlib.util.spec_from_file_location("shrincs_under_test", path)
    if spec is None or spec.loader is None:
        raise SystemExit("cannot load %s" % path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def hx(s):
    return bytes.fromhex(s)


def hx_or_none(s):
    return None if s is None else bytes.fromhex(s)


class CheckFailed(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise CheckFailed(msg)


class Runner:
    def __init__(self, mod, quiet):
        self.mod = mod
        self.quiet = quiet
        self.err_class = getattr(mod, "Err", None)
        self.total = [0, 0]           # counted checks: passed, run
        self.extra = [0, 0]           # extra consistency checks: passed, run
        self.files = []

    # --- results -------------------------------------------------------
    def error_name(self, result):
        if self.err_class is not None:
            if not isinstance(result, self.err_class):
                return None
            if hasattr(result, "error"):
                return type(result.error).__name__
            return getattr(result, "name", None)
        if isinstance(result, (bytes, bytearray, tuple, list, bool, type(None))):
            return None
        return getattr(result, "name", None)

    def call(self, fn, *args):
        """(result, raised exception or None)."""
        try:
            return fn(*args), None
        except Exception as e:      # an implementation may raise its errors
            return None, e

    def expect_value(self, what, fn, args, expected):
        r, e = self.call(fn, *args)
        check(e is None, "%s raised %s: %s" % (what, type(e).__name__, e))
        name = self.error_name(r)
        check(name is None, "%s returned the error %s" % (what, name))
        check(r == expected, "%s returned %s, expected %s" % (what, short(r), short(expected)))
        return r

    def expect_error(self, what, fn, args, err_type):
        r, e = self.call(fn, *args)
        if e is not None:
            check(type(e).__name__ == err_type, "%s raised %s, expected %s" % (what, type(e).__name__, err_type))
            return
        name = self.error_name(r)
        check(name == err_type, "%s returned %s, expected the error %s" % (what, name or short(r), err_type))

    def expect_bool(self, what, fn, args, expected):
        r, e = self.call(fn, *args)
        check(e is None, "%s raised %s: %s" % (what, type(e).__name__, e))
        check(r is expected, "%s returned %r, expected %r" % (what, r, expected))

    # --- one case --------------------------------------------------------
    def case(self, stats, label, counted, extra=()):
        """counted / extra: lists of (name, thunk). Every thunk runs; a case passes
        if all of them pass."""
        failures = []
        names = []
        for kind, items in (("counted", counted), ("extra", extra)):
            for name, thunk in items:
                names.append(name)
                try:
                    thunk()
                    ok = True
                except CheckFailed as e:
                    ok = False
                    failures.append("%s: %s" % (name, e))
                except Exception as e:  # a bug or crash in the implementation
                    ok = False
                    failures.append("%s: %s: %s" % (name, type(e).__name__, e))
                bucket = stats["counted"] if kind == "counted" else stats["extra"]
                bucket[1] += 1
                bucket[0] += ok
        if failures:
            print("  FAIL  %s" % label)
            for f in failures:
                print("        %s" % f)
        elif not self.quiet:
            print("  PASS  %s  (%s)" % (label, ", ".join(names)))

    def start_file(self, name, apis):
        print("== %s (%s)" % (name, apis))
        return {"name": name, "counted": [0, 0], "extra": [0, 0], "t0": time.perf_counter()}

    def end_file(self, stats):
        c, x = stats["counted"], stats["extra"]
        status = "PASS" if c[0] == c[1] and x[0] == x[1] else "FAIL"
        print("%s: %d/%d checks, %d/%d extra checks, %.1fs: %s" % (
            stats["name"], c[0], c[1], x[0], x[1], time.perf_counter() - stats["t0"], status))
        print()
        self.total[0] += c[0]
        self.total[1] += c[1]
        self.extra[0] += x[0]
        self.extra[1] += x[1]
        self.files.append((stats["name"], c, x, status))


def short(v):
    if isinstance(v, (bytes, bytearray)):
        s = bytes(v).hex().upper()
        return s if len(s) <= 40 else "%s...(%d bytes)" % (s[:32], len(v))
    r = repr(v)
    return r if len(r) <= 80 else r[:77] + "..."


def tc_label(c):
    return "tc %-3d %s" % (c["tc_id"], c.get("tc_name", "")) if "tc_name" in c else "tc %-3d" % c["tc_id"]


# --------------------------------------------------------------------------

def test_keygen(R, data):
    m = R.mod
    st = R.start_file("keygen_vectors.json", "shrincs_keygen")
    for c in data["valid_tests"]:
        seed, sf = hx(c["seed"]), hx(c["sf_structure"])
        sk, pk = hx(c["expected"][0]), hx(c["expected"][1])
        R.case(st, tc_label(c),
               [("keygen", lambda: R.expect_value("shrincs_keygen", m.shrincs_keygen, (seed, sf), (sk, pk)))],
               [("pubkey_from_seckey", lambda: R.expect_value(
                   "shrincs_pubkey_from_seckey", m.shrincs_pubkey_from_seckey, (sk,), pk))])
    for c in data["error_tests"]:
        seed, sf = hx(c["seed"]), hx(c["sf_structure"])
        R.case(st, tc_label(c),
               [("keygen error", lambda: R.expect_error("shrincs_keygen", m.shrincs_keygen, (seed, sf),
                                                        c["error"]["type"]))])
    R.end_file(st)


def test_leaf_select(R, data):
    m = R.mod
    st = R.start_file("leaf_select_vectors.json", "shrincs_sf_leaf_select")
    for g in data["test_groups"]:
        sf = hx(g["sf_structure"])
        for c in g["valid_tests"]:
            exp = None if c["expected"] is None else tuple(c["expected"])
            R.case(st, "%s  [%s, state_ctr %s]" % (tc_label(c), g["tg_id"], c["state_ctr"]),
                   [("leaf_select", lambda: R.expect_value(
                       "shrincs_sf_leaf_select", m.shrincs_sf_leaf_select, (sf, c["state_ctr"]), exp))])
    R.end_file(st)


class _RawAdrs:
    """A 22-byte address for implementations whose hashes take an ADRS object."""
    def __init__(self, b):
        self.b = b

    def serialize(self):
        return self.b


def prim_F(m, pk_seed, adrs, m1):
    if hasattr(m, "_Hasher"):
        return m._Hasher(pk_seed).F(adrs, m1)
    return m.F(pk_seed, _RawAdrs(adrs), m1)


def prim_PRF(m, pk_seed, sk_seed, adrs):
    if hasattr(m, "_Hasher"):
        return m._Hasher(pk_seed).PRF(sk_seed, adrs)
    return m.PRF(pk_seed, sk_seed, _RawAdrs(adrs))


def prim_H_grind(m, pk_seed, adrs, digest, counter):
    if hasattr(m, "_Hasher"):
        return m._Hasher(pk_seed).H_grind(adrs, digest, counter)
    return m.H_grind(pk_seed, _RawAdrs(adrs), digest, counter)


def test_primitives(R, data):
    m = R.mod
    st = R.start_file("primitives_vectors.json", ", ".join(g["tg_id"] for g in data["test_groups"]))

    def run_prim(fn, c):
        if fn == "wots_tw_message_to_indexes":
            return list(m.wots_tw_message_to_indexes(hx(c["message"])))
        if fn == "F":
            return prim_F(m, hx(c["pk_seed"]), hx(c["adrs"]), hx(c["input"]))
        if fn == "PRF":
            return prim_PRF(m, hx(c["pk_seed"]), hx(c["sk_seed"]), hx(c["adrs"]))
        if fn == "H_grind":
            return prim_H_grind(m, hx(c["pk_seed"]), hx(c["adrs"]), hx(c["digest"]), c["counter"])
        if fn == "PRF_msg_sf":
            return m.PRF_msg_sf(hx(c["sk_prf"]), hx(c["pk_seed"]), c["leaf_height"], c["leaf_index"], hx(c["M"]))
        if fn == "PRF_msg_sl":
            return m.PRF_msg_sl(hx(c["sk_prf"]), hx(c["opt_rand"]), hx(c["M"]))
        if fn == "H_msg_sf":
            return m.H_msg_sf(hx(c["R"]), hx(c["pk_seed"]), hx(c["sf_root"]), c["leaf_height"],
                              c["leaf_index"], hx(c["M"]))
        if fn == "H_msg_sl":
            return m.H_msg_sl(hx(c["R"]), hx(c["pk_seed"]), hx(c["sl_root"]), hx(c["M"]))
        raise CheckFailed("unknown function %s" % fn)

    for g in data["test_groups"]:
        fn = g["tg_id"]
        for c in g["valid_tests"]:
            exp = c["expected"] if isinstance(c["expected"], list) else hx(c["expected"])

            def thunk(fn=fn, c=c, exp=exp):
                got = run_prim(fn, c)
                check(got == exp, "%s returned %s, expected %s" % (fn, short(got), short(exp)))
            R.case(st, "%s  [%s]" % (tc_label(c), fn), [(fn, thunk)])
    R.end_file(st)


def ctx_prefix(ctx):
    return b"\x00" + bytes([len(ctx)]) + ctx


def nibbles(b, count):
    out = []
    for x in b:
        out += [x >> 4, x & 15]
    return out[:count]


def check_intermediates(m, sk, msg, ctx, opt_rand, sig, leaf, im):
    sk_prf, pk_seed, sl_root, sf_root = sk[16:32], sk[32:48], sk[48:64], sk[66:82]
    R = hx(im["R"])
    check(sig[1:17] == R, "R is not bytes 1..16 of the signature")
    if leaf is not None:
        li, lh = leaf
        depth = FXMSS_HEIGHT - lh
        w = (min(depth, FXMSS_INDEX_BITS) + 7) // 8
        check(sig[0] == lh, "indicator byte %d, leaf height %d" % (sig[0], lh))
        check(int.from_bytes(sig[17:17 + w], "big") == li, "leaf index in the signature")
        M = ctx_prefix(ctx) + sl_root + msg
        check(m.PRF_msg_sf(sk_prf, pk_seed, lh, li, M) == R, "R != PRF_msg_sf(...)")
        digest = m.H_msg_sf(R, pk_seed, sf_root, lh, li, M)
        check(digest == hx(im["message_digest"]), "message_digest != H_msg_sf(...)")
        counter = im["wots_c_counter"]
        check(int.from_bytes(sig[17 + w:19 + w], "big") == counter, "wots_c_counter is not in the signature")
        adrs = bytes([lh]) + li.to_bytes(8, "big") + bytes([SF_WOTS_C_GRIND]) + bytes(12)
        idx = nibbles(prim_H_grind(m, pk_seed, adrs, digest, counter), 32)
        check(idx == im["wots_c_indexes"], "wots_c_indexes != base_2b(H_grind(...))")
        check(sum(idx) == WOTS_C_CONSTANT_SUM, "wots_c_indexes do not sum to WOTS_C_CONSTANT_SUM")
    else:
        check(sig[0] == FXMSS_HEIGHT, "stateless indicator byte")
        M = ctx_prefix(ctx) + sf_root + msg
        check(m.PRF_msg_sl(sk_prf, opt_rand if opt_rand is not None else pk_seed, M) == R,
              "R != PRF_msg_sl(...)")
        dg = m.H_msg_sl(R, pk_seed, sl_root, M)
        a = FORS_DIGEST_SIZE
        b = a + SPHX_DIGEST_TREE_INDEX_SIZE
        e = b + SPHX_DIGEST_LEAF_INDEX_SIZE
        check(dg[:a] == hx(im["fors_digest"]), "fors_digest")
        check(int.from_bytes(dg[a:b], "big") % 2**SPHX_TREE_INDEX_BITS == im["tree_index"], "tree_index")
        check(int.from_bytes(dg[b:e], "big") % 2**SPHX_XMSS_HEIGHT == im["leaf_index"], "leaf_index")


def test_sign_verify(R, data, keygen_data):
    m = R.mod
    st = R.start_file("sign_verify_vectors.json", "shrincs_sign, shrincs_verify")
    msgs = [hx(x) for x in data["msgs"]]
    ctxs = [hx(x) for x in data["ctxs"]]
    keygen_keys = {c["tc_name"]: c["expected"] for c in keygen_data["valid_tests"]}
    for g in data["test_groups"]:
        pubkeys = [hx(x) for x in g["pubkeys"]]
        seckeys = [hx(x) for x in g.get("seckeys", [])]
        sf = hx(g["sf_structure"]) if "sf_structure" in g else None
        if seckeys:
            def setup():
                check(keygen_keys.get("keygen-" + g["tg_id"]) == [g["seckeys"][0], g["pubkeys"][0]],
                      "group key differs from keygen_vectors.json")
                check(seckeys[0][64:66] == sf, "sf_structure differs from the one in seckeys[0]")
                R.expect_value("shrincs_pubkey_from_seckey", m.shrincs_pubkey_from_seckey,
                               (seckeys[0],), pubkeys[0])
            R.case(st, "group %s setup" % g["tg_id"], [], [("group keys", setup)])

        for c in g.get("valid_tests", []):
            sk, pk = seckeys[c["seckey_index"]], pubkeys[c["pubkey_index"]]
            msg, ctx = msgs[c["msg_index"]], ctxs[c["ctx_index"]]
            opt_rand = hx_or_none(c["opt_rand"])
            sig = hx(c["expected"])
            leaf = None if c["leaf"] is None else tuple(c["leaf"])
            R.case(st, tc_label(c), [
                ("sign", lambda: R.expect_value("shrincs_sign", m.shrincs_sign,
                                                (msg, ctx, sk, c["state_ctr"], opt_rand), sig)),
                ("verify", lambda: R.expect_bool("shrincs_verify", m.shrincs_verify, (msg, sig, ctx, pk), True)),
            ], [
                ("leaf", lambda: R.expect_value("shrincs_sf_leaf_select", m.shrincs_sf_leaf_select,
                                                (sf, c["state_ctr"]), leaf)),
                ("intermediates", lambda: check_intermediates(m, sk, msg, ctx, opt_rand, sig, c["leaf"],
                                                              c["intermediates"])),
            ])
        for c in g.get("sign_error_tests", []):
            sk = seckeys[c["seckey_index"]]
            msg, ctx = msgs[c["msg_index"]], ctxs[c["ctx_index"]]
            opt_rand = hx_or_none(c["opt_rand"])
            R.case(st, tc_label(c), [
                ("sign error", lambda: R.expect_error("shrincs_sign", m.shrincs_sign,
                                                      (msg, ctx, sk, c["state_ctr"], opt_rand),
                                                      c["error"]["type"]))])
        for arr, expected in (("verify_pass_tests", True), ("verify_fail_tests", False)):
            for c in g.get(arr, []):
                pk = pubkeys[c["pubkey_index"]]
                msg, ctx = msgs[c["msg_index"]], ctxs[c["ctx_index"]]
                sig = hx(c["signature"])
                R.case(st, tc_label(c), [
                    ("verify " + ("pass" if expected else "fail"),
                     lambda: R.expect_bool("shrincs_verify", m.shrincs_verify, (msg, sig, ctx, pk), expected))])
    R.end_file(st)


def main(argv):
    args = [a for a in argv[1:] if a != "-q"]
    quiet = "-q" in argv[1:]
    if len(args) not in (1, 2):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    vectors_dir = args[1] if len(args) == 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")
    mod = load_module(args[0])
    R = Runner(mod, quiet)

    def load(name):
        with open(os.path.join(vectors_dir, name), "rb") as f:
            return json.loads(f.read())

    keygen_data = load("keygen_vectors.json")
    t0 = time.perf_counter()
    test_keygen(R, keygen_data)
    test_leaf_select(R, load("leaf_select_vectors.json"))
    test_sign_verify(R, load("sign_verify_vectors.json"), keygen_data)
    test_primitives(R, load("primitives_vectors.json"))

    print("Summary")
    for name, c, x, status in R.files:
        print("  %-26s %3d/%-3d checks  %2d/%-2d extra  %s" % (name, c[0], c[1], x[0], x[1], status))
    ok = R.total[0] == R.total[1] and R.extra[0] == R.extra[1]
    print("TOTAL %d/%d checks, %d/%d extra checks, %.1fs: %s" % (
        R.total[0], R.total[1], R.extra[0], R.extra[1], time.perf_counter() - t0, "PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
