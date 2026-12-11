#!/usr/bin/env python3
"""Run a SHRINCS implementation against the per-API test vectors.

Usage:
    python3 -I tests.py path/to/implementation.py [vectors_dir] [options]

Options:
    --large       run the large set (vectors/large: BXMSS depth 16 and 20)
                  instead of the main set
    --all         run the main set and then the large set
    -q            print only failing cases and the totals
    --fail-fast   stop at the first failing check (exit status 1)
    --verify-only run only the cheap checks: skip key generation and signing
                  (the verification of every signature, the failure cases and
                  the consistency checks of `intermediates` still run). Meant
                  for the large set, whose key generation and signing need the
                  whole BXMSS tree; the skipped checks are counted and reported
    --timing F    write the time taken by every case to the JSON file F
    --keys K,...  run only the key generation cases and sign_verify groups of
                  these keys: group names as in tg_id, case-sensitive (the
                  large set has B16 and B20, e.g. --large --keys B16). A name
                  that matches no case of the selected set is a usage error

vectors_dir defaults to the `vectors` directory next to this script; the
files of the four kinds below that exist in it are run (the large set has only
keygen_vectors.json and sign_verify_vectors.json). Exit status: 0 if every
check passed, 1 if one failed, 2 for a usage error, 3 if the implementation
could not be loaded.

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

Every case of the JSON files is run. A valid case of sign_verify_vectors.json
holds two checks (signing gives `expected`, and verifying it returns true), so
the files hold one check per case of the original vectors.json (see
vectors/test_vectors_summary.md for the numbers). Some extra consistency checks
run too (keys against `shrincs_pubkey_from_seckey`, `leaf` against
`shrincs_sf_leaf_select`, and `intermediates` against the signature bytes and
the message functions); they are reported apart and must also pass.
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


class StopRun(Exception):
    """Raised after the first failure when --fail-fast is given."""


def check(cond, msg):
    if not cond:
        raise CheckFailed(msg)


class Runner:
    def __init__(self, mod, quiet, fail_fast=False):
        self.mod = mod
        self.quiet = quiet
        self.fail_fast = fail_fast
        self.timing = []              # (file, label, seconds)
        self.verify_only = False
        self.keys = None
        self.skipped = 0
        self.current_file = None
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
        t0 = time.perf_counter()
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
                if not ok and self.fail_fast:
                    break
            if failures and self.fail_fast:
                break
        self.timing.append((stats["name"], label, round(time.perf_counter() - t0, 4)))
        if failures:
            print("  FAIL  %s" % label)
            for f in failures:
                print("        %s" % f)
            if self.fail_fast:
                raise StopRun()
        elif not self.quiet:
            print("  PASS  %s  (%s)" % (label, ", ".join(names)))

    def start_file(self, name, apis):
        name = getattr(self, "prefix", "") + name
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
        if R.keys is not None and c["tc_name"][len("keygen-"):] not in R.keys:
            continue
        seed, sf = hx(c["seed"]), hx(c["sf_structure"])
        sk, pk = hx(c["expected"][0]), hx(c["expected"][1])
        if R.verify_only:
            R.skipped += 1
            R.case(st, tc_label(c), [], [("pubkey_from_seckey", lambda: R.expect_value(
                "shrincs_pubkey_from_seckey", m.shrincs_pubkey_from_seckey, (sk,), pk))])
            continue
        R.case(st, tc_label(c),
               [("keygen", lambda: R.expect_value("shrincs_keygen", m.shrincs_keygen, (seed, sf), (sk, pk)))],
               [("pubkey_from_seckey", lambda: R.expect_value(
                   "shrincs_pubkey_from_seckey", m.shrincs_pubkey_from_seckey, (sk,), pk))])
    for c in data["error_tests"] if R.keys is None else []:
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
        if R.keys is not None and g["tg_id"] not in R.keys:
            continue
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
            signing = [] if R.verify_only else [
                ("sign", lambda: R.expect_value("shrincs_sign", m.shrincs_sign,
                                                (msg, ctx, sk, c["state_ctr"], opt_rand), sig))]
            R.skipped += R.verify_only
            R.case(st, tc_label(c), signing + [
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


FILES = ["keygen_vectors.json", "leaf_select_vectors.json", "sign_verify_vectors.json", "primitives_vectors.json"]


def run_dir(R, vectors_dir, tag):
    def load(name):
        with open(os.path.join(vectors_dir, name), "rb") as f:
            return json.loads(f.read())

    present = [n for n in FILES if os.path.exists(os.path.join(vectors_dir, n))]
    print("#### %s set: %s" % (tag, vectors_dir))
    print()
    R.prefix = "" if tag == "main" else tag + "/"
    keygen_data = load("keygen_vectors.json") if "keygen_vectors.json" in present else None
    if keygen_data is not None:
        test_keygen(R, keygen_data)
    if "leaf_select_vectors.json" in present:
        test_leaf_select(R, load("leaf_select_vectors.json"))
    if "sign_verify_vectors.json" in present:
        test_sign_verify(R, load("sign_verify_vectors.json"), keygen_data)
    if "primitives_vectors.json" in present:
        test_primitives(R, load("primitives_vectors.json"))


class UsageError(Exception):
    pass


def check_dirs(dirs, keys):
    """Usage checks before anything runs: the directories hold vector files,
    and every name given to --keys selects at least one case."""
    available = set()
    for d, _ in dirs:
        present = [n for n in FILES if os.path.exists(os.path.join(d, n))]
        if not present:
            raise UsageError("no vector files in %s" % d)
        if "sign_verify_vectors.json" in present and "keygen_vectors.json" not in present:
            raise UsageError("%s: sign_verify_vectors.json needs keygen_vectors.json next to it" % d)
        if keys is None:
            continue
        if "keygen_vectors.json" in present:
            with open(os.path.join(d, "keygen_vectors.json"), "rb") as f:
                available |= {c["tc_name"][len("keygen-"):] for c in json.loads(f.read())["valid_tests"]}
        if "sign_verify_vectors.json" in present:
            with open(os.path.join(d, "sign_verify_vectors.json"), "rb") as f:
                available |= {g["tg_id"] for g in json.loads(f.read())["test_groups"]}
    if keys is not None:
        unknown = sorted(keys - available)
        if unknown:
            raise UsageError("--keys: no case for %s; the selected set has the keys %s"
                             % (", ".join(unknown), ", ".join(sorted(available))))


def main(argv):
    flags = {"-q", "--large", "--all", "--fail-fast", "--verify-only"}
    args, timing_path, keys = [], None, None
    i = 1
    while i < len(argv):
        if argv[i] == "--timing" and i + 1 < len(argv):
            timing_path = argv[i + 1]
            i += 2
            continue
        if argv[i] == "--keys" and i + 1 < len(argv):
            keys = set(argv[i + 1].split(","))
            i += 2
            continue
        args.append(argv[i])
        i += 1
    opts = {a for a in args if a in flags}
    args = [a for a in args if a not in flags]
    if len(args) not in (1, 2) or any(a.startswith("-") for a in args) or {"--large", "--all"} <= opts:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")
    base = args[1] if len(args) == 2 else here
    if "--large" in opts:
        dirs = [(os.path.join(base, "large"), "large")]
    elif "--all" in opts:
        dirs = [(base, "main"), (os.path.join(base, "large"), "large")]
    else:
        dirs = [(base, "main")]
    try:
        check_dirs(dirs, keys)
    except UsageError as e:
        print("tests.py: %s" % e, file=sys.stderr)
        return 2
    try:
        mod = load_module(args[0])
    except Exception as e:         # syntax error, failing import-time check, ...
        print("LOAD ERROR: %s: %s" % (type(e).__name__, e))
        return 3
    R = Runner(mod, "-q" in opts, "--fail-fast" in opts)
    R.verify_only = "--verify-only" in opts
    R.keys = keys
    t0 = time.perf_counter()
    try:
        for d, tag in dirs:
            run_dir(R, d, tag)
    except StopRun:
        print("stopped at the first failure (--fail-fast)")
        return 1
    finally:
        if timing_path is not None:
            with open(timing_path, "w") as f:
                json.dump([{"file": a, "case": b, "seconds": c} for a, b, c in R.timing], f, indent=1)

    print("Summary")
    for name, c, x, status in R.files:
        print("  %-32s %3d/%-3d checks  %3d/%-3d extra  %s" % (name, c[0], c[1], x[0], x[1], status))
    ok = R.total[0] == R.total[1] and R.extra[0] == R.extra[1]
    if keys is not None:
        print("--keys: only the cases of %s were run" % ", ".join(sorted(keys)))
    if R.skipped:
        print("--verify-only: %d key generation and signing checks were not run" % R.skipped)
    print("TOTAL %d/%d checks, %d/%d extra checks, %.1fs: %s" % (
        R.total[0], R.total[1], R.extra[0], R.extra[1], time.perf_counter() - t0, "PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
