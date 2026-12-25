#!/usr/bin/env python3
"""Plant one fault at a time in shrincs_verify and check which cases catch it.

Usage:  python3 -I ci/fault_check.py SIGN_VERIFY_VECTORS_JSON...
        python3 -I ci/fault_check.py --upstream DIR

verify() below is shrincs_verify written with the functions of impl/shrincs_indep.py,
except that it can run with one fault. Without a fault it must agree with the
expected result of every case. With each fault of FAULTS_V3_4, exactly one case must
give another result, the version 3.4 case made for it: so no earlier case of the
files given catches that fault. With each fault of FAULTS_BEFORE, which earlier cases
catch, at least one case that is not from version 3.4 must.

In the second form, DIR holds signatures_valid.csv and signatures_invalid.csv of the
SHRINCS negative-test-vectors branch at b53ebe2, as tools/reproduce_upstream_fp.py
--branch writes them, and no fault of the two lists may be caught by them. As a control,
a verifier that compares no root must be caught.

The faults come from the list that Bortlesboat posted on SHRINCS/shrincs-bip#144 on
2026-12-22, read from its text, with variants added here: on the other root, on 15 bytes
and on the last bytes of the root.

Exit status 0 if every check passes, 1 otherwise, 2 on a usage error.
"""
import csv
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "impl"))
import shrincs_indep as S       # noqa: E402

ZERO = bytes(16)

# fault -> (what the faulty verifier does, the version 3.4 case that catches it)
FAULTS_V3_4 = {
    "sf-zeros-refused": ("refuses a public key with sf_root = zeros(16)", "verify-ok-v3.4-sf-root-zeros-stateless"),
    "sl-zeros-refused": ("refuses a public key with sl_root = zeros(16)", "verify-ok-v3.4-sl-root-zeros-stateful"),
    "first8-sf": ("compares only the first 8 bytes of sf_root", "verify-bad-v3.4-sf-root-last-bit"),
    "first8-sl": ("compares only the first 8 bytes of sl_root", "verify-bad-v3.4-sl-root-last-bit"),
    "first15-sf": ("compares only the first 15 bytes of sf_root", "verify-bad-v3.4-sf-root-last-bit"),
    "first15-sl": ("compares only the first 15 bytes of sl_root", "verify-bad-v3.4-sl-root-last-bit"),
    "last8-sf": ("compares only the last 8 bytes of sf_root", "verify-bad-v3.4-sf-root-first-bit"),
    "last8-sl": ("compares only the last 8 bytes of sl_root", "verify-bad-v3.4-sl-root-first-bit"),
    "last15-sf": ("compares only the last 15 bytes of sf_root", "verify-bad-v3.4-sf-root-first-bit"),
    "last15-sl": ("compares only the last 15 bytes of sl_root", "verify-bad-v3.4-sl-root-first-bit"),
    "cstr-sf": ("compares sf_root as a C string", "verify-bad-v3.4-sf-root-zero-byte"),
    "cstr-sl": ("compares sl_root as a C string", "verify-bad-v3.4-sl-root-zero-byte"),
    "xor-sf": ("compares the XOR of the halves of sf_root", "verify-bad-v3.4-sf-root-xor-halves"),
    "xor-sl": ("compares the XOR of the halves of sl_root", "verify-bad-v3.4-sl-root-xor-halves"),
    "either-sf": ("accepts a stateful signature on either root", "verify-bad-v3.4-sf-root-in-sl-root"),
    "either-sl": ("accepts a stateless signature on either root", "verify-bad-v3.4-sl-root-in-sf-root"),
    "zero-sum": ("a wrong constant sum gives an all-zero root", "verify-bad-v3.4-zeros-wots-c-sum"),
    "zero-index": ("a leaf index out of range gives an all-zero root", "verify-bad-v3.4-zeros-index-range"),
    "zero-length": ("a wrong stateful length gives an all-zero root", "verify-bad-v3.4-zeros-length"),
    "zero-sl-length": ("a wrong stateless length gives an all-zero root", "verify-bad-v3.4-zeros-stateless-length"),
    "ind255-depth0": ("takes the indicator 255 with another length as a leaf, of no minimum length",
                      "verify-bad-v3.4-indicator-255-depth-0"),
}
FAULTS_BEFORE = {
    "index-unchecked": "no range check of the leaf index",
    "index-mod": "the leaf index reduced modulo 2**depth",
    "index-off-by-one": "the leaf index may be 2**depth",
    "index-deep": "at depths over 32, a leaf index above 1 is refused",
    "counter-byte": "the WOTS+C counter read as one byte",
    "counter-least": "only the least counter that reaches the constant sum is accepted",
    "key-long": "public keys longer than 48 bytes accepted",
    "ctx-mod256": "no limit on the context, its length byte taken modulo 256",
}


def equal(a, b, fault, mode, roots):
    if fault == "control":      # compares nothing
        return True
    if fault in ("first8-" + mode, "first15-" + mode):
        n = int(fault[5:-3])
        return a[:n] == b[:n]
    if fault in ("last8-" + mode, "last15-" + mode):
        n = int(fault[4:-3])
        return a[-n:] == b[-n:]
    if fault == "cstr-" + mode:
        return a.split(b"\x00")[0] == b.split(b"\x00")[0]
    if fault == "xor-" + mode:
        return all(a[i] ^ a[i + 8] == b[i] ^ b[i + 8] for i in range(8))
    if fault == "either-" + mode:
        return a in roots
    return a == b


def stateless_root(hs, message, body, prefix, pk_seed, sl_root):
    """The root recomputed from a stateless signature of the right length."""
    end = 16 + S.FORS_SIGNATURE_SIZE
    md, tree, leaf = S.slh_dsa_digest_message(body[:16], pk_seed, sl_root, prefix + message)
    node = S.fors_pubkey_from_sig(hs, body[16:end], md, 0, tree, leaf)
    size = S.SPHX_XMSS_SIGNATURE_SIZE
    for layer in range(S.SPHX_LAYER_COUNT):
        part = body[end + layer * size:end + (layer + 1) * size]
        node = S.xmss_pubkey_from_sig(hs, leaf, part, node, layer, tree)
        leaf, tree = tree % 2**S.SPHX_XMSS_HEIGHT, tree >> S.SPHX_XMSS_HEIGHT
    return node


def verify(message, signature, ctx, pk, fault=None):
    if len(ctx) > 255 and fault != "ctx-mod256":
        return False
    if len(pk) != 48 and not (fault == "key-long" and len(pk) > 48):
        return False
    if len(signature) == 0:
        return False
    pk_seed, sl_root, sf_root = pk[:16], pk[16:32], pk[32:48]
    roots = (sl_root, sf_root)
    if (fault, sf_root) == ("sf-zeros-refused", ZERO) or (fault, sl_root) == ("sl-zeros-refused", ZERO):
        return False
    prefix = b"\x00" + bytes([len(ctx) % 256]) + ctx
    hs = S._Hasher(pk_seed)
    height = signature[0]
    stateless_len = len(signature) == S.SHRINCS_SL_SIGNATURE_SIZE
    if height == S.FXMSS_HEIGHT and (stateless_len or fault != "ind255-depth0"):
        if not stateless_len:
            return fault == "zero-sl-length" and sl_root == ZERO
        root = stateless_root(hs, sf_root + message, signature[1:], prefix, pk_seed, sl_root)
        return equal(root, sl_root, fault, "sl", roots)

    def failed(name):           # a failed check: False, or the comparison with an all-zero root
        return fault == name and sf_root == ZERO

    depth = S.FXMSS_HEIGHT - height
    if len(signature) > S.SHRINCS_SF_SIGNATURE_SIZE_MAX or (
            len(signature) < S.SHRINCS_SF_SIGNATURE_SIZE_MIN and depth > 0):
        return failed("zero-length")
    width = S._leaf_index_width(depth)
    index = int.from_bytes(signature[17:17 + width], "big")
    if depth < S.FXMSS_INDEX_BITS and index >= 2**depth:
        if fault == "index-mod":
            index %= 2**depth
        elif not (fault == "index-unchecked" or fault == "index-off-by-one" and index == 2**depth):
            return failed("zero-index")
    if fault == "index-deep" and depth > 32 and index > 1:
        return False
    body = signature[17 + width:]
    if len(body) != 2 + S.WOTS_C_CHAINS_SIZE + 16 * depth:
        return failed("zero-length")
    digest = S.H_msg_sf(signature[1:17], pk_seed, sf_root, height, index, prefix + sl_root + message)
    if fault == "counter-byte":
        body = b"\x00" + body[1:]
    if fault == "counter-least":
        least = S.wots_c_grind(hs, digest, height, index)
        if isinstance(least, S.Err) or least[0] != int.from_bytes(body[:2], "big"):
            return False
    root = S.fxmss_pubkey_from_sig(hs, index, height, body, digest)
    if root is None:
        return failed("zero-sum")
    return equal(root, sf_root, fault, "sf", roots)


def cases(path):
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    msgs, ctxs = ([bytes.fromhex(x) for x in d[k]] for k in ("msgs", "ctxs"))
    for g in d["test_groups"]:
        pks = [bytes.fromhex(x) for x in g["pubkeys"]]
        for kind, field, expected in (("valid_tests", "expected", True), ("verify_pass_tests", "signature", True),
                                      ("verify_fail_tests", "signature", False)):
            for t in g.get(kind, []):
                yield (t["tc_name"], (msgs[t["msg_index"]], bytes.fromhex(t[field]), ctxs[t["ctx_index"]],
                                      pks[t["pubkey_index"]]), expected)


def upstream_cases(folder):
    for name, expected in (("signatures_valid.csv", True), ("signatures_invalid.csv", False)):
        with open(os.path.join(folder, name), encoding="utf-8", newline="") as fh:
            for i, r in enumerate(csv.DictReader(fh), 1):
                yield ("%s row %d" % (name, i), tuple(bytes.fromhex(r[k]) for k in ("message", "signature", "ctx", "pubkey")),
                       expected)


def main_upstream(folder):
    rows = list(upstream_cases(folder))
    problems = []
    for fault in (None, *FAULTS_V3_4, *FAULTS_BEFORE):
        got = [name for name, args, expected in rows if verify(*args, fault=fault) is not expected]
        if got:
            problems.append("%s: %s" % (fault or "without a fault", ", ".join(got[:5])))
    control = sum(verify(*args, fault="control") is not expected for _, args, expected in rows)
    print("control, no root compared: caught by %d cases" % control)
    if not control:
        problems.append("the control is not caught")
    for p in problems:
        print("  PROBLEM: " + p)
    n = len(FAULTS_V3_4) + len(FAULTS_BEFORE)
    print("%d upstream cases (%d valid): %s" % (len(rows), sum(r[2] for r in rows),
                                               "none of the %d faults is caught" % n if not problems
                                               else "%d problem(s)" % len(problems)))
    return 0 if rows and not problems else 1


def main(argv):
    if len(argv) == 3 and argv[1] == "--upstream":
        return main_upstream(argv[2])
    if len(argv) < 2 or any(a.startswith("-") for a in argv[1:]):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    rows = [c for path in argv[1:] for c in cases(path)]
    problems = []

    def caught(fault):
        return [name for name, args, expected in rows if verify(*args, fault=fault) is not expected]

    def report(ok, fault, text, got):
        print("  %-17s %-62s %s" % (fault, text, got[0] if len(got) == 1 else "%d cases" % len(got)))
        if not ok:
            problems.append("%s: caught by %s" % (fault, ", ".join(got[:5]) or "no case"))

    wrong = caught(None) + [name for name, args, expected in rows if S.shrincs_verify(*args) is not expected]
    if wrong:
        problems.append("without a fault: %s" % ", ".join(wrong[:5]))
    print("%d cases; without a fault, %d differ" % (len(rows), len(wrong)))
    print("faults that only their version 3.4 case catches:")
    for fault, (text, case) in FAULTS_V3_4.items():
        got = caught(fault)
        report(got == [case], fault, text, got)
    print("faults that earlier cases catch:")
    for fault, text in FAULTS_BEFORE.items():
        got = [name for name in caught(fault) if "-v3.4-" not in name]
        report(bool(got), fault, text, got)
    for p in problems:
        print("  PROBLEM: " + p)
    print("fault check: %s" % ("OK (%d faults)" % (len(FAULTS_V3_4) + len(FAULTS_BEFORE)) if not problems
                               else "%d problem(s)" % len(problems)))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
