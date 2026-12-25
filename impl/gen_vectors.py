"""
gen_vectors.py -- deterministic SHRINCS test vectors from shrincs_indep.py.

Usage:  python3 -I gen_vectors.py [output.json] [--jobs N]   (default: vectors.json here, N = 2)

The version 1 cases are built first, by the code below; the cases added in
version 2 come from gen_vectors_v2.py, those added in version 3 from
gen_vectors_v3.py, those added in version 3.3 from gen_vectors_v3_3.py and
those added in version 3.4 from gen_vectors_v3_4.py, appended in that order
in every section. Version 3 follows the 32-bit FXMSS
index of BIP-363: the earlier cases that it changes are listed in
CHANGELOG.md and checked by tools/version_diff.py, which also checks that
versions 3.3 and 3.4 only append cases to the version before them.
The large BXMSS keys (depth 16 and 20) are computed in N worker processes;
the output does not depend on N.

Development only: --reuse-large old.json takes the B16/B20 keys and signatures
from an earlier output instead of recomputing them (about 8 minutes on two
cores). Never use it for a release build.

Every input is derived from fixed labels:
    seed48(label)  = SHA256(P + label + 0x00) || SHA256(P + label + 0x01)[:16]
    bytes_n(label) = first n bytes of SHA256(P + label + 0x00) || SHA256(P + label + 0x01) || ...
with P = b"SHRINCS-indep-vectors/v1/".  Labels are stored in the JSON next to
the bytes they produce, so a consumer can re-derive or simply use the hex.

All byte strings are lowercase hex.  Signatures that fail are encoded as
{"error": "<ErrorName>"}; leaf positions as [leaf_index, leaf_height].
"""
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import shrincs_indep as S      # noqa: E402
import gen_vectors_v2 as V2    # noqa: E402
import gen_vectors_v3 as V3    # noqa: E402
import gen_vectors_v3_3 as V33  # noqa: E402
import gen_vectors_v3_4 as V34  # noqa: E402

P = b"SHRINCS-indep-vectors/v1/"


def bytes_n(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(P + label.encode() + bytes([i])).digest()
        i += 1
    return out[:n]


def seed48(label):
    return bytes_n("seed/" + label, 48)


def hx(b):
    return b.hex()


def flip(b, i, bit=0):
    b = bytearray(b)
    b[i] ^= 1 << bit
    return bytes(b)


MSGS = {
    "empty": b"",
    "abc": b"abc",
    "m32": bytes_n("msg/m32", 32),
    "m1000": bytes_n("msg/m1000", 1000),
}
CTXS = {
    "empty": b"",
    "btc": b"bitcoin-tx",
    "c255": bytes_n("ctx/c255", 255),
}

KEY_STRUCTS = [
    ("U1", 0, 1), ("U2", 0, 2), ("U8", 0, 8), ("U9", 0, 9), ("U31", 0, 31), ("U255", 0, 255),
    ("B1", 1, 1), ("B2", 1, 2), ("B5", 1, 5), ("B8", 1, 8), ("B9", 1, 9), ("B10", 1, 10),
    ("B12", 1, 12),
]
BAD_STRUCTS = [("shape2", 2, 5), ("shape255", 255, 1), ("U0", 0, 0), ("B0", 1, 0),
               ("B65", 1, 65), ("B255", 1, 255)]

# state counters to sign with, per structure (out-of-range ones exercise the
# documented stateless fallback)
SF_CTRS = {
    "U1": [0, 1, 2], "U2": [0, 1, 2], "U8": [0, 7, 8], "U9": [0, 8, 9], "U31": [0, 15, 30, 31],
    "U255": [0, 7, 8, 128, 254, 255], "B1": [0, 1], "B2": [0, 3], "B5": [0, 17, 31, 32],
    "B8": [0, 200, 255], "B9": [0, 256, 511], "B10": [0, 1023], "B12": [0, 4095],
}

SL_CASES = [  # (key, msg, ctx, opt_rand label or None or "pk_seed")
    ("U31", "empty", "empty", None),
    ("U31", "m32", "empty", None),
    ("U31", "m32", "empty", "pk_seed"),
    ("U31", "m32", "empty", "rand/A"),
    ("B8", "abc", "btc", None),
    ("B8", "abc", "btc", "rand/B"),
    ("U255", "m1000", "c255", None),
]


def leaf_intermediates(sk, msg, ctx, pos):
    sk_prf, pk_seed, sl_root, sf_root = sk[16:32], sk[32:48], sk[48:64], sk[66:82]
    li, lh = pos
    bound = b"\x00" + bytes([len(ctx)]) + ctx + sl_root + msg
    R = S.PRF_msg_sf(sk_prf, pk_seed, lh, li, bound)
    dg = S.H_msg_sf(R, pk_seed, sf_root, lh, li, bound)
    ctr, idx = S.wots_c_grind(S._Hasher(pk_seed), dg, lh, li)
    return {"R": hx(R), "message_digest": hx(dg), "wots_c_counter": ctr, "wots_c_indexes": idx}


def sl_intermediates(sk, msg, ctx, opt_rand):
    sk_prf, pk_seed, sl_root, sf_root = sk[16:32], sk[32:48], sk[48:64], sk[66:82]
    m2 = b"\x00" + bytes([len(ctx)]) + ctx + sf_root + msg
    R = S.PRF_msg_sl(sk_prf, opt_rand if opt_rand is not None else pk_seed, m2)
    md, ti, li = S.slh_dsa_digest_message(R, pk_seed, sl_root, m2)
    return {"R": hx(R), "fors_digest": hx(md), "tree_index": ti, "leaf_index": li}


def parse_args(argv):
    out_path, nproc, reuse = os.path.join(HERE, "vectors.json"), 2, None
    i = 0
    pos = []
    while i < len(argv):
        if argv[i] == "--jobs":
            nproc = int(argv[i + 1])
            i += 2
        elif argv[i] == "--reuse-large":
            with open(argv[i + 1]) as f:
                reuse = json.load(f)
            i += 2
        else:
            pos.append(argv[i])
            i += 1
    if pos:
        out_path = pos[0]
    return out_path, nproc, reuse


def main():
    out_path, nproc, reuse = parse_args(sys.argv[1:])
    t0 = time.perf_counter()
    timing = {}

    def tm(key, fn, *a):
        t = time.perf_counter()
        r = fn(*a)
        timing.setdefault(key, []).append(round(time.perf_counter() - t, 4))
        return r

    V = {
        "meta": {
            "scheme": "SHRINCS",
            "spec": "BIP-363 (SHRINCS) version 0.2.0, bitcoin/bips#2407 @ 0e04c85 (32-bit FXMSS index)",
            "generator": "shrincs_indep.py (independent implementation from the spec text)",
            "derivation": ("seed48(label) = SHA256(P||label||00) || SHA256(P||label||01)[:16]; "
                           "bytes_n(label) = first n bytes of SHA256(P||label||00)||SHA256(P||label||01)||...; "
                           "P = 'SHRINCS-indep-vectors/v1/'; the stored label is the part after P"),
            "encoding": "hex for bytes; leaf position = [leaf_index, leaf_height]; errors as {'error': name}",
            "messages": {k: {"label": ("msg/" + k) if k in ("m32", "m1000") else None, "hex": hx(v)}
                         for k, v in MSGS.items()},
            "contexts": {k: {"label": "ctx/c255" if k == "c255" else None, "hex": hx(v)}
                         for k, v in CTXS.items()},
        },
        "keygen": [], "leaf_select": [], "sign": [], "verify": [], "primitives": [],
    }

    # ---------------- keygen ----------------
    keys = {}
    for name, shape, depth in KEY_STRUCTS:
        seed = seed48(name)
        st = bytes([shape, depth])
        sk, pk = tm("keygen", S.shrincs_keygen, seed, st)
        keys[name] = (sk, pk, shape, depth)
        V["keygen"].append({"id": "keygen-" + name, "seed_label": "seed/" + name, "seed": hx(seed),
                            "sf_structure": hx(st), "seckey": hx(sk), "pubkey": hx(pk)})
    for name, shape, depth in BAD_STRUCTS:
        seed = seed48("bad/" + name)
        st = bytes([shape, depth])
        r = S.shrincs_keygen(seed, st)
        assert isinstance(r, S.Err)
        V["keygen"].append({"id": "keygen-err-" + name, "seed_label": "seed/bad/" + name,
                            "seed": hx(seed), "sf_structure": hx(st), "result": {"error": r.name}})

    # ---------------- leaf selection ----------------
    for st, ctr in [((0, 1), 0), ((0, 1), 1), ((0, 1), 2), ((0, 255), 0), ((0, 255), 100),
                    ((0, 255), 254), ((0, 255), 255), ((0, 255), 256), ((0, 8), 8), ((0, 8), 9),
                    ((1, 1), 1), ((1, 1), 2), ((1, 10), 1023), ((1, 10), 1024),
                    ((1, 20), 2**20 - 1), ((1, 20), 2**20), ((1, 31), 2**31 - 1), ((1, 31), 2**31),
                    ((1, 32), 0), ((1, 32), 2**32 - 1), ((1, 5), None), ((0, 5), None)]:
        r = S.shrincs_sf_leaf_select(bytes(st), ctr)
        V["leaf_select"].append({"sf_structure": hx(bytes(st)), "state_ctr": ctr,
                                 "result": None if r is None else list(r)})

    # ---------------- stateful signing ----------------
    verify_pos = []      # (id, pk, msg, ctx, sig, structure-name)
    k = 0
    for name, (sk, pk, shape, depth) in keys.items():
        for ctr in SF_CTRS[name]:
            mname = list(MSGS)[k % len(MSGS)]
            cname = list(CTXS)[(k // 2) % len(CTXS)]
            k += 1
            msg, ctx = MSGS[mname], CTXS[cname]
            pos = S.shrincs_sf_leaf_select(bytes([shape, depth]), ctr)
            kind = "stateful" if pos is not None else "stateless-fallback"
            sig = tm("sign-" + ("sf" if pos else "sl"), S.shrincs_sign, msg, ctx, sk, ctr, None)
            assert not isinstance(sig, S.Err)
            vid = "sign-%s-ctr%d" % (name, ctr)
            entry = {"id": vid, "kind": kind, "key": "keygen-" + name, "seckey": hx(sk),
                     "message": mname, "ctx": cname, "state_ctr": ctr, "opt_rand": None,
                     "leaf": None if pos is None else list(pos),
                     "signature_len": len(sig), "signature": hx(sig)}
            if pos is not None:
                entry["intermediates"] = leaf_intermediates(sk, msg, ctx, pos)
            else:
                entry["intermediates"] = sl_intermediates(sk, msg, ctx, None)
            V["sign"].append(entry)
            verify_pos.append((vid, pk, msg, ctx, sig))

    # ---------------- stateless signing ----------------
    for i, (name, mname, cname, orl) in enumerate(SL_CASES):
        sk, pk, _, _ = keys[name]
        msg, ctx = MSGS[mname], CTXS[cname]
        if orl is None:
            opt = None
        elif orl == "pk_seed":
            opt = sk[32:48]
        else:
            opt = bytes_n(orl, 16)
        sig = tm("sign-sl", S.shrincs_sign, msg, ctx, sk, None, opt)
        vid = "sign-sl-%d-%s" % (i, "det" if orl is None else ("pkseed" if orl == "pk_seed" else "hedged"))
        V["sign"].append({"id": vid, "kind": "stateless", "key": "keygen-" + name, "seckey": hx(sk),
                          "message": mname, "ctx": cname, "state_ctr": None,
                          "opt_rand": None if opt is None else hx(opt),
                          "opt_rand_label": orl,
                          "leaf": None, "signature_len": len(sig), "signature": hx(sig),
                          "intermediates": sl_intermediates(sk, msg, ctx, opt)})
        verify_pos.append((vid, pk, msg, ctx, sig))

    # ---------------- signing errors ----------------
    sk, pk, _, _ = keys["U8"]
    long_ctx = bytes_n("ctx/c256", 256)
    for vid, kk, ctx, ctr in [("sign-err-ctx256-stateful", sk, long_ctx, 0),
                              ("sign-err-ctx256-stateless", sk, long_ctx, None)]:
        r = S.shrincs_sign(b"abc", ctx, kk, ctr, None)
        V["sign"].append({"id": vid, "seckey": hx(kk), "message": "abc", "ctx_hex": hx(ctx),
                          "state_ctr": ctr, "opt_rand": None, "result": {"error": r.name}})
    for bname, shape, depth in BAD_STRUCTS[:5]:
        bad = sk[:64] + bytes([shape, depth]) + sk[66:]
        for ctr in (0, None):
            r = S.shrincs_sign(b"abc", b"", bad, ctr, None)
            V["sign"].append({"id": "sign-err-%s-%s" % (bname, "sf" if ctr == 0 else "sl"),
                              "seckey": hx(bad), "message": "abc", "ctx": "empty", "state_ctr": ctr,
                              "opt_rand": None, "result": {"error": r.name}})
    bad = sk[:64] + b"\x02\x05" + sk[66:]
    r = S.shrincs_sign(b"abc", long_ctx, bad, 0, None)
    V["sign"].append({"id": "sign-err-precedence-ctx-before-structure", "seckey": hx(bad),
                      "message": "abc", "ctx_hex": hx(long_ctx), "state_ctr": 0, "opt_rand": None,
                      "result": {"error": r.name}})

    # ---------------- verify ----------------
    def add_verify(vid, pk, msg, ctx, sig, expected, comment):
        V["verify"].append({"id": vid, "pubkey": hx(pk), "message": hx(msg), "ctx": hx(ctx),
                            "signature": hx(sig), "expected": expected, "comment": comment})

    for vid, pk, msg, ctx, sig in verify_pos:
        add_verify("verify-ok-" + vid[5:], pk, msg, ctx, sig, True, "output of " + vid)

    # negatives from one stateful (UXMSS depth 9 leaf: 2-byte index) and one stateless sig
    sf = next(x for x in verify_pos if x[0] == "sign-U255-ctr8")      # leaf depth 9
    sl = next(x for x in verify_pos if x[0] == "sign-sl-1-det")
    _, pk, msg, ctx, sig = sf
    w = S._leaf_index_width(9)
    nb = 17 + w                       # start of WOTS+C signature
    muts = [
        ("sf-R-flip", flip(sig, 1), pk, msg, ctx, "bit flip in randomizer R"),
        ("sf-index-flip", flip(sig, 18), pk, msg, ctx, "leaf index changed (still in range)"),
        ("sf-index-out-of-range", sig[:17] + b"\x02\x00" + sig[19:], pk, msg, ctx,
         "leaf index 512 >= 2**9 for depth 9"),
        ("sf-counter-flip", flip(sig, nb + 1), pk, msg, ctx, "WOTS+C grinding counter changed"),
        ("sf-chain-flip", flip(sig, nb + 2 + 100), pk, msg, ctx, "bit flip in a WOTS+C chain value"),
        ("sf-auth-flip", flip(sig, len(sig) - 1), pk, msg, ctx, "bit flip in last auth path node"),
        ("sf-msg", sig, pk, msg + b"\x00", ctx, "message extended by one byte"),
        ("sf-ctx", sig, pk, msg, ctx + b"\x00", "context changed"),
        ("sf-pk-seed", sig, flip(pk, 0), msg, ctx, "pk_seed flipped"),
        ("sf-pk-slroot", sig, flip(pk, 16), msg, ctx, "sl_root flipped (stateful binds sl_root)"),
        ("sf-pk-sfroot", sig, flip(pk, 47), msg, ctx, "sf_root flipped"),
        ("sf-truncated", sig[:-1], pk, msg, ctx, "one byte short"),
        ("sf-extended", sig + b"\x00", pk, msg, ctx, "one byte long"),
        ("sf-minus-node", sig[:-16], pk, msg, ctx, "one auth node missing"),
        ("sf-indicator-depth10", bytes([sig[0] - 1]) + sig[1:], pk, msg, ctx,
         "indicator claims depth 10 (length mismatch)"),
        ("sf-indicator-depth8", bytes([sig[0] + 1]) + sig[1:], pk, msg, ctx,
         "indicator claims depth 8 (1-byte index, length mismatch)"),
        ("sf-indicator-stateless", b"\xff" + sig[1:], pk, msg, ctx, "indicator 255 on stateful body"),
        ("sf-empty", b"", pk, msg, ctx, "empty signature"),
        ("sf-pk47", sig, pk[:47], msg, ctx, "47-byte public key"),
        ("sf-pk49", sig, pk + b"\x00", msg, ctx, "49-byte public key"),
        ("sf-ctx256", sig, pk, msg, bytes(256), "context of 256 bytes"),
        ("sf-min-1", sig[:S.SHRINCS_SF_SIGNATURE_SIZE_MIN - 1], pk, msg, ctx,
         "length SHRINCS_SF_SIGNATURE_SIZE_MIN - 1"),
    ]
    _, pk2, msg2, ctx2, sig2 = sl
    muts += [
        ("sl-R-flip", flip(sig2, 1), pk2, msg2, ctx2, "bit flip in SLH-DSA randomizer"),
        ("sl-fors-flip", flip(sig2, 17 + 100), pk2, msg2, ctx2, "bit flip in FORS signature"),
        ("sl-ht-flip", flip(sig2, len(sig2) - 1), pk2, msg2, ctx2, "bit flip in last hypertree node"),
        ("sl-msg", sig2, pk2, flip(msg2, 31), ctx2, "message bit flip"),
        ("sl-ctx", sig2, pk2, msg2, b"\x00", "context changed (empty -> 00)"),
        ("sl-pk-sfroot", sig2, flip(pk2, 40), msg2, ctx2, "sf_root flipped (stateless binds sf_root)"),
        ("sl-pk-slroot", sig2, flip(pk2, 20), msg2, ctx2, "sl_root flipped"),
        ("sl-truncated", sig2[:-1], pk2, msg2, ctx2, "one byte short"),
        ("sl-extended", sig2 + b"\x00", pk2, msg2, ctx2, "one byte long"),
        ("sl-indicator-254", b"\xfe" + sig2[1:], pk2, msg2, ctx2, "indicator 254 on stateless body"),
        ("sl-indicator-0", b"\x00" + sig2[1:], pk2, msg2, ctx2, "indicator 0 on stateless body"),
    ]
    for name, sg, pk_, m_, c_, comment in muts:
        add_verify("verify-bad-" + name, pk_, m_, c_, sg, False, comment)

    # synthetic custom-shape positives (verifier is shape-agnostic)
    seed = seed48("synthetic")
    for i, (li, lh) in enumerate([(2**32 - 1, 255 - 33), (2**32 - 1, 255 - 64), (2**31 + 1, 255 - 70),
                                  (2**32 - 1, 0), (0, 0), (5, 255 - 3)]):
        depth = 255 - lh
        path = [bytes_n("synthetic/path/%d/%d" % (i, j), 16) for j in range(depth)]
        pk_, sg = S.synthetic_stateful(seed, 2, 7, li, lh, path, b"synthetic", b"ctx")
        add_verify("verify-ok-synthetic-%d" % i, pk_, b"synthetic", b"ctx", sg, True,
                   "custom-shape leaf [%d, %d] (shape byte 2, depth byte 7 in PRF ADRS); "
                   "auth path = bytes_n('synthetic/path/%d/j',16)" % (li, lh, i))
    li, lh = 2**10, 255 - 10
    path = [bytes_n("synthetic/badpath/%d" % j, 16) for j in range(10)]
    pk_, sg = S.synthetic_stateful(seed, 2, 7, li, lh, path, b"synthetic", b"ctx")
    add_verify("verify-bad-synthetic-index-range", pk_, b"synthetic", b"ctx", sg, False,
               "leaf index 2**10 at depth 10: cryptographically consistent but out of range")

    # ---------------- primitives (for debugging mismatches) ----------------
    msg_idx = [10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13] * 2
    packed = bytes((msg_idx[2 * i] << 4) | msg_idx[2 * i + 1] for i in range(16))
    V["primitives"].append({"fn": "wots_tw_message_to_indexes", "message": hx(packed),
                            "result": S.wots_tw_message_to_indexes(packed),
                            "comment": "spec worked example (checksum 260)"})
    for lbl in ("tw/0", "tw/1"):
        m = bytes_n(lbl, 16)
        V["primitives"].append({"fn": "wots_tw_message_to_indexes", "message": hx(m),
                                "result": S.wots_tw_message_to_indexes(m)})
    pk_seed, sk_seed = bytes_n("prim/pk_seed", 16), bytes_n("prim/sk_seed", 16)
    hs = S._Hasher(pk_seed)
    a = S.adrs(250, 1, S.SF_WOTS_C_HASH, 0, 3, 7)
    V["primitives"].append({"fn": "F", "pk_seed": hx(pk_seed), "adrs": hx(a),
                            "input": hx(sk_seed), "result": hx(hs.F(a, sk_seed))})
    a = S._wots_c_prf_adrs(250, 1, 1, 5, 3)
    V["primitives"].append({"fn": "PRF", "pk_seed": hx(pk_seed), "sk_seed": hx(sk_seed),
                            "adrs": hx(a), "result": hx(hs.PRF(sk_seed, a))})
    dg = bytes_n("prim/digest", 32)
    a = S.adrs(250, 1, S.SF_WOTS_C_GRIND)
    V["primitives"].append({"fn": "H_grind", "pk_seed": hx(pk_seed), "adrs": hx(a), "digest": hx(dg),
                            "counter": 513, "result": hx(hs.H_grind(a, dg, 513))})
    V["primitives"].append({"fn": "PRF_msg_sf", "sk_prf": hx(sk_seed), "pk_seed": hx(pk_seed),
                            "leaf_height": 250, "leaf_index": 1, "M": hx(b"abc"),
                            "result": hx(S.PRF_msg_sf(sk_seed, pk_seed, 250, 1, b"abc"))})
    V["primitives"].append({"fn": "PRF_msg_sl", "sk_prf": hx(sk_seed), "opt_rand": hx(pk_seed),
                            "M": hx(b"abc"), "result": hx(S.PRF_msg_sl(sk_seed, pk_seed, b"abc"))})
    V["primitives"].append({"fn": "H_msg_sf", "R": hx(sk_seed), "pk_seed": hx(pk_seed),
                            "sf_root": hx(dg[:16]), "leaf_height": 250, "leaf_index": 1,
                            "M": hx(b"abc"),
                            "result": hx(S.H_msg_sf(sk_seed, pk_seed, dg[:16], 250, 1, b"abc"))})
    V["primitives"].append({"fn": "H_msg_sl", "R": hx(sk_seed), "pk_seed": hx(pk_seed),
                            "sl_root": hx(dg[:16]), "M": hx(b"abc"),
                            "result": hx(S.H_msg_sl(sk_seed, pk_seed, dg[:16], b"abc"))})

    # ---------------- version 2 cases ----------------
    info = V2.add_v2(V, keys, MSGS, CTXS, leaf_intermediates, sl_intermediates, tm, nproc, reuse)

    # ---------------- version 3 cases ----------------
    info3 = V3.add_v3(V, keys, MSGS, CTXS, leaf_intermediates, sl_intermediates, tm)

    # ---------------- version 3.3 cases ----------------
    info33 = V33.add_v3_3(V, keys, MSGS, CTXS, leaf_intermediates, sl_intermediates, tm)

    # ---------------- version 3.4 cases ----------------
    info34 = V34.add_v3_4(V, tm)
    info["isolation"] = V2.isolate(V)

    # ---------------- self-check every vector ----------------
    for v in V["verify"]:
        args = (bytes.fromhex(v["message"]), bytes.fromhex(v["signature"]),
                bytes.fromhex(v["ctx"]), bytes.fromhex(v["pubkey"]))
        got = S.shrincs_verify(*args)
        assert got == v["expected"], v["id"]
        assert (V2.reject_stage(*args) == "ok") == v["expected"], v["id"]
    for v in V["keygen"]:
        if "seckey" in v and v["id"][len("keygen-"):] not in V["meta"]["large_keys"]:
            # (the large keys were checked against a recursive evaluation of sf_root)
            assert S.shrincs_seckey_matches_seed(bytes.fromhex(v["seckey"]))

    data = json.dumps(V, indent=1, sort_keys=True) + "\n"
    with open(out_path, "w") as f:
        f.write(data)
    counts = {k: len(v) for k, v in V.items() if isinstance(v, list)}
    print("wrote", out_path, "sha256", hashlib.sha256(data.encode()).hexdigest())
    print("counts", counts, "total", sum(counts.values()))
    for kk, v in sorted(timing.items()):
        print("  %-8s n=%-3d total=%.2fs max=%.3fs" % (kk, len(v), sum(v), max(v)))
    for kk, v in info["timings"].items():
        print("  %-52s %8.1fs" % (kk, v))
    print("rejection stages of the version 2 invalid cases:", dict(sorted(info["stage_count"].items())))
    print("cases isolating each stage (only that check rejects them):", info["isolation"])
    print("version 3 cases:", info3["summary"])
    print("version 3.3 cases:", info33["summary"])
    print("version 3.4 cases:", info34["summary"])
    if info["skipped"]:
        print("skipped as duplicates of earlier cases:", ", ".join(info["skipped"]))
    print("elapsed %.1fs" % (time.perf_counter() - t0))


if __name__ == "__main__":
    main()
