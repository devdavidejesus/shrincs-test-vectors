"""
gen_vectors_v3_3.py -- the cases added in version 3.3 of the vectors.

Called by gen_vectors.py after the version 1, 2 and 3 cases; every version 3.3
case is appended after them in its section, and no earlier case changes
(tools/version_diff.py --appended checks this). Each case catches a fault of
an implementation that no earlier case of this repository catches, nor any
upstream vector except, for the last one, the verify-only vector of
SHRINCS/shrincs-bip#170; the generator checks the property that makes it do
so.

What is added:
  * stateful signatures on U255 at leaf depths 17, 24 and 25: 17 is the
    first depth with a 3-byte leaf index, 24 the last one, and 25 the first
    with 4 bytes. The valid signatures of the main set had 1, 2 and 4-byte
    indexes (depths up to 16, then from 31); the only valid 3-byte ones were
    in the large set, at depth 20;
  * sign-U3-ctr1-optrand: the signing case of sign-U3-ctr1 with opt_rand set.
    The stateful path ignores opt_rand (PRF_msg_sf takes no additional
    randomness, so stateful signing is deterministic), so the expected bytes
    are those of sign-U3-ctr1. A signer that mixes opt_rand into R signs two
    different digests with one WOTS+C key when a call is repeated;
  * the stateless fallback at the state counters 2**32 + 17 (B5) and
    2**64 - 1 (U3, the largest UInt64). state_ctr is a 64-bit unsigned
    integer: a signer that truncates it to 32 bits signs with leaf 17 of B5,
    already used by sign-B5-ctr17, and one that reads it as a signed 64-bit
    integer gets -1. The second case also has opt_rand: the fallback is a
    stateless signature, which uses it;
  * verify-ok-v3.3-B3-ctr5-next-counter: the signature of sign-B3-ctr5 with
    the next counter whose indexes also reach the constant sum, and the
    chains signed for those indexes. The verifier accepts every counter that
    reaches the constant sum, so this is a valid signature, although a
    signer must not make it (it must use the smallest counter); a verifier
    that requires the smallest counter rejects it. It is the combination of
    the two version 2 failure cases counter-next-valid and
    chains-for-next-counter of the same base.
"""
import shrincs_indep as S
import gen_vectors_v2 as V2

VERSION = "3.3"
PREFIX = "v3.3"                         # derivation labels and verification ids of this version

# leaf index width boundaries: (state counter on U255, leaf depth, index width)
V33_WIDTH_CTRS = [(16, 17, 3), (23, 24, 3), (24, 25, 4)]
V33_MSG_CYCLE = ["m1", "m32", "abc"]
V33_CTX_CYCLE = ["c1", "btc", "c255"]

OPT_RAND_TWIN = ("sign-U3-ctr1", PREFIX + "/rand/stateful")      # (deterministic case, opt_rand label)

# stateless fallback at counters of 2**32 and above: (key, counter, message, context,
# opt_rand label or None, the leaf that a signer truncating the counter to 32 bits would use)
V33_BIG_CTRS = [
    ("B5", 2**32 + 17, "abc", "btc", None, [17, 250]),
    ("U3", 2**64 - 1, "m1000", "btc", PREFIX + "/rand/fallback", None),
]

NEXT_COUNTER_BASE = "sign-B3-ctr5"


def add_v3_3(V, keys, MSGS, CTXS, leaf_intermediates, sl_intermediates, tm):
    meta = V["meta"]
    meta["version"] = VERSION
    hx = V2.hx
    sign_by_id = {c["id"]: c for c in V["sign"]}
    new_ok = []

    def add_sign(vid, name, mname, cname, ctr, orl, sig):
        sk, pk, shape, depth = keys[name]
        msg, ctx = MSGS[mname], CTXS[cname]
        opt = None if orl is None else V2.bytes_n(orl, 16)
        pos = S.shrincs_sf_leaf_select(bytes([shape, depth]), ctr)
        entry = {"id": vid, "kind": "stateful" if pos is not None else "stateless-fallback",
                 "key": "keygen-" + name, "seckey": hx(sk), "message": mname, "ctx": cname,
                 "state_ctr": ctr, "opt_rand": None if opt is None else hx(opt),
                 "leaf": None if pos is None else list(pos),
                 "signature_len": len(sig), "signature": hx(sig),
                 "intermediates": (leaf_intermediates(sk, msg, ctx, pos) if pos is not None
                                   else sl_intermediates(sk, msg, ctx, opt))}
        if orl is not None:
            entry["opt_rand_label"] = orl
        V["sign"].append(entry)
        sign_by_id[vid] = entry
        new_ok.append((vid, pk, msg, ctx, sig))
        return entry

    # ---------------- the leaf index width boundaries ----------------
    sk, pk, shape, depth = keys["U255"]
    for k, (ctr, leaf_depth, width) in enumerate(V33_WIDTH_CTRS):
        pos = S.shrincs_sf_leaf_select(bytes([shape, depth]), ctr)
        assert pos == (1, S.FXMSS_HEIGHT - leaf_depth) and S._leaf_index_width(leaf_depth) == width, ctr
        mname, cname = V33_MSG_CYCLE[k], V33_CTX_CYCLE[k]
        sig = tm("sign-sf", S.shrincs_sign, MSGS[mname], CTXS[cname], sk, ctr, None)
        assert not isinstance(sig, S.Err) and sig[0] == pos[1]
        assert len(sig) == 17 + width + 2 + S.WOTS_C_CHAINS_SIZE + 16 * leaf_depth
        add_sign("sign-U255-ctr%d" % ctr, "U255", mname, cname, ctr, None, sig)
    widths = sorted({S._leaf_index_width(S.FXMSS_HEIGHT - c["leaf"][1]) for c in V["sign"]
                     if c.get("kind") == "stateful" and c["key"][7:] not in meta["large_keys"]})
    assert widths == [1, 2, 3, 4], widths

    # ---------------- a stateful signing case with opt_rand ----------------
    base_id, orl = OPT_RAND_TWIN
    base = sign_by_id[base_id]
    name = base["key"][len("keygen-"):]
    sk = keys[name][0]
    assert base["kind"] == "stateful" and base["opt_rand"] is None
    opt = V2.bytes_n(orl, 16)
    sig = tm("sign-sf", S.shrincs_sign, MSGS[base["message"]], CTXS[base["ctx"]], sk, base["state_ctr"], opt)
    # the stateful path ignores opt_rand: the same bytes as the deterministic case
    assert sig == bytes.fromhex(base["signature"]), base_id
    # while the same request on the stateless path depends on it
    assert (S.shrincs_sign(MSGS[base["message"]], CTXS[base["ctx"]], sk, None, opt)
            != S.shrincs_sign(MSGS[base["message"]], CTXS[base["ctx"]], sk, None, None))
    add_sign(base_id + "-optrand", name, base["message"], base["ctx"], base["state_ctr"], orl, sig)

    # ---------------- the stateless fallback at counters of 2**32 and above ----------------
    for name, ctr, mname, cname, orl, leaf32 in V33_BIG_CTRS:
        sk, pk, shape, depth = keys[name]
        st = bytes([shape, depth])
        assert 2**32 <= ctr < 2**64 and S.shrincs_sf_leaf_select(st, ctr) is None
        # what a signer that truncates the counter to 32 bits would select
        trunc = S.shrincs_sf_leaf_select(st, ctr % 2**32)
        assert (None if trunc is None else list(trunc)) == leaf32, (name, ctr)
        if leaf32 is not None:
            assert any(c.get("leaf") == leaf32 and c["key"] == "keygen-" + name for c in V["sign"])
        opt = None if orl is None else V2.bytes_n(orl, 16)
        sig = tm("sign-sl", S.shrincs_sign, MSGS[mname], CTXS[cname], sk, ctr, opt)
        # the fallback is the stateless signature of the same request
        assert sig == S.shrincs_sign(MSGS[mname], CTXS[cname], sk, None, opt) and sig[0] == S.FXMSS_HEIGHT
        if opt is not None:
            assert sig != S.shrincs_sign(MSGS[mname], CTXS[cname], sk, ctr, None)
        add_sign("sign-%s-ctr%d" % (name, ctr), name, mname, cname, ctr, orl, sig)

    for vid, pk, msg, ctx, sig in new_ok:
        assert S.shrincs_verify(msg, sig, ctx, pk), vid
        V["verify"].append({"id": "verify-ok-" + vid[5:], "pubkey": hx(pk), "message": hx(msg), "ctx": hx(ctx),
                            "signature": hx(sig), "expected": True, "comment": "output of " + vid})

    # ---------------- a valid signature with a counter that is not the smallest ----------------
    c = sign_by_id[NEXT_COUNTER_BASE]
    fx = V2.Fixture(c["id"], bytes.fromhex(c["seckey"]), MSGS[c["message"]], CTXS[c["ctx"]], c["state_ctr"],
                    None, bytes.fromhex(c["signature"]))
    assert fx.stateful
    A = V2.sf_anatomy(fx.sig)
    lh, li, ctr = A["lh"], A["li"], A["ctr"]
    digest = S.H_msg_sf(A["R"], fx.pk_seed, fx.sf_root, lh, li, fx.bound())
    # the base signature carries the smallest counter, as a signer must
    assert S.wots_c_grind(fx.hs, digest, lh, li)[0] == ctr
    c2 = next(x for x in range(ctr + 1, 2**16) if S.wots_c_map_digest(fx.hs, digest, lh, li, x) is not None)
    idx2 = S.wots_c_map_digest(fx.hs, digest, lh, li, c2)
    sig = V2.sf_assemble(lh, A["R"], li, c2, V2.wots_c_values(fx.hs, fx.sk_seed, lh, li, fx.shape, fx.depth, idx2),
                         A["auth"])
    assert sig != fx.sig and len(sig) == len(fx.sig)
    assert S.shrincs_verify(fx.msg, sig, fx.ctx, fx.pk) is True
    assert V2.reject_stage(fx.msg, sig, fx.ctx, fx.pk) == "ok" and V2.lenient_verify(fx.msg, sig, fx.ctx, fx.pk)
    # a verifier that requires the smallest counter rejects it: a smaller one reaches the sum
    assert any(S.wots_c_map_digest(fx.hs, digest, lh, li, x) is not None for x in range(c2))
    vid = "verify-ok-%s-%s-next-counter" % (PREFIX, NEXT_COUNTER_BASE[len("sign-"):])
    V["verify"].append({"id": vid, "pubkey": hx(fx.pk), "message": hx(fx.msg), "ctx": hx(fx.ctx),
                        "signature": hx(sig), "expected": True,
                        "comment": "From %s: WOTS+C counter %d replaced by %d, the next counter whose indexes also "
                                   "sum to WOTS_C_CONSTANT_SUM, and the chains signed for those indexes (stateful "
                                   "path); accepted: the verifier accepts every counter that reaches the constant "
                                   "sum, not only the smallest one, which a signer must use" % (c["id"], ctr, c2)})

    return {"summary": {"signatures": [v[0] for v in new_ok], "verify_only": [vid],
                        "next_counter": [ctr, c2]}}
