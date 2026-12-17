"""
gen_vectors_v3.py -- the cases added in version 3 of the vectors.

Version 3 follows BIP-363 as changed on 2026-12-15 (SHRINCS/shrincs-bip#167,
bitcoin/bips#2407 @ 0e04c85): FXMSS_INDEX_BITS and BXMSS_MAX_DEPTH went from 64
to 32, so the leaf index of a stateful signature at a leaf deeper than 32 takes
4 bytes instead of up to 8, and the largest stateful signature is 4615 bytes.
Called by gen_vectors.py after the version 1 and 2 cases; every version 3 case
is appended after them in its section.

What is added:
  * the key U33 and the key generation error B33 (the first BXMSS depth above
    BXMSS_MAX_DEPTH);
  * leaf selection around depth 32 (UXMSS depth 32, 33 and 255; BXMSS depth 32);
  * stateful signatures at leaf depths 31, 32 and 33 (U255) and 33 (U33, both
    leaves at the bottom), plus the stateless fallback of U33;
  * the invalid signatures of gen_vectors_v2.stateful_cases on the leaves of
    depth 31 (the deepest leaf with an index range check) and 33;
  * signatures whose leaf index is written with the width of the 64-bit index
    used before BIP-363: a verifier that still follows that rule accepts them,
    which the generator checks.
"""
import contextlib

import shrincs_indep as S
import gen_vectors_v2 as V2

V3_KEYS = [("U33", 0, 33)]
V3_BAD_STRUCTS = [("B33", 1, 33)]
V3_LEAF_SELECT = [((0, 32), 31), ((0, 32), 32), ((0, 32), 33), ((0, 33), 32), ((0, 33), 33),
                  ((0, 255), 30), ((0, 255), 31), ((0, 255), 32), ((1, 32), 2**31)]
V3_SF_CTRS = [
    ("U255", [30, 31, 32]),                  # leaf depths 31, 32 and 33
    ("U33", [32, 33, 34]),                   # depth 33, index 1 and 0, then the fallback
]
V3_MSG_CYCLE = ["abc", "m1000", "empty", "m1", "m32", "abc"]
V3_CTX_CYCLE = ["btc", "empty", "c1", "c255", "empty", "c1"]
V3_FIXTURES = [  # base signatures of the stateful failure cases
    "sign-U255-ctr30",                       # leaf depth 31: the deepest leaf with a range check
    "sign-U33-ctr33",                        # leaf depth 33, index 0
]
LEGACY_BASES = ["sign-U255-ctr32", "sign-U33-ctr33", "sign-U64-ctr63", "sign-U255-ctr254"]
FAIL_PREFIX = "verify-bad-v3-"


@contextlib.contextmanager
def rule64():
    """shrincs_indep with the 64-bit FXMSS index used before BIP-363 (the
    version 2 constants): the leaf index width ceildiv(min(depth, 64), 8),
    BXMSS_MAX_DEPTH = 64 and SHRINCS_SF_SIGNATURE_SIZE_MAX = 4619. A model of
    a verifier that has not followed the change."""
    saved = S.FXMSS_INDEX_BITS, S.BXMSS_MAX_DEPTH, S.SHRINCS_SF_SIGNATURE_SIZE_MAX
    S.FXMSS_INDEX_BITS, S.BXMSS_MAX_DEPTH, S.SHRINCS_SF_SIGNATURE_SIZE_MAX = 64, 64, 1 + 16 + 8 + S.FXMSS_SIGNATURE_SIZE_MAX
    try:
        yield
    finally:
        S.FXMSS_INDEX_BITS, S.BXMSS_MAX_DEPTH, S.SHRINCS_SF_SIGNATURE_SIZE_MAX = saved


def legacy_width(depth):
    return S.ceildiv(min(depth, 64), 8)


def add_v3(V, keys, MSGS, CTXS, leaf_intermediates, sl_intermediates, tm):
    meta = V["meta"]
    meta["version"] = 3
    hx = V2.hx

    # ---------------- keygen ----------------
    for name, shape, depth in V3_KEYS:
        seed, st = V2.seed48(name), bytes([shape, depth])
        sk, pk = tm("keygen", S.shrincs_keygen, seed, st)
        keys[name] = (sk, pk, shape, depth)
        V["keygen"].append({"id": "keygen-" + name, "seed_label": "seed/" + name, "seed": hx(seed),
                            "sf_structure": hx(st), "seckey": hx(sk), "pubkey": hx(pk)})
    for name, shape, depth in V3_BAD_STRUCTS:
        seed, st = V2.seed48("bad/" + name), bytes([shape, depth])
        r = S.shrincs_keygen(seed, st)
        assert isinstance(r, S.Err)
        with rule64():
            # the 64-bit rule accepted this structure (BXMSS_MAX_DEPTH 64)
            assert S.structure_is_supported(shape, depth)
        V["keygen"].append({"id": "keygen-err-" + name, "seed_label": "seed/bad/" + name,
                            "seed": hx(seed), "sf_structure": hx(st), "result": {"error": r.name}})

    # ---------------- leaf selection ----------------
    for st, ctr in V3_LEAF_SELECT:
        r = S.shrincs_sf_leaf_select(bytes(st), ctr)
        V["leaf_select"].append({"sf_structure": hx(bytes(st)), "state_ctr": ctr,
                                 "result": None if r is None else list(r)})

    # ---------------- signatures ----------------
    sign_by_id = {c["id"]: c for c in V["sign"]}
    new_ok = []
    k = 0
    for name, ctrs in V3_SF_CTRS:
        sk, pk, shape, depth = keys[name]
        for ctr in ctrs:
            mname, cname = V3_MSG_CYCLE[k], V3_CTX_CYCLE[k]
            k += 1
            msg, ctx = MSGS[mname], CTXS[cname]
            pos = S.shrincs_sf_leaf_select(bytes([shape, depth]), ctr)
            sig = tm("sign-sf" if pos else "sign-sl", S.shrincs_sign, msg, ctx, sk, ctr, None)
            assert not isinstance(sig, S.Err)
            vid = "sign-%s-ctr%d" % (name, ctr)
            entry = {"id": vid, "kind": "stateful" if pos is not None else "stateless-fallback",
                     "key": "keygen-" + name, "seckey": hx(sk), "message": mname, "ctx": cname,
                     "state_ctr": ctr, "opt_rand": None, "leaf": None if pos is None else list(pos),
                     "signature_len": len(sig), "signature": hx(sig),
                     "intermediates": (leaf_intermediates(sk, msg, ctx, pos) if pos is not None
                                       else sl_intermediates(sk, msg, ctx, None))}
            V["sign"].append(entry)
            sign_by_id[vid] = entry
            new_ok.append((vid, pk, msg, ctx, sig))
    for vid, pk, msg, ctx, sig in new_ok:
        assert S.shrincs_verify(msg, sig, ctx, pk), vid
        V["verify"].append({"id": "verify-ok-" + vid[5:], "pubkey": hx(pk), "message": hx(msg), "ctx": hx(ctx),
                            "signature": hx(sig), "expected": True, "comment": "output of " + vid})

    # ---------------- invalid signatures ----------------
    def fixture(sid):
        c = sign_by_id[sid]
        return V2.Fixture(sid, bytes.fromhex(c["seckey"]), MSGS[c["message"]], CTXS[c["ctx"]], c["state_ctr"],
                          None if c["opt_rand"] is None else bytes.fromhex(c["opt_rand"]),
                          bytes.fromhex(c["signature"]))

    seen = {(c["pubkey"], c["message"], c["ctx"], c["signature"]) for c in V["verify"]}
    stage_count, skipped = {}, []

    def emit(base_id, cases):
        for name, sig, pk, msg, ctx, desc, allowed in cases:
            st = V2.reject_stage(msg, sig, ctx, pk)
            assert st in allowed, (base_id, name, st, allowed)
            assert S.shrincs_verify(msg, sig, ctx, pk) is False, (base_id, name)
            key = (hx(pk), hx(msg), hx(ctx), hx(sig))
            vid = FAIL_PREFIX + "%s-%s" % (base_id[len("sign-"):], name)
            if key in seen:
                skipped.append(vid)
                continue
            seen.add(key)
            stage_count[st] = stage_count.get(st, 0) + 1
            V["verify"].append({"id": vid, "pubkey": hx(pk), "message": hx(msg), "ctx": hx(ctx),
                                "signature": hx(sig), "expected": False,
                                "comment": "From %s: %s; rejected at %s: %s" % (base_id, desc, st, V2.STAGES[st])})

    for base_id in V3_FIXTURES:
        fx = fixture(base_id)
        assert fx.stateful
        emit(base_id, V2.stateful_cases(fx))

    # the leaf index written with the width of the 64-bit index used before BIP-363
    legacy_accepted = []
    for base_id in LEGACY_BASES:
        fx = fixture(base_id)
        A = V2.sf_anatomy(fx.sig)
        old_w = legacy_width(A["depth"])
        assert A["depth"] > 32 and old_w > A["w"] == 4
        sig = fx.sig[:17] + V2.be(A["li"], old_w) + fx.sig[17 + A["w"]:]
        with rule64():
            assert S.shrincs_verify(fx.msg, sig, fx.ctx, fx.pk), base_id
            assert not S.shrincs_verify(fx.msg, fx.sig, fx.ctx, fx.pk), base_id
        legacy_accepted.append(base_id)
        emit(base_id, [("index-width-64bit", sig, fx.pk, fx.msg, fx.ctx,
                        "leaf index %d written in %d bytes, the width ceildiv(min(%d, 64), 8) of the 64-bit FXMSS "
                        "index used before BIP-363, instead of %d bytes (stateful path; a verifier that still "
                        "follows the 64-bit rule accepts it)" % (A["li"], old_w, A["depth"], A["w"]),
                        {"sf-length", "sf-length-bounds"})])

    return {"summary": {"stage_count": dict(sorted(stage_count.items())), "skipped": skipped,
                        "legacy_accepted_by_64bit_rule": legacy_accepted}}
