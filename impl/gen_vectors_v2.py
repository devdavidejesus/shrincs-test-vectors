"""
gen_vectors_v2.py -- the cases added in version 2 of the vectors.

Called by gen_vectors.py after the version 1 cases have been built; the
version 1 cases are not touched, and every version 2 case is appended after
them in its section, so the version 1 arrays are an exact prefix of the
version 2 arrays.

What is added (see the README and vectors/test_vectors_summary.md):
  * keys U3, B3 and U64, and the "large" keys B16 and B20 (real BXMSS trees of
    depth 16 and 20, keygen and stateful signatures at the first, a middle and
    the last leaf);
  * more stateful signatures (every leaf of U3 and B3, leaf depths 63/64/65);
    (version 3 changed the index width of the leaves deeper than 32 and moved
    the boundary cases from 64 to 32, see CHANGELOG.md)
  * 28 stateless signatures over every combination of message length
    (0, 1, 32, 1000 bytes) and context length (0, 1, 255 bytes), with opt_rand
    None, equal to pk_seed, and fixed random bytes, on 12 key structures;
  * invalid signatures in every category of the SHRINCS authors' negative
    vector generator, built with this implementation on several keys and
    structures, plus constructions where the rejection must come from the
    final root comparison (see the comments of each builder below);
  * every invalid case is traced through the verification steps by
    `reject_stage`, and the stage is written in its comment.
"""
import hashlib
import itertools
import time
from concurrent.futures import ProcessPoolExecutor

import shrincs_indep as S

P = b"SHRINCS-indep-vectors/v1/"        # same derivation prefix as version 1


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


def be(x, n):
    return x.to_bytes(n, "big")


def ctx_prefix(ctx):
    return b"\x00" + bytes([len(ctx)]) + ctx


# ---------------------------------------------------------------------------
# Inputs added in version 2
# ---------------------------------------------------------------------------

NEW_MSGS = {"m1": bytes_n("msg/m1", 1)}
NEW_CTXS = {"c1": bytes_n("ctx/c1", 1), "other": b"other-context"}

V2_KEYS = [("U3", 0, 3), ("B3", 1, 3), ("U64", 0, 64)]
LARGE_KEYS = [("B16", 1, 16), ("B20", 1, 20)]

# stateful signatures added in version 2 (counters past the last leaf fall back
# to stateless signing, as in version 1)
V2_SF_CTRS = [
    ("U3", [0, 1, 2, 3, 4]),                 # every leaf of a UXMSS tree + fallback
    ("B3", [0, 1, 2, 3, 4, 5, 6, 7, 8]),     # every leaf of a BXMSS tree + fallback
    ("U64", [0, 62, 63, 64, 65]),            # leaf depths 1, 63, 64 (index 1 and 0), fallback
    ("U255", [62, 63, 64]),                  # leaf depths 63, 64, 65
]
LARGE_CTRS = [
    ("B16", [0, 2**15, 2**16 - 1, 2**16]),
    ("B20", [0, 2**19, 2**20 - 1, 2**20]),
]
V2_MSG_CYCLE = ["empty", "m1", "m32", "m1000", "abc"]
V2_CTX_CYCLE = ["empty", "c1", "c255", "btc"]

# stateless signatures: every (message, context) pair, one key structure each,
# deterministic and hedged; four deterministic ones also get an opt_rand ==
# pk_seed twin
SL_MSGS = ["empty", "m1", "m32", "m1000"]
SL_CTXS = ["empty", "c1", "c255"]
SL_KEYS = ["U1", "U9", "B1", "B2", "B10", "U255", "B12", "U3", "B3", "U64", "U8", "B9"]
SL_PKSEED_TWINS = [0, 5, 7, 11]

V2_BAD_STRUCTS = [("shape3-d0", 3, 0), ("shape128", 128, 8), ("B66", 1, 66)]

# ---------------------------------------------------------------------------
# Rejection stages (the order of the checks in shrincs_verify)
# ---------------------------------------------------------------------------

STAGES = {
    "ctx-length": "the context is longer than 255 bytes",
    "pubkey-length": "the public key is not 48 bytes long",
    "empty-signature": "the signature is empty",
    "sl-length": "a stateless signature must be SHRINCS_SL_SIGNATURE_SIZE bytes long",
    "sl-root": "the root recomputed by slh_dsa_verify differs from sl_root",
    "sf-length-bounds": "the length is outside SHRINCS_SF_SIGNATURE_SIZE_MIN..SHRINCS_SF_SIGNATURE_SIZE_MAX",
    "sf-index-range": "the leaf index is not below 2**leaf_depth",
    "sf-length": "the FXMSS part does not have the length implied by the indicator byte",
    "wots-c-sum": "the WOTS+C counter does not give indexes summing to WOTS_C_CONSTANT_SUM",
    "sf-root": "the root recomputed by fxmss_pubkey_from_sig differs from sf_root",
}


def reject_stage(msg, sig, ctx, pk):
    """Run the checks of shrincs_verify in order and name the first one that
    fails ('ok' if none does). Written against the spec's shrincs_verify; the
    caller also checks that S.shrincs_verify agrees."""
    if len(ctx) > 255:
        return "ctx-length"
    if len(pk) != 48:
        return "pubkey-length"
    if len(sig) == 0:
        return "empty-signature"
    pk_seed, sl_root, sf_root = pk[:16], pk[16:32], pk[32:48]
    ind = sig[0]
    if ind == S.FXMSS_HEIGHT:
        if len(sig) - 1 != S.SPHX_SIGNATURE_SIZE:
            return "sl-length"
        ok = S.slh_dsa_verify(sf_root + msg, sig[1:], ctx, pk_seed, sl_root)
        return "ok" if ok else "sl-root"
    if not (S.SHRINCS_SF_SIGNATURE_SIZE_MIN <= len(sig) <= S.SHRINCS_SF_SIGNATURE_SIZE_MAX):
        return "sf-length-bounds"
    lh = ind
    depth = S.FXMSS_HEIGHT - lh
    w = S._leaf_index_width(depth)
    li = int.from_bytes(sig[17:17 + w], "big")
    if depth < S.FXMSS_INDEX_BITS and li >= 2**depth:
        return "sf-index-range"
    fsig = sig[17 + w:]
    if len(fsig) != 2 + S.WOTS_C_CHAINS_SIZE + 16 * depth:
        return "sf-length"
    bound = ctx_prefix(ctx) + sl_root + msg
    digest = S.H_msg_sf(sig[1:17], pk_seed, sf_root, lh, li, bound)
    hs = S._Hasher(pk_seed)
    if S.wots_c_pubkey_from_sig(hs, fsig[:2 + S.WOTS_C_CHAINS_SIZE], digest, lh, li) is None:
        return "wots-c-sum"
    root = S.fxmss_pubkey_from_sig(hs, li, lh, fsig, digest)
    return "ok" if root == sf_root else "sf-root"


# Stages no input can isolate: without the empty-signature check the verifier
# would read signature[0] of an empty string (an error, not an acceptance), and
# the length bounds are implied by the exact length check that follows them
# (checked by bounds_implied_by_exact_length below).
NOT_ISOLABLE = {
    "empty-signature": "without it, reading the indicator byte of an empty signature fails; it cannot turn into an acceptance",
    "sf-length-bounds": "every length that passes the exact length check (sf-length) of its indicator is within the bounds, so no signature fails only this check",
}
LENIENT = {
    "ctx-length": "the context length check removed and the length byte written as len(ctx) mod 256",
    "pubkey-length": "the public key length check removed (pk_seed, sl_root and sf_root read from bytes 0..47)",
    "sl-length": "the stateless length check removed and the signature read up to SPHX_SIGNATURE_SIZE bytes",
    "sf-index-range": "the leaf index range check removed",
    "sf-length": "the exact length check removed and the FXMSS part read up to its expected length",
    "wots-c-sum": "the constant-sum check removed (the indexes of the carried counter used as they are)",
    "sf-root": "the final comparison with sf_root removed",
    "sl-root": "the final comparison with sl_root removed",
}


def bounds_implied_by_exact_length():
    for ind in range(S.FXMSS_HEIGHT):
        depth = S.FXMSS_HEIGHT - ind
        n = 17 + S._leaf_index_width(depth) + 2 + S.WOTS_C_CHAINS_SIZE + 16 * depth
        if not S.SHRINCS_SF_SIGNATURE_SIZE_MIN <= n <= S.SHRINCS_SF_SIGNATURE_SIZE_MAX:
            return False
    return True


def lenient_verify(msg, sig, ctx, pk, skip=None):
    """shrincs_verify with the check named `skip` removed, in the most natural
    lenient form (see LENIENT). With skip=None it must agree with
    shrincs_verify. Used to prove that a case is rejected by one check only."""
    if len(ctx) > 255 and skip != "ctx-length":
        return False
    if len(pk) != 48 and (skip != "pubkey-length" or len(pk) < 48):
        return False
    if len(sig) == 0:
        return False
    pk_seed, sl_root, sf_root = pk[:16], pk[16:32], pk[32:48]
    pre = b"\x00" + bytes([len(ctx) & 0xFF]) + ctx
    hs = S._Hasher(pk_seed)
    ind = sig[0]
    if ind == S.FXMSS_HEIGHT:
        body = sig[1:]
        if skip == "sl-length":
            body = body[:S.SPHX_SIGNATURE_SIZE]
        if len(body) != S.SPHX_SIGNATURE_SIZE:
            return False
        R = body[:16]
        fsig = body[16:16 + S.FORS_SIGNATURE_SIZE]
        ht = body[16 + S.FORS_SIGNATURE_SIZE:]
        md, ti, li = S.slh_dsa_digest_message(R, pk_seed, sl_root, pre + sf_root + msg)
        node = S.fors_pubkey_from_sig(hs, fsig, md, 0, ti, li)
        for L in range(S.SPHX_LAYER_COUNT):
            part = ht[L * S.SPHX_XMSS_SIGNATURE_SIZE:(L + 1) * S.SPHX_XMSS_SIGNATURE_SIZE]
            node = S.xmss_pubkey_from_sig(hs, li, part, node, L, ti)
            li, ti = ti & (2**S.SPHX_XMSS_HEIGHT - 1), ti >> S.SPHX_XMSS_HEIGHT
        return skip == "sl-root" or node == sl_root
    if skip != "sf-length-bounds" and not (
            S.SHRINCS_SF_SIGNATURE_SIZE_MIN <= len(sig) <= S.SHRINCS_SF_SIGNATURE_SIZE_MAX):
        return False
    lh = ind
    depth = S.FXMSS_HEIGHT - lh
    w = S._leaf_index_width(depth)
    if len(sig) < 17 + w:
        return False
    li = int.from_bytes(sig[17:17 + w], "big")
    if skip != "sf-index-range" and depth < S.FXMSS_INDEX_BITS and li >= 2**depth:
        return False
    fsig = sig[17 + w:]
    want = 2 + S.WOTS_C_CHAINS_SIZE + 16 * depth
    if skip == "sf-length":
        fsig = fsig[:want]
    if len(fsig) != want:
        return False
    digest = S.H_msg_sf(sig[1:17], pk_seed, sf_root, lh, li, pre + sl_root + msg)
    ctr = int.from_bytes(fsig[:2], "big")
    idx = S.base_2b(hs.H_grind(S.adrs(lh, li, S.SF_WOTS_C_GRIND), digest, ctr),
                    S.WOTS_C_CHAIN_BITS, S.WOTS_C_CHAIN_COUNT)
    if skip != "wots-c-sum" and sum(idx) != S.WOTS_C_CONSTANT_SUM:
        return False
    tips = b"".join(hs.chain(fsig[2 + 16 * i:18 + 16 * i], idx[i], 15, S._ADRS18.pack(lh, li, S.SF_WOTS_C_HASH, 0, i))
                    for i in range(S.WOTS_C_CHAIN_COUNT))
    node = hs.T_sf(S.adrs(lh, li, S.SF_WOTS_C_PK), tips)
    path = [fsig[2 + S.WOTS_C_CHAINS_SIZE + 16 * k:2 + S.WOTS_C_CHAINS_SIZE + 16 * k + 16] for k in range(depth)]
    root = S._climb(hs, node, li, path, lambda lvl, pi: S.adrs(lh + lvl + 1, pi, S.SF_FXMSS_TREE))
    return skip == "sf-root" or root == sf_root


# ---------------------------------------------------------------------------
# Large keys: run in worker processes (results are collected in a fixed order,
# so the output does not depend on scheduling)
# ---------------------------------------------------------------------------

def _job(kind, *a):
    t = time.perf_counter()
    if kind == "keygen":
        r = S.shrincs_keygen(*a)
    elif kind == "generic_root":
        seed, shape, depth = a
        hs = S._Hasher(seed[32:48])
        r = S.fxmss_node_generic(hs, seed[:16], S.FXMSS_HEIGHT, 0, shape, depth)
    elif kind == "sign":
        r = S.shrincs_sign(*a)
    else:
        raise ValueError(kind)
    return r, time.perf_counter() - t


def run_jobs(jobs, nproc):
    if nproc <= 1:
        return [_job(*j) for j in jobs]
    with ProcessPoolExecutor(max_workers=nproc) as ex:
        futs = [ex.submit(_job, *j) for j in jobs]
        return [f.result() for f in futs]


# ---------------------------------------------------------------------------
# Signature anatomy helpers
# ---------------------------------------------------------------------------

def sf_anatomy(sig):
    lh = sig[0]
    depth = S.FXMSS_HEIGHT - lh
    w = S._leaf_index_width(depth)
    off = 17 + w
    return {"lh": lh, "depth": depth, "w": w, "R": sig[1:17],
            "li": int.from_bytes(sig[17:off], "big"), "off": off,
            "ctr": int.from_bytes(sig[off:off + 2], "big"),
            "chains": sig[off + 2:off + 2 + S.WOTS_C_CHAINS_SIZE],
            "auth": sig[off + 2 + S.WOTS_C_CHAINS_SIZE:]}


def sf_assemble(lh, R, li, ctr, chains, auth):
    w = S._leaf_index_width(S.FXMSS_HEIGHT - lh)
    return bytes([lh]) + R + be(li, w) + be(ctr, 2) + chains + auth


def wots_c_values(hs, sk_seed, lh, li, shape, depth, positions):
    """Chain values of the WOTS+C key at (lh, li) at the given chain positions."""
    out = []
    for i, p in enumerate(positions):
        sk = hs.PRF(sk_seed, S._wots_c_prf_adrs(lh, li, shape, depth, i))
        out.append(hs.chain(sk, 0, p, S._ADRS18.pack(lh, li, S.SF_WOTS_C_HASH, 0, i)))
    return b"".join(out)


def wots_tw_values(hs, sk_seed, layer, tree, kp, positions):
    return b"".join(hs.chain(sk, 0, positions[i], pre)
                    for i, sk, pre in S._wots_tw_secrets_and_prefixes(hs, sk_seed, layer, tree, kp))


def sum_preserving(idx, limit, n):
    """Move one step from chain j to chain i (first i with idx[i] < 15, first
    other j with idx[j] > 0), among the first n chains: the index sum stays."""
    i = next(k for k in range(n) if idx[k] < limit)
    j = next(k for k in range(n) if k != i and idx[k] > 0)
    new = list(idx)
    new[i] += 1
    new[j] -= 1
    return new, i, j


class Fixture:
    """A valid signature and everything needed to derive variants of it."""

    def __init__(self, sid, sk, msg, ctx, ctr, opt, sig):
        self.id, self.sk, self.msg, self.ctx, self.ctr, self.opt, self.sig = sid, sk, msg, ctx, ctr, opt, sig
        self.pk = S.shrincs_pubkey_from_seckey(sk)
        self.sk_seed, self.sk_prf, self.pk_seed = sk[:16], sk[16:32], sk[32:48]
        self.sl_root, self.shape, self.depth, self.sf_root = sk[48:64], sk[64], sk[65], sk[66:82]
        self.hs = S._Hasher(self.pk_seed)
        self.stateful = sig[0] != S.FXMSS_HEIGHT
        assert S.shrincs_verify(msg, sig, ctx, self.pk)

    def bound(self, ctx=None, msg=None):
        return ctx_prefix(self.ctx if ctx is None else ctx) + self.sl_root + (self.msg if msg is None else msg)

    def resign(self, ctx):
        r = S.shrincs_sign(self.msg, ctx, self.sk, self.ctr, self.opt)
        assert not isinstance(r, S.Err)
        return r


# ---------------------------------------------------------------------------
# Invalid-signature builders. Each returns (name, signature, pk, msg, ctx,
# description, allowed stages). Categories follow the SHRINCS authors'
# negative vector generator (message flip, sl_root/sf_root flip, empty pubkey,
# randomizer flip, signature body flip, trailing zero byte, trailing random
# bytes, empty signature, missing/extra context, incorrect indicator,
# incorrect WOTS+C counter, invalid WOTS+C / WOTS-TW signature with the
# correct sum, invalid FXMSS node index), with extra variants.
# ---------------------------------------------------------------------------

HEADER_STAGES = {"wots-c-sum", "sf-root"}     # a changed digest: the counter usually stops working


def generic_cases(fx, other_R, other_R_id):
    sig, pk, msg, ctx = fx.sig, fx.pk, fx.msg, fx.ctx
    path = "stateful" if fx.stateful else "stateless"
    crypt = HEADER_STAGES if fx.stateful else {"sl-root"}
    out = []
    if msg:
        k = 8 * len(msg) // 2
        m2 = bytearray(msg)
        m2[k // 8] ^= 0x80 >> (k % 8)
        out.append(("msg-flip", sig, pk, bytes(m2), ctx, "bit %d of the message flipped" % k, crypt))
    else:
        out.append(("msg-00", sig, pk, b"\x00", ctx, "message 00 instead of the empty message", crypt))
    for name, byte, field in (("slroot-flip", 16, "sl_root"), ("sfroot-flip", 32, "sf_root"),
                              ("pkseed-flip", 0, "pk_seed")):
        p2 = bytearray(pk)
        p2[byte] ^= 0x10
        out.append((name, sig, bytes(p2), msg, ctx,
                    "bit 4 of byte %d of the public key (%s) flipped" % (byte, field), crypt))
    out.append(("pk-empty", sig, b"", msg, ctx, "empty public key", {"pubkey-length"}))
    out.append(("pk-plus-00", sig, pk + b"\x00", msg, ctx, "public key followed by one 0x00 byte (49 bytes)",
                {"pubkey-length"}))
    s = bytearray(sig)
    s[1] ^= 0x80
    out.append(("R-flip", bytes(s), pk, msg, ctx, "top bit of the randomizer R flipped", crypt))
    out.append(("R-swap", sig[:1] + other_R + sig[17:], pk, msg, ctx,
                "randomizer R replaced by the R of %s (same key)" % other_R_id, crypt))
    s = bytearray(sig)
    s[-1] ^= 0x80
    out.append(("body-last-flip", bytes(s), pk, msg, ctx, "top bit of the last signature byte flipped",
                {"sf-root"} if fx.stateful else {"sl-root"}))
    lens = {"sf-length", "sf-length-bounds"} if fx.stateful else {"sl-length"}
    out.append(("trailing-00", sig + b"\x00", pk, msg, ctx, "one zero byte appended", lens))
    tail = bytes_n("v2/trailing/" + fx.id, 16)
    out.append(("trailing-16", sig + tail, pk, msg, ctx,
                "16 bytes bytes_n('v2/trailing/%s', 16) appended" % fx.id, lens))
    out.append(("sig-empty", b"", pk, msg, ctx, "empty signature", {"empty-signature"}))
    other = NEW_CTXS["other"]
    # missing context: made under the empty context, checked under 'other-context'
    s_empty = sig if ctx == b"" else fx.resign(b"")
    out.append(("ctx-missing", s_empty, pk, msg, other,
                ("signature made under the empty context" + ("" if ctx == b"" else " (signed again)")
                 + ", checked under the context 'other-context'"), crypt))
    # extra context: made under a non-empty context, checked under the empty one
    if ctx != b"":
        s_ctx, how = sig, "signature made under its %d-byte context" % len(ctx)
    else:
        s_ctx, how = fx.resign(other), "signature made again under the context 'other-context'"
    out.append(("ctx-extra", s_ctx, pk, msg, b"", how + ", checked under the empty context", crypt))
    return [(n, sg, p, m, c, "%s (%s path)" % (d, path), st) for n, sg, p, m, c, d, st in out]


def stateful_cases(fx, regrind_ok=True):
    A = sf_anatomy(fx.sig)
    lh, li, depth, R, ctr = A["lh"], A["li"], A["depth"], A["R"], A["ctr"]
    hs = fx.hs
    digest = S.H_msg_sf(R, fx.pk_seed, fx.sf_root, lh, li, fx.bound())
    idx = S.wots_c_map_digest(hs, digest, lh, li, ctr)
    assert idx is not None
    # control: rebuilding the chains at the right positions gives the signature back
    assert wots_c_values(hs, fx.sk_seed, lh, li, fx.shape, fx.depth, idx) == A["chains"]
    out = []

    def add(name, sig, desc, stages, pk=None):
        out.append((name, sig, fx.pk if pk is None else pk, fx.msg, fx.ctx, desc + " (stateful path)", stages))

    def regrind(new_lh, new_li):
        d2 = S.H_msg_sf(R, fx.pk_seed, fx.sf_root, new_lh, new_li, fx.bound())
        c2, _ = S.wots_c_grind(hs, d2, new_lh, new_li)
        return c2

    # incorrect indicator (the authors' xor 0x02): the length no longer matches
    ind2 = lh ^ 0x02
    add("indicator-xor2", bytes([ind2]) + fx.sig[1:],
        "indicator byte %d replaced by %d (leaf depth %d instead of %d)" % (lh, ind2, 255 - ind2, depth),
        {"sf-length", "sf-length-bounds", "sf-index-range"})
    # incorrect indicator with a consistent length and a counter ground again for
    # the claimed position, so only the root comparison can reject it
    if depth < 255 and S._leaf_index_width(depth + 1) == A["w"]:
        nlh, auth2, how = lh - 1, A["auth"] + bytes_n("v2/extra-node/" + fx.id, 16), \
            "one node bytes_n('v2/extra-node/%s', 16) appended" % fx.id
    else:
        nlh, auth2, how = lh + 1, A["auth"][:-16], "last authentication node removed"
    if regrind_ok and S._leaf_index_width(255 - nlh) == A["w"] and li < 2**min(255 - nlh, S.FXMSS_INDEX_BITS):
        c2 = regrind(nlh, li)
        add("indicator-depth-regrind", sf_assemble(nlh, R, li, c2, A["chains"], auth2),
            "indicator byte %d replaced by %d, %s so the length matches, and the counter replaced by %d, "
            "the smallest counter giving the constant sum for the claimed leaf height; the WOTS+C chains "
            "are those of the real leaf" % (lh, nlh, how, c2), {"sf-root"})
    # incorrect WOTS+C counter (the authors' counter + 1)
    add("counter-plus1", sf_assemble(lh, R, li, (ctr + 1) & 0xFFFF, A["chains"], A["auth"]),
        "WOTS+C counter %d replaced by %d" % (ctr, (ctr + 1) & 0xFFFF), {"wots-c-sum"})
    # the chains signed for the first counter whose indexes do NOT reach the
    # constant sum: they are right for those indexes, so the constant-sum check
    # is the only one that can reject the signature
    c0 = next(c for c in range(2**16)
              if sum(S.base_2b(hs.H_grind(S.adrs(lh, li, S.SF_WOTS_C_GRIND), digest, c),
                               S.WOTS_C_CHAIN_BITS, S.WOTS_C_CHAIN_COUNT)) != S.WOTS_C_CONSTANT_SUM)
    idx0 = S.base_2b(hs.H_grind(S.adrs(lh, li, S.SF_WOTS_C_GRIND), digest, c0),
                     S.WOTS_C_CHAIN_BITS, S.WOTS_C_CHAIN_COUNT)
    add("wots-c-constsum",
        sf_assemble(lh, R, li, c0, wots_c_values(hs, fx.sk_seed, lh, li, fx.shape, fx.depth, idx0), A["auth"]),
        "WOTS+C counter %d replaced by %d, the first counter whose indexes do not sum to WOTS_C_CONSTANT_SUM "
        "(they sum to %d), with the chains signed for those indexes; authentication path unchanged"
        % (ctr, c0, sum(idx0)), {"wots-c-sum"})
    # counter replaced by another counter that also reaches the constant sum
    c2 = next(c for c in range(ctr + 1, 2**16) if S.wots_c_map_digest(hs, digest, lh, li, c) is not None)
    idx2 = S.wots_c_map_digest(hs, digest, lh, li, c2)
    assert idx2 != idx
    add("counter-next-valid", sf_assemble(lh, R, li, c2, A["chains"], A["auth"]),
        "WOTS+C counter %d replaced by %d, the next counter whose indexes also sum to WOTS_C_CONSTANT_SUM; "
        "the chains are still those for counter %d" % (ctr, c2, ctr), {"sf-root"})
    add("chains-for-next-counter",
        sf_assemble(lh, R, li, ctr, wots_c_values(hs, fx.sk_seed, lh, li, fx.shape, fx.depth, idx2), A["auth"]),
        "WOTS+C chains signed for counter %d (indexes also summing to WOTS_C_CONSTANT_SUM) while the "
        "signature keeps counter %d" % (c2, ctr), {"sf-root"})
    # over-incremented chains, as in the authors' generator: every chain one step
    # further (capped at 15), counter unchanged
    over = [min(x + 1, 15) for x in idx]
    add("chains-over-incremented",
        sf_assemble(lh, R, li, ctr, wots_c_values(hs, fx.sk_seed, lh, li, fx.shape, fx.depth, over), A["auth"]),
        "every WOTS+C chain signed one step further than its index (capped at 15), counter unchanged; "
        "chain value sum %d instead of %d" % (sum(over), sum(idx)), {"sf-root"})
    # the correct sum with wrong values: one chain a step further, another a step
    # back, so the chain positions still sum to WOTS_C_CONSTANT_SUM
    pos, i, j = sum_preserving(idx, 15, S.WOTS_C_CHAIN_COUNT)
    assert sum(pos) == S.WOTS_C_CONSTANT_SUM
    add("chains-sum-preserving",
        sf_assemble(lh, R, li, ctr, wots_c_values(hs, fx.sk_seed, lh, li, fx.shape, fx.depth, pos), A["auth"]),
        "WOTS+C chain %d signed at position %d instead of %d and chain %d at %d instead of %d: the "
        "positions still sum to WOTS_C_CONSTANT_SUM and the counter is unchanged and valid"
        % (i, pos[i], idx[i], j, pos[j], idx[j]), {"sf-root"})
    # invalid FXMSS node index
    w = A["w"]
    if depth < S.FXMSS_INDEX_BITS and 2**depth < 256**w:
        add("index-out-of-range", sf_assemble(lh, R, 2**depth, ctr, A["chains"], A["auth"]),
            "leaf index %d replaced by 2**%d, the smallest out-of-range index" % (li, depth),
            {"sf-index-range"})
    other = li + 1 if (li + 1 < 2**min(depth, S.FXMSS_INDEX_BITS) and li + 1 < 256**w) else li - 1
    add("index-other", sf_assemble(lh, R, other, ctr, A["chains"], A["auth"]),
        "leaf index %d replaced by %d (in range)" % (li, other), HEADER_STAGES)
    if regrind_ok:
        c3 = regrind(lh, other)
        add("index-other-regrind", sf_assemble(lh, R, other, c3, A["chains"], A["auth"]),
            "leaf index %d replaced by %d and the counter replaced by %d, the smallest counter giving the "
            "constant sum for that index; chains and path are those of leaf %d" % (li, other, c3, li),
            {"sf-root"})
    # authentication path
    au = A["auth"]
    first = bytearray(au)
    first[0] ^= 0x01
    add("auth-first-flip", sf_assemble(lh, R, li, ctr, A["chains"], bytes(first)),
        "bit 0 of the first authentication node (level 0) flipped", {"sf-root"})
    if depth >= 3:
        mid = (depth // 2) * 16
        m = bytearray(au)
        m[mid + 7] ^= 0x01
        add("auth-mid-flip", sf_assemble(lh, R, li, ctr, A["chains"], bytes(m)),
            "bit 0 of byte 7 of authentication node %d flipped" % (depth // 2), {"sf-root"})
    if depth >= 2:
        sw = au[16:32] + au[0:16] + au[32:]
        add("auth-swap01", sf_assemble(lh, R, li, ctr, A["chains"], sw),
            "authentication nodes 0 and 1 swapped", {"sf-root"})
    return out


def stateless_cases(fx):
    body = fx.sig[1:]
    R, fsig = body[:16], body[16:16 + S.FORS_SIGNATURE_SIZE]
    ht_off = 1 + 16 + S.FORS_SIGNATURE_SIZE            # offset of the hypertree in the SHRINCS signature
    m2 = ctx_prefix(fx.ctx) + fx.sf_root + fx.msg
    md, ti, li = S.slh_dsa_digest_message(R, fx.pk_seed, fx.sl_root, m2)
    hs = fx.hs
    # replay the hypertree, keeping each layer's (tree, leaf, message indexes)
    node = S.fors_pubkey_from_sig(hs, fsig, md, 0, ti, li)
    layers = []
    t, leaf = ti, li
    for L in range(S.SPHX_LAYER_COUNT):
        part = fx.sig[ht_off + L * S.SPHX_XMSS_SIGNATURE_SIZE:ht_off + (L + 1) * S.SPHX_XMSS_SIGNATURE_SIZE]
        idx = S.wots_tw_message_to_indexes(node)
        # control: the chains at the right positions give the signature back
        assert wots_tw_values(hs, fx.sk_seed, L, t, leaf, idx) == part[:S.WOTS_TW_CHAINS_SIZE]
        layers.append((L, t, leaf, idx))
        node = S.xmss_pubkey_from_sig(hs, leaf, part, node, L, t)
        leaf, t = t & (2**S.SPHX_XMSS_HEIGHT - 1), t >> S.SPHX_XMSS_HEIGHT
    assert node == fx.sl_root
    out = []

    def add(name, sig, desc):
        out.append((name, sig, fx.pk, fx.msg, fx.ctx, desc + " (stateless path)", {"sl-root"}))

    def flip(off, desc, bit=0):
        s = bytearray(fx.sig)
        s[off] ^= 1 << bit
        add(desc[0], bytes(s), desc[1])

    step = 16 * (S.SPHX_FORS_HEIGHT + 1)
    flip(17, ("fors-secret-flip", "bit 0 of the FORS secret of tree 0 flipped"))
    flip(17 + 16, ("fors-auth-flip", "bit 0 of FORS tree 0, authentication node 0 flipped"))
    flip(17 + 9 * step + step - 1, ("fors-last-flip", "bit 0 of the last byte of FORS tree 9 flipped"))
    # FORS leaf of the neighbouring position, with a consistent authentication
    # path: right for index sel^1, wrong for the index the digest selects
    sel = S.base_2b(md, S.SPHX_FORS_HEIGHT, S.SPHX_FORS_COUNT)
    tt = 3
    base = tt << S.SPHX_FORS_HEIGHT

    def fors_secret(x):
        return hs.PRF(fx.sk_seed, S.adrs(0, ti, S.SL_FORS_PRF, li, 0, base + x))

    def fors_leaf(x):
        return hs.F(S.adrs(0, ti, S.SL_FORS_TREE, li, 0, base + x), fors_secret(x))

    c0 = 17 + tt * step
    assert fors_secret(sel[tt]) == fx.sig[c0:c0 + 16] and fors_leaf(sel[tt] ^ 1) == fx.sig[c0 + 16:c0 + 32]
    nb = fx.sig[:c0] + fors_secret(sel[tt] ^ 1) + fors_leaf(sel[tt]) + fx.sig[c0 + 32:]
    add("fors-neighbour-leaf", nb,
        "FORS tree %d: secret of leaf %d (the neighbour of the selected leaf %d) with the authentication "
        "path made consistent for leaf %d" % (tt, sel[tt] ^ 1, sel[tt], sel[tt] ^ 1))
    xs = S.SPHX_XMSS_SIGNATURE_SIZE
    wsz = S.WOTS_TW_CHAINS_SIZE
    flip(ht_off, ("ht-l0-chain-flip", "bit 0 of WOTS-TW chain 0 of hypertree layer 0 flipped"))
    flip(ht_off + wsz, ("ht-l0-auth-flip", "bit 0 of the first XMSS authentication node of layer 0 flipped"))
    flip(ht_off + 2 * xs + wsz + 4 * 16, ("ht-l2-auth-flip", "bit 0 of XMSS authentication node 4 of layer 2 flipped"))
    flip(ht_off + 4 * xs + 34 * 16, ("ht-l4-chain-flip", "bit 0 of WOTS-TW chain 34 (checksum) of layer 4 flipped"))
    # layers 0 and 1 swapped
    l0 = fx.sig[ht_off:ht_off + xs]
    l1 = fx.sig[ht_off + xs:ht_off + 2 * xs]
    add("ht-layers-swapped", fx.sig[:ht_off] + l1 + l0 + fx.sig[ht_off + 2 * xs:],
        "hypertree layers 0 and 1 swapped")

    def with_layer_chains(pos_by_layer):
        s = bytearray(fx.sig)
        for (L, t_, lf, idx) in layers:
            if L in pos_by_layer:
                o = ht_off + L * xs
                s[o:o + wsz] = wots_tw_values(hs, fx.sk_seed, L, t_, lf, pos_by_layer[L])
        return bytes(s)

    # over-incremented chains, as in the authors' generator: every WOTS-TW chain
    # of every layer one step further (capped at 15)
    over = {L: [min(x + 1, 15) for x in idx] for (L, _, _, idx) in layers}
    add("wots-tw-over-incremented", with_layer_chains(over),
        "every WOTS-TW chain of every hypertree layer signed one step further than its index (capped at 15)")
    # the correct checksum with wrong values: one message chain a step further,
    # another a step back; the checksum chains stay valid
    for L in (0, 4):
        idx = layers[L][3]
        pos, i, j = sum_preserving(idx, 15, S.WOTS_TW_CHAIN_COUNT1)
        assert pos[S.WOTS_TW_CHAIN_COUNT1:] == idx[S.WOTS_TW_CHAIN_COUNT1:]
        add("wots-tw-sum-preserving-l%d" % L, with_layer_chains({L: pos}),
            "layer %d: WOTS-TW message chain %d signed at position %d instead of %d and chain %d at %d instead "
            "of %d; the message index sum, hence the checksum chains, are unchanged" % (L, i, pos[i], idx[i], j, pos[j], idx[j]))
    return out


def ctx_length_cases(fx):
    """A signature made with the empty context on X || root || message, checked
    with the 256-byte context root || X (root = sl_root on the stateful path,
    sf_root on the stateless path, X = bytes_n('v2/ctx-tail', 240)). The bytes
    that get hashed are then the same as for the signed message, if the
    verifier skips the context length check and writes the length byte modulo
    256: only that check can reject it."""
    root, rname = (fx.sl_root, "sl_root") if fx.stateful else (fx.sf_root, "sf_root")
    X = bytes_n("v2/ctx-tail", 240)
    signed = X + root + fx.msg
    sig = S.shrincs_sign(signed, b"", fx.sk, fx.ctr, fx.opt)
    assert not isinstance(sig, S.Err) and S.shrincs_verify(signed, sig, b"", fx.pk)
    ctx = root + X
    assert len(ctx) == 256
    return [("ctx256-aliased", sig, fx.pk, fx.msg, ctx,
             "signature made with the empty context on the message bytes_n('v2/ctx-tail', 240) || %s || message, "
             "checked with the 256-byte context %s || bytes_n('v2/ctx-tail', 240) (%s path)"
             % (rname, rname, "stateful" if fx.stateful else "stateless"), {"ctx-length"})]


# ---------------------------------------------------------------------------
# Main entry
# ---------------------------------------------------------------------------

def add_v2(V, keys, MSGS, CTXS, leaf_intermediates, sl_intermediates, tm, nproc=2, reuse_large=None):
    meta = V["meta"]
    for k, v in NEW_MSGS.items():
        MSGS[k] = v
        meta["messages"][k] = {"label": "msg/" + k, "hex": hx(v)}
    for k, v in NEW_CTXS.items():
        CTXS[k] = v
        meta["contexts"][k] = {"label": "ctx/" + k if k == "c1" else None, "hex": hx(v)}
    meta["version"] = 2
    meta["large_keys"] = [n for n, _, _ in LARGE_KEYS]
    meta["v2_reject_stages"] = STAGES
    timings = {}
    t_all = time.perf_counter()

    # ---------------- keygen ----------------
    for name, shape, depth in V2_KEYS:
        seed, st = seed48(name), bytes([shape, depth])
        sk, pk = tm("keygen", S.shrincs_keygen, seed, st)
        keys[name] = (sk, pk, shape, depth)
        V["keygen"].append({"id": "keygen-" + name, "seed_label": "seed/" + name, "seed": hx(seed),
                            "sf_structure": hx(st), "seckey": hx(sk), "pubkey": hx(pk)})

    # large keys: keygen plus an independent recursive evaluation of sf_root
    large_sigs = {}
    if reuse_large is not None:
        prev = reuse_large
        for name, shape, depth in LARGE_KEYS:
            kc = next(c for c in prev["keygen"] if c["id"] == "keygen-" + name)
            keys[name] = (bytes.fromhex(kc["seckey"]), bytes.fromhex(kc["pubkey"]), shape, depth)
        for c in prev["sign"]:
            if c.get("key") in ["keygen-" + n for n, _, _ in LARGE_KEYS]:
                large_sigs[c["id"]] = bytes.fromhex(c["signature"])
        timings["large (reused)"] = 0.0
    else:
        jobs = []
        for name, shape, depth in LARGE_KEYS:
            seed = seed48(name)
            jobs.append(("keygen", seed, bytes([shape, depth])))
            jobs.append(("generic_root", seed, shape, depth))
        t = time.perf_counter()
        res = run_jobs(jobs, nproc)
        timings["large phase 1 (keygen + recursive root), wall"] = time.perf_counter() - t
        for k, (name, shape, depth) in enumerate(LARGE_KEYS):
            (sk, pk), dt1 = res[2 * k]
            root, dt2 = res[2 * k + 1]
            assert root == sk[66:82], "recursive FXMSS root differs for " + name
            keys[name] = (sk, pk, shape, depth)
            timings["keygen %s" % name] = dt1
            timings["recursive root %s" % name] = dt2
    for name, shape, depth in LARGE_KEYS:
        sk, pk, _, _ = keys[name]
        seed, st = seed48(name), bytes([shape, depth])
        assert sk[:48] == seed and sk[64:66] == st
        V["keygen"].append({"id": "keygen-" + name, "seed_label": "seed/" + name, "seed": hx(seed),
                            "sf_structure": hx(st), "seckey": hx(sk), "pubkey": hx(pk)})
    for name, shape, depth in V2_BAD_STRUCTS:
        seed = seed48("bad/" + name)
        st = bytes([shape, depth])
        r = S.shrincs_keygen(seed, st)
        assert isinstance(r, S.Err)
        V["keygen"].append({"id": "keygen-err-" + name, "seed_label": "seed/bad/" + name,
                            "seed": hx(seed), "sf_structure": hx(st), "result": {"error": r.name}})

    # ---------------- leaf selection ----------------
    for st, ctr in [((0, 3), 3), ((0, 3), 4), ((1, 3), 7), ((1, 3), 8), ((0, 64), 62), ((0, 64), 63),
                    ((0, 64), 64), ((0, 64), 65), ((0, 255), 63), ((0, 255), 64),
                    ((1, 16), 0), ((1, 16), 2**15), ((1, 16), 2**16 - 1), ((1, 16), 2**16),
                    ((1, 20), 0), ((1, 20), 2**19), ((1, 32), 2**32), ((1, 31), 2**30),
                    ((1, 2), 4), ((0, 2), 3)]:
        r = S.shrincs_sf_leaf_select(bytes(st), ctr)
        V["leaf_select"].append({"sf_structure": hx(bytes(st)), "state_ctr": ctr,
                                 "result": None if r is None else list(r)})

    # ---------------- signatures ----------------
    fixtures = {}
    verify_pos = []

    def add_sign(vid, name, mname, cname, ctr, orl, sig):
        sk, pk, shape, depth = keys[name]
        msg, ctx = MSGS[mname], CTXS[cname]
        pos = S.shrincs_sf_leaf_select(bytes([shape, depth]), ctr)
        if orl is None:
            opt = None
        elif orl == "pk_seed":
            opt = sk[32:48]
        else:
            opt = bytes_n(orl, 16)
        if ctr is None:
            kind = "stateless"
        else:
            kind = "stateful" if pos is not None else "stateless-fallback"
        entry = {"id": vid, "kind": kind, "key": "keygen-" + name, "seckey": hx(sk),
                 "message": mname, "ctx": cname, "state_ctr": ctr, "opt_rand": None if opt is None else hx(opt),
                 "leaf": None if pos is None else list(pos), "signature_len": len(sig), "signature": hx(sig)}
        if ctr is None:
            entry["opt_rand_label"] = orl
        entry["intermediates"] = (leaf_intermediates(sk, msg, ctx, pos) if pos is not None
                                  else sl_intermediates(sk, msg, ctx, opt))
        V["sign"].append(entry)
        verify_pos.append((vid, pk, msg, ctx, sig))
        fixtures[vid] = Fixture(vid, sk, msg, ctx, ctr, opt, sig)

    k = 0
    for name, ctrs in V2_SF_CTRS:
        sk, pk, shape, depth = keys[name]
        for ctr in ctrs:
            mname, cname = V2_MSG_CYCLE[k % 5], V2_CTX_CYCLE[(k // 5) % 4]
            k += 1
            sig = tm("sign-sf" if S.shrincs_sf_leaf_select(bytes([shape, depth]), ctr) else "sign-sl",
                     S.shrincs_sign, MSGS[mname], CTXS[cname], sk, ctr, None)
            add_sign("sign-%s-ctr%d" % (name, ctr), name, mname, cname, ctr, None, sig)

    # stateless matrix
    for n, (mname, cname) in enumerate(itertools.product(SL_MSGS, SL_CTXS)):
        name = SL_KEYS[n]
        sk = keys[name][0]
        variants = [("det", None), ("hedged", "v2/rand/%d" % n)]
        if n in SL_PKSEED_TWINS:
            variants.append(("pkseed", "pk_seed"))
        for tag, orl in variants:
            opt = None if orl is None else (sk[32:48] if orl == "pk_seed" else bytes_n(orl, 16))
            sig = tm("sign-sl", S.shrincs_sign, MSGS[mname], CTXS[cname], sk, None, opt)
            add_sign("sign-v2sl-%d-%s" % (n, tag), name, mname, cname, None, orl, sig)

    # large keys: stateful signatures at the first, a middle and the last leaf,
    # plus the fallback one past the last leaf
    plan = []
    for name, ctrs in LARGE_CTRS:
        sk = keys[name][0]
        for ctr in ctrs:
            mname, cname = V2_MSG_CYCLE[k % 5], V2_CTX_CYCLE[(k // 5) % 4]
            k += 1
            plan.append(("sign-%s-ctr%d" % (name, ctr), name, mname, cname, ctr))
    if reuse_large is None:
        t = time.perf_counter()
        res = run_jobs([("sign", MSGS[m], CTXS[c], keys[nm][0], ctr, None) for _, nm, m, c, ctr in plan], nproc)
        timings["large phase 2 (signatures), wall"] = time.perf_counter() - t
        for (vid, *_), (sig, dt) in zip(plan, res):
            large_sigs[vid] = sig
            timings[vid] = dt
    for vid, name, mname, cname, ctr in plan:
        add_sign(vid, name, mname, cname, ctr, None, large_sigs[vid])

    # every new valid signature verifies
    for vid, pk, msg, ctx, sig in verify_pos:
        assert S.shrincs_verify(msg, sig, ctx, pk), vid
        V["verify"].append({"id": "verify-ok-" + vid[5:], "pubkey": hx(pk), "message": hx(msg), "ctx": hx(ctx),
                            "signature": hx(sig), "expected": True, "comment": "output of " + vid})

    # ---------------- invalid signatures ----------------
    for c in V["sign"]:                       # version 1 signing cases, built on demand
        if "signature" in c and c["id"] not in fixtures:
            fixtures[c["id"]] = c

    def fixture(sid):
        f = fixtures[sid]
        if isinstance(f, dict):       # a version 1 signing case
            f = Fixture(sid, bytes.fromhex(f["seckey"]), MSGS[f["message"]], CTXS[f["ctx"]], f["state_ctr"],
                        None if f["opt_rand"] is None else bytes.fromhex(f["opt_rand"]),
                        bytes.fromhex(f["signature"]))
            fixtures[sid] = f
        return f

    SF_FIXTURES = [  # (base, the signature whose R is swapped in)
        ("sign-U8-ctr0", "sign-U8-ctr7"),            # UXMSS, leaf depth 1, 1-byte index
        ("sign-U3-ctr3", "sign-U3-ctr0"),            # UXMSS, last leaf (index 0 at the bottom)
        ("sign-U64-ctr63", "sign-U64-ctr62"),        # UXMSS, leaf depth 64, 4-byte index, no range check
        ("sign-U255-ctr254", "sign-U255-ctr128"),    # UXMSS, leaf depth 255
        ("sign-B3-ctr5", "sign-B3-ctr2"),            # BXMSS depth 3
        ("sign-B5-ctr17", "sign-B5-ctr0"),           # BXMSS depth 5
        ("sign-B12-ctr4095", "sign-B12-ctr0"),       # BXMSS depth 12, last leaf, 2-byte index
    ]
    SL_FIXTURES = [
        ("sign-sl-5-hedged", "sign-sl-4-det"),       # B8, hedged; R of the deterministic twin
        ("sign-sl-0-det", "sign-sl-1-det"),          # U31, empty message and context
        ("sign-B5-ctr32", "sign-B5-ctr0"),           # stateless fallback
        ("sign-v2sl-11-det", "sign-v2sl-11-hedged"),  # B9, 1000-byte message, 255-byte context
        ("sign-v2sl-4-hedged", "sign-v2sl-4-det"),   # B10, 1-byte message, 1-byte context
    ]
    CTX_ISOLATION_FIXTURES = {"sign-U8-ctr0", "sign-B12-ctr4095", "sign-sl-5-hedged", "sign-v2sl-11-det"}
    seen = {(c["pubkey"], c["message"], c["ctx"], c["signature"]) for c in V["verify"]}
    stage_count = {}
    skipped = []

    def emit(base_id, cases):
        for name, sig, pk, msg, ctx, desc, allowed in cases:
            st = reject_stage(msg, sig, ctx, pk)
            assert st in allowed, (base_id, name, st, allowed)
            assert S.shrincs_verify(msg, sig, ctx, pk) is False, (base_id, name)
            key = (hx(pk), hx(msg), hx(ctx), hx(sig))
            vid = "verify-bad-v2-%s-%s" % (base_id[len("sign-"):], name)
            if key in seen:
                skipped.append(vid)
                continue
            seen.add(key)
            stage_count[st] = stage_count.get(st, 0) + 1
            V["verify"].append({"id": vid, "pubkey": hx(pk), "message": hx(msg), "ctx": hx(ctx),
                                "signature": hx(sig), "expected": False,
                                "comment": "From %s: %s; rejected at %s: %s" % (base_id, desc, st, STAGES[st])})

    for base_id, rid in SF_FIXTURES:
        fx = fixture(base_id)
        other_R = fixture(rid).sig[1:17]
        extra = ctx_length_cases(fx) if base_id in CTX_ISOLATION_FIXTURES else []
        emit(base_id, generic_cases(fx, other_R, rid) + stateful_cases(fx) + extra)
    for base_id, rid in SL_FIXTURES:
        fx = fixture(base_id)
        other_R = fixture(rid).sig[1:17]
        extra = ctx_length_cases(fx) if base_id in CTX_ISOLATION_FIXTURES else []
        emit(base_id, generic_cases(fx, other_R, rid) + stateless_cases(fx) + extra)
    # large keys: verification is cheap, so a few header and path cases there too
    for base_id in ("sign-B20-ctr524288", "sign-B16-ctr65535"):
        if base_id not in fixtures:          # (only when LARGE_KEYS is emptied for a quick test)
            continue
        fx = fixture(base_id)
        cases = [c for c in stateful_cases(fx)
                 if c[0] in ("index-out-of-range", "index-other", "index-other-regrind", "counter-next-valid",
                             "chains-sum-preserving", "wots-c-constsum", "auth-first-flip", "auth-mid-flip",
                             "auth-swap01")]
        s = bytearray(fx.sig)
        s[-1] ^= 0x01
        cases.append(("auth-last-flip", bytes(s), fx.pk, fx.msg, fx.ctx,
                      "bit 0 of the last authentication node (level %d) flipped (stateful path)"
                      % (fx.depth - 1), {"sf-root"}))
        emit(base_id, cases)

    # cryptographically consistent stateful signatures at an out-of-range leaf
    # index (custom-shape trees, as the version 1 synthetic case): only the
    # index range check rejects them; depth 20 (3-byte index) and depth 31 (the
    # deepest leaf that still has a range check, 4-byte index)
    syn_seed = seed48("synthetic")
    for depth, li in ((20, 2**20), (31, 2**31)):
        lh = S.FXMSS_HEIGHT - depth
        path = [bytes_n("v2/synthetic/badpath/%d/%d" % (depth, j), 16) for j in range(depth)]
        pk_, sg = S.synthetic_stateful(syn_seed, 2, 7, li, lh, path, b"synthetic", b"ctx")
        st = reject_stage(b"synthetic", sg, b"ctx", pk_)
        assert st == "sf-index-range" and not S.shrincs_verify(b"synthetic", sg, b"ctx", pk_)
        V["verify"].append({"id": "verify-bad-synthetic-index-range-d%d" % depth, "pubkey": hx(pk_),
                            "message": hx(b"synthetic"), "ctx": hx(b"ctx"), "signature": hx(sg), "expected": False,
                            "comment": "leaf index 2**%d at depth %d (%d-byte index): cryptographically consistent "
                                       "but out of range; auth path = bytes_n('v2/synthetic/badpath/%d/j', 16)"
                                       % (depth, depth, S._leaf_index_width(depth), depth)})
        stage_count[st] = stage_count.get(st, 0) + 1

    timings["version 2 cases, total"] = time.perf_counter() - t_all
    return {"timings": timings, "stage_count": stage_count, "skipped": skipped}


ISOLATION_NOTE_PREFIXES = ("verify-bad-v2-", "verify-bad-v3-")


def isolate(V):
    """Which check alone rejects each failure case: run after every version's
    cases are in V. The cases of version 2 and later that isolate their check
    get a note at the end of their comment."""
    meta = V["meta"]
    assert bounds_implied_by_exact_length()
    large_ids = {"verify-ok-" + c["id"][5:] for c in V["sign"] if c.get("key", "")[7:] in meta["large_keys"]}
    isolation = {st: [] for st in STAGES}
    for v in V["verify"]:
        args = (bytes.fromhex(v["message"]), bytes.fromhex(v["signature"]), bytes.fromhex(v["ctx"]),
                bytes.fromhex(v["pubkey"]))
        assert lenient_verify(*args) == v["expected"], v["id"]
        if v["expected"]:
            continue
        st = reject_stage(*args)
        if st in NOT_ISOLABLE:
            assert not lenient_verify(*args, skip=st), v["id"]
            continue
        if lenient_verify(*args, skip=st):
            isolation[st].append(v["id"])
            if v["id"].startswith(ISOLATION_NOTE_PREFIXES):
                v["comment"] += "; isolated: it verifies if this check alone is removed"
    for st in STAGES:
        if st in NOT_ISOLABLE:
            assert not isolation[st]
        else:
            main_iso = [i for i in isolation[st] if i not in large_ids]
            assert main_iso, "no case of the main set isolates the stage " + st
    meta["v2_isolation"] = {"lenient_forms": LENIENT, "not_isolable": NOT_ISOLABLE,
                            "isolating_cases": {k: v for k, v in isolation.items() if k not in NOT_ISOLABLE}}
    return {k: len(v) for k, v in isolation.items()}
