#!/usr/bin/env python3
"""Test of ci/negative_check.py: it must flag vectors that fail, but not (only) for
the reason their label gives.

Usage:  python3 -I ci/negative_check_test.py DIR [DIR_1B72F16]

DIR holds signatures_valid.csv and signatures_invalid.csv of the negative-test-vectors
branch at b53ebe2, as written by tools/reproduce_upstream_fp.py --branch. Each case
below changes one invalid row so that it still fails, but not as its label says (or
verifies), and requires that ci/negative_check.py classifies that row as expected
(OTHER, UNKNOWN or ACCEPTED), or builds a vector that fails exactly as its label says
where the branch has none (DECLARED: a WOTS-TW signature one step further in one
layer, a check that the vectors of the branch never reach first). With the first bit
of the last byte flipped in a vector and in its base, every vector must be flagged,
since the base no longer verifies. The layout of the signature, the value each part
feeds and the summary are checked on their own. The unchanged files must pass, and a
CSV file that does not match its .fp, a block without its message change, a row with
the opt_rand of another block or the category of the other path, and a usage error
must fail. DIR_1B72F16, written by --branch-1b72f16, adds the checks of --known: its
3 WOTS-TW vectors are flagged for the five layers they change. Exit status 0 if every
case is flagged as expected, 1 otherwise, 2 on a usage error.
"""
import contextlib, csv, hashlib, io, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "impl"))
import negative_check as N     # noqa: E402
S = N.S
H = bytes.fromhex


def flip(b, byte, bit=0):
    m = bytearray(b)
    m[byte] ^= 0x80 >> bit
    return bytes(m)


def sign(base, ctx, message=None):
    return S.shrincs_sign(base["message"] if message is None else message, ctx, base["seckey"],
                          None if base["state_ctr"] == "" else int(base["state_ctr"]),
                          None if base["opt_rand"] == "" else H(base["opt_rand"]))


_TW_LAYERS = {}


def tw_layers(base):
    """{layer: (hs, message, sk_seed, tree, kp)}: the arguments of each WOTS-TW signature of a
    stateless base, as the signer of impl/shrincs_indep.py computes them (signed once per base)."""
    if base["signature"] in _TW_LAYERS:
        return _TW_LAYERS[base["signature"]]
    calls, real = {}, S.wots_tw_sign

    def spy(hs, message, sk_seed, layer, tree, kp):
        calls[layer] = (hs, message, sk_seed, tree, kp)
        return real(hs, message, sk_seed, layer, tree, kp)
    S.wots_tw_sign = spy
    try:
        again = sign(base, base["ctx"])
    finally:
        S.wots_tw_sign = real
    assert again == base["signature"] and sorted(calls) == list(range(S.SPHX_LAYER_COUNT))
    _TW_LAYERS[base["signature"]] = calls
    return calls


def tw_further(base, layers, steps=1, only_chain=None, last_index=False, next_address=False):
    """The base with the chains of the WOTS-TW signatures of `layers` iterated `steps` more
    (clamped at the last index, as the upstream generator does); only_chain: that chain alone
    (the first one below the last index); last_index: also one chain at the last index
    changed (a bit flipped: no step past it exists); next_address: the moved chains with the
    address of the next chain."""
    sig = bytearray(base["signature"])
    for layer, (hs, msg, sk_seed, tree, kp) in tw_layers(base).items():
        if layer not in layers:
            continue
        idx = S.wots_tw_message_to_indexes(msg)
        off = 1 + 16 + S.FORS_SIGNATURE_SIZE + layer * S.SPHX_XMSS_SIGNATURE_SIZE
        first = next(i for i, x in enumerate(idx) if x < S.W_TW)
        top = next((i for i, x in enumerate(idx) if x == S.W_TW), None)
        for i, sk, pre in S._wots_tw_secrets_and_prefixes(hs, sk_seed, layer, tree, kp):
            if only_chain is not None and i != first:
                if not (last_index and i == top):
                    continue
            stop = min(idx[i] + steps, S.W_TW)
            if last_index and i == top:
                sig[off + 16 * i:off + 16 * i + 16] = flip(hs.chain(sk, 0, S.W_TW, pre), 0)
            elif next_address:
                pre = S._ADRS18.pack(layer, tree, S.SL_WOTS_TW_HASH, kp, i + 1)
                node = hs.chain(sk, 0, idx[i], S._ADRS18.pack(layer, tree, S.SL_WOTS_TW_HASH, kp, i))
                sig[off + 16 * i:off + 16 * i + 16] = hs.chain(node, idx[i], stop, pre)
            else:
                sig[off + 16 * i:off + 16 * i + 16] = hs.chain(sk, 0, stop, pre)
    return bytes(sig)


def cases():
    """[(name, label of the row changed, change(row, base, rows), expected class)]"""
    FS, XS, WS = S.FORS_SIGNATURE_SIZE, S.SPHX_XMSS_SIGNATURE_SIZE, S.WOTS_TW_CHAINS_SIZE

    def sig(f):
        return lambda r, b, rows: r.update(signature=f(r["signature"], b["signature"]))

    def wots_c_chain(r, b, rows, wrong_address=False):
        # one changed WOTS+C chain moved one step more (two in all), or one step from the base
        # value with the address of the next chain
        s, bs = bytearray(r["signature"]), b["signature"]
        w = S._leaf_index_width(S.FXMSS_HEIGHT - bs[0])
        li, p = S.from_bytes(bs[17:17 + w]), 19 + w
        hs = S._Hasher(b["pubkey"][:16])
        idx = dict(N.D.diagnose(b["message"], bs, b["ctx"], b["pubkey"]).events)["sf.wots_c_indexes"]
        i = next(k for k, x in enumerate(idx) if x < S.W_C - 1)
        a = p + 16 * i
        start, node = (idx[i], bs[a:a + 16]) if wrong_address else (idx[i] + 1, bytes(s[a:a + 16]))
        s[a:a + 16] = hs.chain(node, start, start + 1, S._ADRS18.pack(bs[0], li, S.SF_WOTS_C_HASH, 0, i + wrong_address))
        r["signature"] = bytes(s)

    def first_counter_vector(r, b, rows):
        r["signature"] = next(x["signature"] for x in rows if x["comment"].startswith("Incorrect WOTS+C counter")
                              and x["state_ctr"] == r["state_ctr"] and x["pubkey"] == r["pubkey"])

    msg_s, msg_l = "Bit flipped in the message (stateful)", "Bit flipped in the message (stateless)"
    ctr = "Incorrect WOTS+C counter: no longer maps to the index set of the signed chains (stateful)"
    over = "Invalid WOTS+C signature: correct target sum, chains not incremented correctly (stateful)"
    csum = ("Invalid WOTS+C constant sum: chains match the index set of the carried counter, which does not sum to"
            " the target (stateful)")
    xmss = "Bit flipped in an intermediate XMSS authentication node (stateless)"
    return [
        ("message: two bits", msg_s, lambda r, b, rows: r.update(message=flip(r["message"], 0)), "OTHER"),
        ("message: R also changed", msg_l, sig(lambda s, bs: flip(s, 1)), "OTHER"),
        ("message: the context also changed", msg_l, lambda r, b, rows: r.update(ctx=b["ctx"] + b"z"), "OTHER"),
        ("empty-message label on a non-empty base", msg_s,
         lambda r, b, rows: r.update(comment="Empty message changed to a nonempty message (stateful)"), "OTHER"),
        ("sl_root label, sf_root bit", "Bit flipped in the sl_root portion of the pubkey (stateful)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 33)), "OTHER"),
        ("pk_seed label, sl_root bit", "Bit flipped in the pk_seed portion of the pubkey (stateless)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 20)), "OTHER"),
        ("empty pubkey: 47 bytes", "Empty pubkey (stateful)", lambda r, b, rows: r.update(pubkey=b["pubkey"][:47]),
         "OTHER"),
        ("other pubkey: one bit", "Valid signature verified under a different pubkey (stateless)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 40)), "OTHER"),
        ("other pubkey: the sf_root of the base", "Valid signature verified under a different pubkey (stateful)",
         lambda r, b, rows: r.update(pubkey=r["pubkey"][:32] + b["pubkey"][32:]), "OTHER"),
        ("randomizer label, index bit", "Bit flipped in the randomizer (stateful)",
         sig(lambda s, bs: flip(bs, 17, 7)), "OTHER"),
        ("body label, bit in R", "Bit flipped in the signature body (stateless)", sig(lambda s, bs: flip(bs, 5)),
         "OTHER"),
        ("body label, bit in the counter (stage)", "Bit flipped in the signature body (stateful)",
         sig(lambda s, bs: flip(bs, 19, 7)), "OTHER"),
        ("first WOTS node label, second chain", "Bit flipped in the first WOTS node (stateful)",
         sig(lambda s, bs: flip(bs, 17 + 1 + 2 + 16)), "OTHER"),
        ("first WOTS node label, FORS bit", "Bit flipped in the first WOTS node (stateless)",
         sig(lambda s, bs: flip(bs, 17 + 100)), "OTHER"),
        ("first WOTS node label, layer 1", "Bit flipped in the first WOTS node (stateless)",
         sig(lambda s, bs: flip(bs, 1 + 16 + FS + XS)), "OTHER"),
        ("FORS preimage label, auth bit", "Bit flipped in the first FORS preimage (stateless)",
         sig(lambda s, bs: flip(bs, 17 + 16)), "OTHER"),
        ("XMSS auth label, layer 0", xmss, sig(lambda s, bs: flip(bs, 1 + 16 + FS + WS)), "OTHER"),
        ("XMSS auth label, top layer", xmss, sig(lambda s, bs: flip(bs, 1 + 16 + FS + 4 * XS + WS)), "OTHER"),
        ("XMSS auth label, WOTS chain of layer 1", xmss, sig(lambda s, bs: flip(bs, 1 + 16 + FS + XS)), "OTHER"),
        ("zero byte label, 0x01 appended", "Zero byte appended to the signature (stateful)",
         sig(lambda s, bs: bs + b"\x01"), "OTHER"),
        ("16 bytes label, 15 appended", "16 random bytes appended to the signature (stateless)",
         sig(lambda s, bs: bs + bytes(15)), "OTHER"),
        ("16 bytes label, last byte also flipped", "16 random bytes appended to the signature (stateful)",
         sig(lambda s, bs: flip(bs, -1) + bytes(16)), "OTHER"),
        ("16 bytes label, inserted before the last byte", "16 random bytes appended to the signature (stateless)",
         sig(lambda s, bs: bs[:-1] + bytes(range(16)) + bs[-1:]), "OTHER"),
        ("empty signature label, 1 byte", "Empty signature (stateless)", sig(lambda s, bs: b"\xff"), "OTHER"),
        ("indicator label, last byte also", "Incorrect indicator byte (stateful)",
         sig(lambda s, bs: flip(flip(bs, 0, 6), -1)), "OTHER"),
        ("indicator label, R instead", "Incorrect indicator byte (stateless)", sig(lambda s, bs: flip(bs, 1)), "OTHER"),
        ("empty-context label, signed under another context",
         "Context string mismatch: signature made under an empty context (stateful)",
         lambda r, b, rows: r.update(signature=sign(b, b"yyy")), "OTHER"),
        ("non-empty-context label, signed under another context",
         "Context string mismatch: signature made under a non-empty context (stateless)",
         lambda r, b, rows: r.update(signature=sign(b, b"another")), "OTHER"),
        ("non-empty-context label, pubkey also flipped",
         "Context string mismatch: signature made under a non-empty context (stateful)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 20)), "OTHER"),
        ("counter label, auth node also", ctr, sig(lambda s, bs: flip(s, -1, 7)), "OTHER"),
        ("WOTS+C chains label, one chain two steps", over, wots_c_chain, "OTHER"),
        ("WOTS+C chains label, one step with another chain address", over,
         lambda r, b, rows: wots_c_chain(r, b, rows, wrong_address=True), "OTHER"),
        ("WOTS+C chains label, auth node also", over, sig(lambda s, bs: flip(s, -1)), "OTHER"),
        ("constant-sum label, the counter+1 vector", csum, first_counter_vector, "OTHER"),
        ("constant-sum label, auth node also", csum, sig(lambda s, bs: flip(s, -1)), "OTHER",
         "does not differ in the counter and WOTS+C chains alone"),
        ("node index label, body also", "Invalid FXMSS node index (stateful)", sig(lambda s, bs: flip(s, -1)), "OTHER"),
        ("node index label, counter instead", "Invalid FXMSS node index (stateful)",
         sig(lambda s, bs: flip(bs, 19, 7)), "OTHER"),
        ("label of the other path", "Empty pubkey (stateful)",
         lambda r, b, rows: r.update(comment="Empty pubkey (stateless)"), "OTHER"),
        ("unknown label", "Empty pubkey (stateless)", lambda r, b, rows: r.update(comment="Something new (stateless)"),
         "UNKNOWN", "no category for the label 'Something new'"),
        ("valid signature under a negative label", "Bit flipped in the signature body (stateful)",
         sig(lambda s, bs: bs), "ACCEPTED", "the vector verifies"),
    ] + more_cases()


def more_cases():
    """Cases added from the mutation testing of ci/negative_check.py: each fails, or passes, a
    check that the vectors of the branch never exercise alone. Optional 5th item: text that
    the first reason must contain."""
    FS, XS, WS = S.FORS_SIGNATURE_SIZE, S.SPHX_XMSS_SIGNATURE_SIZE, S.WOTS_TW_CHAINS_SIZE
    TW = "Invalid WOTS-TW signature: correct checksum, chains not incremented correctly (stateless)"
    over = "Invalid WOTS+C signature: correct target sum, chains not incremented correctly (stateful)"
    csum = ("Invalid WOTS+C constant sum: chains match the index set of the carried counter, which does not sum to"
            " the target (stateful)")
    node, ind = "Invalid FXMSS node index (stateful)", "Incorrect indicator byte (stateful)"
    other_l = "Valid signature verified under a different pubkey (stateful)"
    empty_ctx = "Context string mismatch: signature made under an empty context (stateful)"
    full_ctx = "Context string mismatch: signature made under a non-empty context (stateful)"

    def sig(f):
        return lambda r, b, rows: r.update(signature=f(r["signature"], b["signature"]))

    def tw(layers, **kw):
        return lambda r, b, rows: r.update(comment=TW, pubkey=b["pubkey"], message=b["message"], ctx=b["ctx"],
                                           signature=tw_further(b, layers, **kw))

    def tw_and(f, layers=(1,)):
        return lambda r, b, rows: r.update(comment=TW, pubkey=b["pubkey"], signature=f(tw_further(b, layers)))

    def other_pk(rows):
        return next(x["pubkey"] for x in rows if x["comment"] == other_l)

    def share(i, keep=True):
        # the pubkey of another key, with the part at i (pk_seed, sl_root or sf_root) of the base,
        # or of the base but its first byte
        def f(r, b, rows):
            o, part = other_pk(rows), b["pubkey"][i:i + 16]
            r.update(pubkey=o[:i] + (part if keep else flip(part, 0, 7)) + o[i + 16:])
        return f

    def wc_one(r, b, rows, at_last=False):
        # exactly one WOTS+C chain one step further (or one at the last index changed)
        bs = b["signature"]
        w = S._leaf_index_width(S.FXMSS_HEIGHT - bs[0])
        li, p = S.from_bytes(bs[17:17 + w]), 19 + w
        idx = dict(N.D.diagnose(b["message"], bs, b["ctx"], b["pubkey"]).events)["sf.wots_c_indexes"]
        i = next(k for k, x in enumerate(idx) if (x == S.W_C if at_last else x < S.W_C))
        s = bytearray(bs)
        a = p + 16 * i
        s[a:a + 16] = flip(bs[a:a + 16], 0) if at_last else S._Hasher(b["pubkey"][:16]).chain(
            bs[a:a + 16], idx[i], idx[i] + 1, S._ADRS18.pack(bs[0], li, S.SF_WOTS_C_HASH, 0, i))
        r.update(comment=over, signature=bytes(s))

    def to_root(field):
        # a change of `field` that the vectors of the branch never make: one whose new WOTS+C index
        # set still reaches the constant sum, so that the root check rejects it
        def f(r, b, rows):
            bs = b["signature"]
            w = S._leaf_index_width(S.FXMSS_HEIGHT - bs[0])
            for k in range(1, 2**16):
                if field == "counter":
                    ctr = (S.from_bytes(bs[17 + w:19 + w]) + k) % 2**16
                    v = dict(r, signature=bs[:17 + w] + ctr.to_bytes(2, "big") + bs[19 + w:])
                else:
                    pk = b["pubkey"]
                    v = dict(r, pubkey=bytes((x + k + j) % 256 for j, x in enumerate(pk)))
                if N.D.diagnose(v["message"], v["signature"], v["ctx"], v["pubkey"]).stage == "sf-root":
                    r.update(v)
                    return
            raise AssertionError("no %s change reaches the root check" % field)
        return f

    def index(r, b, rows, value):
        bs = b["signature"]
        w = S._leaf_index_width(S.FXMSS_HEIGHT - bs[0])
        r.update(signature=bs[:17] + value(S.from_bytes(bs[17:17 + w])).to_bytes(w, "big") + bs[17 + w:])

    def depth5(b):
        return b["signature"][0] == S.FXMSS_HEIGHT - 5

    def index_and_message(r, b, rows):
        # a bit of the 4-byte leaf index flipped and the message changed, with a message whose
        # digest still reaches the root check: the first value that differs is the digest, as for
        # the index alone, so only the check of the fields changed can flag it
        bs = b["signature"]
        s = bs[:20] + bytes([bs[20] ^ 1]) + bs[21:]
        for t in range(2**16):
            m = b["message"] + b"#%d" % t
            if N.D.diagnose(m, s, b["ctx"], b["pubkey"]).stage == "sf-root":
                r.update(message=m, signature=s)
                return
        raise AssertionError("no message reaches the root check")

    return [
        # WOTS-TW one step further, which the branch no longer has
        ("WOTS-TW one step further in layer 0", "Bit flipped in the first WOTS node (stateless)", tw({0}), "DECLARED"),
        ("WOTS-TW one step further in layer 1", "Bit flipped in the first WOTS node (stateless)", tw({1}), "DECLARED"),
        ("WOTS-TW one step further in layer 2", "Bit flipped in the randomizer (stateless)", tw({2}), "DECLARED"),
        ("WOTS-TW one step further in layer 3", "Empty signature (stateless)", tw({3}), "DECLARED"),
        ("WOTS-TW one step further in layer 4", "Bit flipped in the signature body (stateless)", tw({4}), "DECLARED"),
        ("WOTS-TW one chain one step further", "Empty pubkey (stateless)", tw({2}, only_chain=True), "DECLARED"),
        ("WOTS-TW label, layers 0 and 1", "Empty pubkey (stateless)", tw({0, 1}), "OTHER",
         "WOTS-TW signatures of layers 0, 1"),
        ("WOTS-TW label, two steps", "Empty pubkey (stateless)", tw({2}, steps=2), "OTHER",
         "is not the base chain value one step further"),
        ("WOTS-TW label, a chain at its last index changed", "Empty pubkey (stateless)",
         tw({3}, only_chain=True, last_index=True), "OTHER", "is not the base chain value one step further"),
        ("WOTS-TW label, the address of the next chain", "Empty pubkey (stateless)",
         tw({1}, only_chain=True, next_address=True), "OTHER", "is not the base chain value one step further"),
        ("WOTS-TW label, an auth node also", "Empty pubkey (stateless)",
         tw_and(lambda s: flip(s, 1 + 16 + FS + XS + WS)), "OTHER", "layers 1 and other parts"),
        ("WOTS-TW label, an auth node of another layer also", "Empty pubkey (stateless)",
         tw_and(lambda s: flip(s, 1 + 16 + FS + 2 * XS + WS)), "OTHER", "layers 1 and other parts"),
        ("WOTS-TW label, a byte appended", "Empty pubkey (stateless)", tw_and(lambda s: s + b"\0"), "OTHER",
         "0 parts in the WOTS-TW signatures of layers "),
        ("WOTS-TW label, the message also changed", "Bit flipped in the message (stateless)",
         lambda r, b, rows: r.update(comment=TW, signature=tw_further(b, {1})), "OTHER"),
        ("WOTS-TW label on a stateful base", "Empty pubkey (stateful)",
         lambda r, b, rows: r.update(comment=TW, signature=flip(b["signature"], 17 + 1 + 2 + 16)), "OTHER"),
        # WOTS+C chains
        ("WOTS+C chains label, exactly one chain one step", over, wc_one, "DECLARED"),
        ("WOTS+C chains label, a chain at its last index changed", over,
         lambda r, b, rows: wc_one(r, b, rows, at_last=True), "OTHER", "is not the base chain value one step further"),
        ("WOTS+C chains label, a byte appended", over, sig(lambda s, bs: s + b"\0"), "OTHER",
         "does not differ in WOTS+C chains alone"),
        ("constant-sum label, a byte appended", csum, sig(lambda s, bs: s + b"\0"), "OTHER",
         "does not differ in the counter and WOTS+C chains alone"),
        # checks that the branch never reaches first
        ("counter label, another counter that reaches the constant sum", "Bit flipped in the message (stateful)",
         lambda r, b, rows: (r.update(comment="Incorrect WOTS+C counter: no longer maps to the index set of the"
                                      " signed chains (stateful)", message=b["message"]),
                             to_root("counter")(r, b, rows)), "DECLARED"),
        ("other pubkey that reaches the root check", other_l, to_root("pubkey"), "DECLARED"),
        ("indicator of the stateless path on a stateful base", ind,
         sig(lambda s, bs: bytes([S.FXMSS_HEIGHT]) + bs[1:]), "DECLARED"),
        ("node index in range at depth 5", node, lambda r, b, rows: index(r, b, rows, lambda x: x ^ 1), "DECLARED",
         None, depth5),
        ("node index label, out of range, a byte appended", node, sig(lambda s, bs: s + b"\0"), "OTHER",
         "does not differ in the leaf index alone"),
        ("node index label, out of range, message also changed", node,
         lambda r, b, rows: r.update(message=flip(b["message"], 0)), "OTHER", "changes ['message', 'signature']"),
        ("indicator label, a byte appended also", ind, sig(lambda s, bs: s + b"\0"), "OTHER",
         "does not differ in the indicator byte alone"),
        ("indicator label, message also changed", ind, lambda r, b, rows: r.update(message=flip(b["message"], 0)),
         "OTHER"),
        # where a bit may be
        ("message: a bit of byte 0", "Bit flipped in the message (stateless)",
         lambda r, b, rows: r.update(message=flip(b["message"], 0)), "DECLARED"),
        ("randomizer label, last byte of R", "Bit flipped in the randomizer (stateless)",
         sig(lambda s, bs: flip(bs, 16, 7)), "DECLARED"),
        ("randomizer label, message also changed", "Bit flipped in the randomizer (stateful)",
         lambda r, b, rows: r.update(message=flip(b["message"], 0)), "OTHER"),
        ("sl_root label, first byte", "Bit flipped in the sl_root portion of the pubkey (stateless)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 16, 7)), "DECLARED"),
        ("sl_root label, last byte", "Bit flipped in the sl_root portion of the pubkey (stateful)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 31)), "DECLARED"),
        ("sl_root label, byte 15", "Bit flipped in the sl_root portion of the pubkey (stateful)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 15)), "OTHER", "the changed byte 15 is outside 16..31"),
        ("sl_root label, byte 32", "Bit flipped in the sl_root portion of the pubkey (stateful)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 32)), "OTHER"),
        ("sl_root label, message also changed", "Bit flipped in the sl_root portion of the pubkey (stateful)",
         lambda r, b, rows: r.update(message=flip(b["message"], 0)), "OTHER"),
        ("sf_root label, first byte", "Bit flipped in the sf_root portion of the pubkey (stateful)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 32)), "DECLARED"),
        ("sf_root label, last byte", "Bit flipped in the sf_root portion of the pubkey (stateless)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 47, 7)), "DECLARED"),
        ("sf_root label, byte 31", "Bit flipped in the sf_root portion of the pubkey (stateful)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 31)), "OTHER"),
        ("pk_seed label, first byte", "Bit flipped in the pk_seed portion of the pubkey (stateful)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 0)), "DECLARED"),
        ("pk_seed label, last byte", "Bit flipped in the pk_seed portion of the pubkey (stateless)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 15, 7)), "DECLARED"),
        ("pk_seed label, byte 16", "Bit flipped in the pk_seed portion of the pubkey (stateful)",
         lambda r, b, rows: r.update(pubkey=flip(b["pubkey"], 16)), "OTHER"),
        ("body label, two bits of one byte", "Bit flipped in the signature body (stateful)",
         sig(lambda s, bs: flip(flip(bs, -1, 0), -1, 1)), "OTHER", "signature: not exactly one bit changed"),
        ("body label, bit in the counter (stage)", "Bit flipped in the signature body (stateful)",
         sig(lambda s, bs: flip(bs, 19, 7)), "OTHER", "stage wots-c-sum, not sf-root"),
        ("body label, an index bit and the message changed, at the root check",
         "Bit flipped in the signature body (stateful)", index_and_message, "OTHER", "not only ['signature']",
         lambda b: S.FXMSS_HEIGHT - b["signature"][0] >= 32),
        ("XMSS auth label, layer 2", "Bit flipped in an intermediate XMSS authentication node (stateless)",
         sig(lambda s, bs: flip(bs, 1 + 16 + FS + 2 * XS + WS + 16)), "DECLARED"),
        ("XMSS auth label, layer 3", "Bit flipped in an intermediate XMSS authentication node (stateless)",
         sig(lambda s, bs: flip(bs, 1 + 16 + FS + 3 * XS + WS + 16 * 8)), "DECLARED"),
        ("XMSS auth label, a FORS auth node", "Bit flipped in an intermediate XMSS authentication node (stateless)",
         sig(lambda s, bs: flip(bs, 17 + 16)), "OTHER", "the changed bit is in fors[0].auth[0]"),
        ("XMSS auth label on a stateful base", "Empty pubkey (stateful)",
         lambda r, b, rows: r.update(comment="Bit flipped in an intermediate XMSS authentication node (stateless)",
                                     signature=flip(b["signature"], -1)), "OTHER"),
        # other fields changed too, or other lengths
        ("empty-message label, the context also changed", "Empty message changed to a nonempty message (stateless)",
         lambda r, b, rows: r.update(ctx=b"z"), "OTHER", "changes ['message', 'ctx'], not only ['message']"),
        ("empty pubkey: signature also changed", "Empty pubkey (stateless)", sig(lambda s, bs: flip(bs, -1)), "OTHER"),
        ("other pubkey: the context also changed", other_l, lambda r, b, rows: r.update(ctx=b"z"), "OTHER"),
        ("other pubkey: the pk_seed of the base", other_l, share(0), "OTHER", "shares pk_seed, sl_root or sf_root"),
        ("other pubkey: the sl_root of the base", other_l, share(16), "OTHER"),
        ("other pubkey: the sf_root of the base but its first byte", other_l, share(32, keep=False), "DECLARED"),
        ("other pubkey: the sl_root of the base but its first byte", other_l, share(16, keep=False), "DECLARED"),
        ("zero byte label, two zero bytes", "Zero byte appended to the signature (stateless)",
         sig(lambda s, bs: bs + bytes(2)), "OTHER", "the signature is not the base with 1 byte(s) appended"),
        ("zero byte label, message also changed", "Zero byte appended to the signature (stateful)",
         lambda r, b, rows: r.update(message=flip(b["message"], 0)), "OTHER"),
        ("16 bytes label, 17 appended", "16 random bytes appended to the signature (stateful)",
         sig(lambda s, bs: bs + bytes(17)), "OTHER", "not the base with 16 byte(s) appended"),
        ("empty signature: message also changed", "Empty signature (stateful)",
         lambda r, b, rows: r.update(message=flip(b["message"], 0)), "OTHER"),
        ("empty-context label, presented under the empty context", empty_ctx,
         lambda r, b, rows: r.update(ctx=b"", signature=flip(r["signature"], -1)), "OTHER",
         "the context presented is the one signed under"),
        ("empty-context label, re-signed over another message", empty_ctx,
         lambda r, b, rows: r.update(message=b"another", signature=sign(b, b"", b"another")), "OTHER",
         "not only the context and the signature"),
        ("non-empty-context label, presented under another non-empty context", full_ctx,
         lambda r, b, rows: r.update(ctx=b"zz"), "OTHER", "the context presented is not empty"),
        ("non-empty-context label, signed under the context of the base", "Bit flipped in the message (stateful)",
         lambda r, b, rows: r.update(comment=full_ctx, message=b["message"], ctx=b""), "DECLARED", None,
         lambda b: b["ctx"] == b"bitcoin"),
        ("empty-context label, presented under a context of 256 bytes", empty_ctx,
         lambda r, b, rows: r.update(ctx=bytes(256)), "OTHER", "stage ctx-length, not sf-root/wots-c-sum"),
        ("label without the path", "Empty pubkey (stateless)", lambda r, b, rows: r.update(comment="Empty pubkey"),
         "OTHER", "the label names the None path"),
        ("indicator of depth 1, index out of range", "Bit flipped in the message (stateful)",
         lambda r, b, rows: r.update(comment=ind, message=b["message"], signature=bytes([S.FXMSS_HEIGHT - 1])
                                     + b["signature"][1:]), "DECLARED", None, depth5),
    ]


def write(d, name, header, rows):
    out = io.StringIO(newline="")
    w = csv.DictWriter(out, fieldnames=header)
    w.writeheader()
    for r in rows:
        w.writerow({k: (v.hex() if isinstance(v, bytes) else v) for k, v in r.items()})
    with open(os.path.join(d, name), "wb") as f:
        f.write(out.getvalue().encode("utf-8"))


def run_main(args, summary=None):
    """(exit status, or the exception raised, and what N.main printed) for these arguments."""
    buf = io.StringIO()
    saved = os.environ.pop("GITHUB_STEP_SUMMARY", None)
    if summary:
        if os.path.exists(summary):     # main appends to it, as to the summary of a job
            os.remove(summary)
        os.environ["GITHUB_STEP_SUMMARY"] = summary
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = N.main(["negative_check.py"] + list(args))
    except Exception as e:      # a crash is a failed check, not the end of the test
        rc = "%s: %s" % (type(e).__name__, e)
    finally:
        os.environ.pop("GITHUB_STEP_SUMMARY", None)
        if saved is not None:
            os.environ["GITHUB_STEP_SUMMARY"] = saved
    return rc, buf.getvalue()


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


TABLE_ROW = re.compile(r"^(\d+) +(\d+) +(\d+) +(\d+) +(.+) \(([^()]*)\)$")
FLAGGED = re.compile(r"^(signatures_invalid/\d+) +base (\d+) +([A-Z]+) +stage \S+ +first difference \S+: (.*)$")


def table(out):
    """{label: (rows, declared, other, accepted, stages)} of the table that main prints."""
    return {m.group(5): tuple(int(m.group(k)) for k in range(1, 5)) + (m.group(6),)
            for m in map(TABLE_ROW.match, out.splitlines()) if m}


def flagged_lines(out):
    """{row id: (base, class, label, [reasons])} of the vectors that main prints as not DECLARED."""
    res, last = {}, None
    for line in out.splitlines():
        m = FLAGGED.match(line)
        if m:
            last = res[m.group(1)] = (int(m.group(2)), m.group(3), m.group(4), [])
        elif line.startswith("    ") and last is not None:
            last[3].append(line[4:])
        else:
            last = None
    return res


def layout_checks(valid):
    """parts(): the parts of every valid signature tile it, each of its size, in the order and
    number of the signature format; affected_event(): a bit flipped in a part changes first the
    value it names (impl/shrincs_diag.py)."""
    checks = []
    for k, b in enumerate(valid, 1):
        sig = b["signature"]
        ps = N.parts(sig)
        ends = [0] + [e for _, _, e in ps]
        tiled = [a for _, a, _ in ps] == ends[:-1] and ends[-1] == len(sig)
        if sig[0] == S.FXMSS_HEIGHT:
            want = [("ind", 1), ("R", 16)]
            for t in range(S.SPHX_FORS_COUNT):
                want += [("fors[%d].sk" % t, 16)]
                want += [("fors[%d].auth[%d]" % (t, j), 16) for j in range(S.SPHX_FORS_HEIGHT)]
            for L in range(S.SPHX_LAYER_COUNT):
                want += [("ht[%d].wots[%d]" % (L, i), 16) for i in range(S.WOTS_TW_CHAIN_COUNT)]
                want += [("ht[%d].auth[%d]" % (L, j), 16) for j in range(S.SPHX_XMSS_HEIGHT)]
        else:
            depth = S.FXMSS_HEIGHT - sig[0]
            want = [("ind", 1), ("R", 16), ("index", (min(depth, S.FXMSS_INDEX_BITS) + 7) // 8), ("counter", 2)]
            want += [("wots_c[%d]" % i, 16) for i in range(S.WOTS_C_CHAIN_COUNT)]
            want += [("auth[%d]" % j, 16) for j in range(depth)]
        checks.append(("layout of signatures_valid/%d: %d parts" % (k, len(ps)),
                       tiled and [(n, e - a) for n, a, e in ps] == want))
    mapping = {"ind": None, "R": None, "index": "sf.digest", "counter": "sf.wots_c_indexes",
               "wots_c[3]": "sf.wots_c_pk",
               "auth[0]": "sf.root", "fors[3].sk": "sl.fors_root[3]", "fors[9].auth[2]": "sl.fors_root[9]",
               "ht[0].wots[5]": "sl.ht[0].wots_pk", "ht[4].auth[8]": "sl.ht[4].root"}
    checks.append(("affected_event of each kind of part", all(N.affected_event(n) == v for n, v in mapping.items())))
    stateless = next(b for b in valid if b["signature"][0] == S.FXMSS_HEIGHT)
    stateful = [b for b in valid if S.FXMSS_HEIGHT - b["signature"][0] in (1, 5, 39, 255)]
    for b in [stateless] + stateful:
        sig = b["signature"]
        d0 = N.D.diagnose(b["message"], sig, b["ctx"], b["pubkey"])
        wrong = []
        for name, a, e in N.parts(sig):
            if name == "ind":      # it changes the path or the length: no value is computed alike
                continue
            if name.startswith(("fors[", "ht[")) and not re.search(r"(sk|\[[05]\]\.auth\[(0|2|8)\]|auth\[[0-2]\]"
                                                                 r"|wots\[(0|34)\]|auth\[(0|8)\])$", name):
                continue
            if sig[0] != S.FXMSS_HEIGHT and name.startswith("auth[") and 2 < int(name[5:-1]) < S.FXMSS_HEIGHT - \
                    sig[0] - 1:
                continue
            v = flip(sig, a, 7)
            got = N.D.first_divergence(d0, N.D.diagnose(b["message"], v, b["ctx"], b["pubkey"]))
            want = N.affected_event(name)
            if want is None:       # R: the digest
                want = "sl.digest" if sig[0] == S.FXMSS_HEIGHT else "sf.digest"
            if got != want:
                wrong.append("%s: %s, not %s" % (name, got, want))
        checks.append(("a bit flipped in a part of a depth-%d signature changes first the value it feeds%s"
                       % (S.FXMSS_HEIGHT - sig[0], (": " + "; ".join(wrong[:3])) if wrong else ""), not wrong))
    c = N.Case.__new__(N.Case)
    c.d, c.first = N.D.Diagnosis(False, "x", []), "v"
    checks.append(("stage_in names the stages allowed in order, and the first value expected",
                   N.stage_in(c, set("hgfedcba"), "w") == ["stage x, not a/b/c/d/e/f/g/h",
                                                           "first value that differs is v, not w"]))
    checks.append(("md_cell", N.md_cell("a|b`c\r\nd") == "`a\\|b'c  d`"
                   and N.md_cell("x" * 400) == "`%s`" % ("x" * 300)))
    return checks


def broken_base_checks(valid, invalid, base_of):
    """The first vector of each label and its base, both with the low bit of the last byte of
    the base signature flipped: the change is the same, but the base no longer verifies, so the
    inverse of the change does not give a valid signature and every vector must be flagged."""
    inverse = ("the base does not verify", "does not verify under the context it claims",
               "does not verify once the constant-sum check alone is removed")
    missed = []
    for label in dict.fromkeys(r["comment"] for r in invalid):
        k = next(i for i, r in enumerate(invalid) if r["comment"] == label)
        base, vec = dict(base_of(k)), dict(invalid[k])
        x = len(base["signature"]) - 1
        base["signature"] = flip(base["signature"], x, 7)
        if len(vec["signature"]) > x:
            vec["signature"] = flip(vec["signature"], x, 7)
        path = "stateless" if base["signature"][0] == S.FXMSS_HEIGHT else "stateful"
        try:
            cls, _, _, why = N.classify(base, vec, path)
        except Exception as e:
            cls, why = "ERROR", [repr(e)]
        if cls != "OTHER" or not any(w.startswith(inverse) or any(i in w for i in inverse) for w in why):
            missed.append("%s: %s %s" % (label, cls, why[:1]))
    # a WOTS-TW vector (the branch has none), and the base itself under a label
    k = next(i for i, r in enumerate(invalid) if r["comment"] == "Empty signature (stateless)")
    base = dict(base_of(k))
    tw = flip(tw_further(base, {2}), len(base["signature"]) - 1, 7)
    base["signature"] = flip(base["signature"], len(base["signature"]) - 1, 7)
    label = "Invalid WOTS-TW signature: correct checksum, chains not incremented correctly (stateless)"
    cls, _, _, why = N.classify(base, dict(invalid[k], comment=label, signature=tw), "stateless")
    if (cls, why) != ("OTHER", ["the base does not verify"]):
        missed.append("%s: %s %s" % (label, cls, why[:1]))
    cls, _, _, why = N.classify(base, dict(base, comment="Bit flipped in the message (stateless)"), "stateless")
    if cls != "OTHER" or why[:1] != ["changes nothing, not only ['message']"]:
        missed.append("the base itself: %s %s" % (cls, why[:1]))
    return [("every vector on a base that does not verify is flagged by its inverse%s"
             % ((": " + "; ".join(missed[:3])) if missed else ""), not missed)]


def main_checks(src, valid, invalid, starts, d, old):
    """main(): its exit status, what it prints and the summary, on the unchanged files and on
    changed ones; d is an empty directory; old the files of 1b72f16, or None."""
    checks = []
    vh = ["seckey", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"]
    ih = ["comment", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"]
    summary = os.path.join(d, "summary.md")
    names = " and ".join(("signatures_valid.csv", "signatures_invalid.csv"))
    labels = {}
    for r in invalid:
        labels[r["comment"]] = labels.get(r["comment"], 0) + 1

    # The unchanged files, with the summary.
    write(d, "signatures_valid.csv", vh, valid)
    write(d, "signatures_invalid.csv", ih, invalid)
    rc, out = run_main([d + os.sep], summary)        # the summary names the directory, without the separator
    t = table(out)
    count = "%d invalid vectors on %d valid ones: DECLARED %d, OTHER 0, ACCEPTED 0, UNKNOWN 0" % (
        len(invalid), len(valid), len(invalid))
    checks.append(("the unchanged files pass", rc == 0 and "negative vectors: OK" in out.splitlines()
                   and count in out.splitlines() and "PROBLEM" not in out and not flagged_lines(out)
                   and "documented" not in out))
    good_table = set(t) == set(labels) and all(
        t[l][:4] == (n, n, 0, 0) and sum(int(x.split()[1]) for x in t[l][4].split(", ")) == n
        and all(x.split()[0] in N.D.STAGES for x in t[l][4].split(", ")) for l, n in labels.items())
    header = "rows   declared other accepted label (stages)"
    lines = out.splitlines()
    checks.append(("its table: every label, with its rows all declared, at the stages of shrincs_diag",
                   good_table and header in lines and lines[lines.index(header) - 1] == ""))
    sm = read(summary) if os.path.exists(summary) else ""
    head = ("### Negative vectors of %s: OK\n\n%d invalid vectors: declared %d\n\n"
            "| Label | Rows | Declared | Other | First failing check |\n|---|---|---|---|---|\n"
            % (os.path.basename(d), len(invalid), len(invalid)))
    rows = "".join("| %s | %d | %d | 0 | %s |\n" % (N.md_cell(l), n, n, t.get(l, (0,) * 5)[4])
                   for l, n in labels.items())
    checks.append(("its summary", sm == head + rows + "\n"))

    # Fingerprints.
    with open(os.path.join(src, "signatures_invalid.csv"), "rb") as f:
        good = hashlib.sha256(f.read()).hexdigest()
    with open(os.path.join(d, "signatures_invalid.csv.fp"), "w") as f:
        f.write(good + "\n")
    rc, out = run_main([d])
    checks.append(("with its .fp, the unchanged file passes", rc == 0 and
                   "signatures_invalid.csv sha256 %s, signatures_invalid.csv.fp matches" % good in out))
    write(d, "signatures_invalid.csv", ih, invalid[:5] + invalid[6:])
    rc, out = run_main([d])
    checks.append(("a row removed under the .fp of the full file fails", rc == 1 and "fingerprint" in out
                   and "signatures_invalid.csv.fp is %s" % good in out))
    os.remove(os.path.join(d, "signatures_invalid.csv.fp"))

    # A row with the state_ctr of another block, its opt_rand unchanged.
    j = starts[0] + 1
    write(d, "signatures_invalid.csv", ih, [dict(r, state_ctr="99") if k == j else r for k, r in enumerate(invalid)])
    rc, out = run_main([d])
    checks.append(("a row with the state_ctr of another block fails", rc == 1 and
                   "PROBLEM: signatures_invalid/%d: opt_rand and state_ctr are not those of signatures_valid/1" % (j + 1)
                   in out.splitlines()))

    # Blocks.
    write(d, "signatures_invalid.csv", ih, [r for k, r in enumerate(invalid) if k != starts[1]])
    rc, out = run_main([d])
    checks.append(("a block without its message change fails", rc == 1 and "one block per valid row" in out))
    write(d, "signatures_invalid.csv", ih, invalid[1:2] + invalid)
    rc, out = run_main([d])
    checks.append(("a row before the first message change fails", rc == 1 and
                   "(%d blocks, %d valid rows)" % (len(valid), len(valid)) in out))
    write(d, "signatures_invalid.csv", ih, [])
    rc, out = run_main([d])
    checks.append(("no invalid row fails", rc == 1 and "(0 blocks, %d valid rows)" % len(valid) in out))
    write(d, "signatures_invalid.csv", ih, invalid)
    write(d, "signatures_valid.csv", vh, valid[:-1])
    rc, out = run_main([d])
    checks.append(("a valid row removed fails", rc == 1 and "(%d blocks, %d valid rows)" % (len(valid), len(valid) - 1)
                   in out))

    # Two blocks (the first stateful and the first stateless one), with a vector that verifies,
    # one of an unknown label, one with the opt_rand of another block, one for each category of
    # one path on a base of the other, and a valid signature that does not verify.
    sf = 0
    sl = next(k for k, v in enumerate(valid) if v["signature"][0] == S.FXMSS_HEIGHT)
    blocks = [list(invalid[starts[k]:starts[k + 1] if k + 1 < len(starts) else len(invalid)]) for k in (sf, sl)]
    blocks = [[dict(r) for r in b] for b in blocks]
    one_path = {"Incorrect WOTS+C counter: no longer maps to the index set of the signed chains (stateless)": (1, 1),
                "Invalid WOTS+C signature: correct target sum, chains not incremented correctly (stateless)": (1, 2),
                "Invalid FXMSS node index (stateless)": (1, 3),
                "Bit flipped in the first FORS preimage (stateful)": (0, 1),
                "Bit flipped in an intermediate XMSS authentication node (stateful)": (0, 2),
                "Invalid WOTS-TW signature: correct checksum, chains not incremented correctly (stateful)": (0, 3)}
    for label, (blk, j) in one_path.items():
        blocks[blk][j]["comment"] = label
    at = lambda blk, label: next(j for j, r in enumerate(blocks[blk]) if r["comment"] == label)
    acc, opt = at(0, "Bit flipped in the signature body (stateful)"), at(0, "Bit flipped in the randomizer (stateful)")
    unk = at(1, "Empty signature (stateless)")
    blocks[0][acc]["signature"] = valid[sf]["signature"]    # verifies
    blocks[0][opt]["opt_rand"] = "00" * 16                  # DECLARED, but not of its block
    blocks[1][unk]["comment"] = "Something new (stateless)"
    rows = blocks[0] + blocks[1]
    rid = lambda blk, j: "signatures_invalid/%d" % (j + 1 + (len(blocks[0]) if blk else 0))
    write(d, "signatures_valid.csv", vh, [valid[sf], valid[sl]])
    write(d, "signatures_invalid.csv", ih, rows)
    rc, out = run_main([d], summary)
    fl = flagged_lines(out)
    want = {rid(blk, j): (blk + 1, "OTHER", label) for label, (blk, j) in one_path.items()}
    want[rid(0, acc)] = (1, "ACCEPTED", blocks[0][acc]["comment"])
    want[rid(1, unk)] = (2, "UNKNOWN", "Something new (stateless)")
    checks.append(("the vectors not DECLARED are printed with their row, base, class and label",
                   {k: v[:3] for k, v in fl.items()} == want))
    checks.append(("and their reasons", fl.get(rid(0, acc), [0] * 4)[3] == ["the vector verifies"] and
                   fl.get(rid(1, unk), [0] * 4)[3] == ["no category for the label 'Something new'"]))
    flagged = {}
    for k in sorted(want, key=lambda x: int(x.split("/")[1])):
        flagged[want[k][2]] = flagged.get(want[k][2], 0) + 1
    problems = []
    for blk, j in sorted(set(one_path.values()) | {(0, opt)}):
        problems.append("%s: opt_rand and state_ctr are not those of signatures_valid/1" % rid(0, opt) if (blk, j) ==
                        (0, opt) else "%s: a %s category on a %s base" % (rid(blk, j), ("stateless", "stateful")[blk],
                                                                          ("stateful", "stateless")[blk]))
    problems += ["1 invalid vector(s) verify", "vectors not DECLARED: %s; expected none" % flagged]
    got = [l[len("PROBLEM: "):] for l in out.splitlines() if l.startswith("PROBLEM: ")]
    checks.append(("the problems are printed: opt_rand of another block, a category of the other path, a vector"
                   " that verifies, the vectors not DECLARED", rc == 1 and got == problems))
    n_decl = len(rows) - len(want)
    checks.append(("and the count and the verdict", "%d invalid vectors on 2 valid ones: DECLARED %d, OTHER 6, "
                   "ACCEPTED 1, UNKNOWN 1" % (len(rows), n_decl) in out.splitlines()
                   and out.splitlines()[-1] == "negative vectors: FAILED"))
    t = table(out)
    body = blocks[0][acc]["comment"]
    n_body = sum(r["comment"] == body for r in rows)
    checks.append(("its table counts the vectors not DECLARED", t.get(body, ())[:4] == (n_body, n_body - 1, 0, 1)
                   and t.get("Something new (stateless)", ())[:4] == (1, 0, 1, 0)))
    sm = read(summary) if os.path.exists(summary) else ""
    checks.append(("its summary: the verdict, the counts, the rows and the problems",
                   sm.startswith("### Negative vectors of %s: FAILED\n\n%d invalid vectors: declared %d, other 6, "
                                 "accepted 1, unknown 1\n\n" % (os.path.basename(d), len(rows), n_decl))
                   and "| %s | %d | %d | 1 | %s |\n" % (N.md_cell(body), n_body, n_body - 1,
                                                         t.get(body, "?" * 5)[4]) in sm
                   and "| %s | 1 | 0 | 1 | " % N.md_cell("Something new (stateless)") in sm
                   and sm.endswith("".join("\n**%s**\n" % N.md_cell(p) for p in problems) + "\n")))
    # One label at two stages, the alphabetically later one first: both tables sort them.
    two = [dict(r) for r in blocks[0]]
    two[at(0, "Bit flipped in the pk_seed portion of the pubkey (stateful)")]["comment"] = "Empty signature (stateful)"
    write(d, "signatures_valid.csv", vh, [valid[sf]])
    write(d, "signatures_invalid.csv", ih, two)
    rc, out = run_main([d], summary)
    sm = read(summary) if os.path.exists(summary) else ""
    stages = table(out).get("Empty signature (stateful)", ("",) * 5)[4]
    checks.append(("the stages of a label are sorted, in the table and in the summary",
                   stages == "empty-signature 1, wots-c-sum 1" and "| 2 | 1 | 1 | %s |\n" % stages in sm))
    bad_valid = dict(valid[sf], signature=flip(valid[sf]["signature"], -1))
    write(d, "signatures_valid.csv", vh, [bad_valid, valid[sl]])
    rc, out = run_main([d])
    checks.append(("a valid signature that does not verify fails", rc == 1 and
                   "PROBLEM: signatures_valid/1 does not verify" in out.splitlines()))
    write(d, "signatures_valid.csv", vh, valid)
    write(d, "signatures_invalid.csv", ih, invalid)

    # Usage.
    usage = __import__("negative_check").__doc__.strip().split("\n\n")[1]
    for args in ([], ["--known"], ["--known", "unknown-state", d], ["-k", "1b72f16", d], [d, d], ["-x"],
                 ["--known", "1b72f16", d, d]):
        rc, out = run_main(args)
        checks.append(("usage error %s" % args, rc == 2 and out.strip() == usage))
    rc, out = run_main([os.path.join(d, "missing")])
    checks.append(("a directory without the files", rc == 2 and out.strip() == "negative_check.py: %s does not hold %s"
                   % (os.path.join(d, "missing"), names)))
    rc, out = run_main(["--known", "1b72f16", d], summary)
    sm = read(summary) if os.path.exists(summary) else ""
    checks.append(("--known 1b72f16 on the files of b53ebe2 fails", rc == 1 and ": FAILED\n" in sm
                   and "documented" not in sm and
                   "PROBLEM: vectors not DECLARED: none; expected {'%s': 3}" % next(iter(N.KNOWN["1b72f16"]))
                   in out.splitlines() and "exactly those documented" not in out))
    p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "negative_check.py")], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, universal_newlines=True)
    checks.append(("run as a script, a usage error exits 2", p.returncode == 2 and p.stderr.strip() == usage))

    # 1b72f16: its 3 WOTS-TW vectors change the chains of the five layers.
    if old:
        tw = next(iter(N.KNOWN["1b72f16"]))
        rc, out = run_main(["--known", "1b72f16", old], summary)
        fl = flagged_lines(out)
        sm = read(summary) if os.path.exists(summary) else ""
        checks.append(("--known 1b72f16: its 3 WOTS-TW vectors, flagged for the chains of the five layers",
                       rc == 0 and sorted(v[1:3] for v in fl.values()) == [("OTHER", tw)] * 3 and all(
                           re.search(r"alone: [1-9]\d* parts in the WOTS-TW signatures of layers 0, 1, 2, 3, 4$",
                                     v[3][0])
                           for v in fl.values())
                       and "the vectors not DECLARED are exactly those documented for 1b72f16" in out.splitlines()))
        checks.append(("--known 1b72f16: its summary", ": OK\n\n" in sm and "(documented for 1b72f16)\n" in sm
                       and "| %s | 3 | 0 | 3 |" % N.md_cell(tw) in sm))
        old_valid = N.read_csv(os.path.join(old, "signatures_valid.csv"))
        old_invalid = N.read_csv(os.path.join(old, "signatures_invalid.csv"))
        k = next(i for i, r in enumerate(old_invalid) if r["comment"] == tw)
        write(d, "signatures_valid.csv", vh, old_valid)
        write(d, "signatures_invalid.csv", ih, old_invalid[:k] + old_invalid[k + 1:])
        rc, out = run_main(["--known", "1b72f16", d])
        checks.append(("--known 1b72f16 with one of its WOTS-TW vectors removed fails", rc == 1))
    return checks


def main(argv):
    if len(argv) not in (2, 3) or any(a.startswith("-") for a in argv[1:]):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    src = argv[1]
    old = argv[2] if len(argv) == 3 else None
    valid = N.read_csv(os.path.join(src, "signatures_valid.csv"))
    invalid = N.read_csv(os.path.join(src, "signatures_invalid.csv"))
    starts = [i for i, r in enumerate(invalid) if N.split_label(r["comment"])[0] in N.MESSAGE_CHANGES]
    base_of = lambda i: valid[max(k for k, s in enumerate(starts) if s <= i)]
    path_of = lambda b: "stateless" if b["signature"][0] == S.FXMSS_HEIGHT else "stateful"
    problems, n = [], 0
    for name, label, change, expected, *opt in cases():
        n += 1
        want_why = opt[0] if opt else None
        pick = opt[1] if len(opt) > 1 else (lambda b: True)
        i = next(k for k, r in enumerate(invalid) if r["comment"] == label and pick(base_of(k)))
        base, row = base_of(i), dict(invalid[i])
        try:
            change(row, base, invalid)
            cls, stage, first, why = N.classify(base, row, path_of(base))
        except Exception as e:       # a crash is a miss, not the end of the test
            cls, why = "ERROR", ["%s: %s" % (type(e).__name__, e)]
        ok = cls == expected and (want_why is None or any(want_why in w for w in why))
        print("%-4s %-56s %-9s %s" % ("ok" if ok else "MISS", name, cls, (why or [""])[0][:90]))
        if not ok:
            problems.append("%s: %s, expected %s%s" % (name, cls, expected,
                                                       "" if want_why is None else " (%s)" % want_why))
    checks = layout_checks(valid) + broken_base_checks(valid, invalid, base_of)
    with tempfile.TemporaryDirectory() as d:
        checks += main_checks(src, valid, invalid, starts, d, old)
    for name, ok in checks:
        n += 1
        print("%-4s %s" % ("ok" if ok else "MISS", name))
        if not ok:
            problems.append(name)
    print("negative_check test: %s" % ("OK (%d cases)" % n if not problems else "%d of %d not flagged" % (len(problems), n)))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
