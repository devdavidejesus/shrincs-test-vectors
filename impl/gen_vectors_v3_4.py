"""
gen_vectors_v3_4.py -- the cases added in version 3.4 of the vectors.

Called by gen_vectors.py after the cases of the earlier versions; every
version 3.4 case is a verification case appended at the end of its section,
and no earlier case changes (tools/version_diff.py --appended checks this).
Each case catches a fault of a verifier that no earlier case of this
repository catches; ci/fault_check.py plants the faults and checks that.

The faults come from the list that Bortlesboat posted on SHRINCS/shrincs-bip#144
on 2026-12-22 (the comparison of the root, the value that a failed check
returns, sf_root = zeros(16) and the indicator 255), with variants added
here: on the other root, on 15 bytes and on the last bytes. The cases are built here, from fixed labels.

The idea of most cases: sf_root and sl_root are inputs of the message digest,
but the root that the verifier recomputes from a correctly signed digest
depends only on the WOTS keys and the authentication path. The holder of the
secret key can therefore choose the root written in the public key and sign
for that public key: every check up to the last one passes, the recomputed
root is still the root of the tree, and only the final comparison sees that
the public key holds another value. That value can share any chosen part with
the root of the tree.

What is added (key material of the synthetic cases of version 1, leaf [5, 252]
unless said otherwise):
  * a root in the public key that differs from the recomputed one only in its
    first bit, or only in its last bit; that starts, like it, with a zero byte;
    whose two halves have the same XOR; or that is the other root of the key:
    for sf_root and sl_root;
  * a public key with sf_root = zeros(16), or sl_root = zeros(16), the value
    BIP-363 suggests to disable a component: with a valid signature of the
    other component, and with signatures of the disabled one that fail at the
    constant sum, at the leaf index range or at the length. A verifier whose
    failed check returns an all-zero root, instead of rejecting, accepts the
    latter, which anyone can make;
  * a stateful signature body of depth 0 behind the indicator 255, on a key
    whose sf_root is the WOTS+C public key of that leaf.
"""
import shrincs_indep as S
import gen_vectors_v2 as V2

VERSION = "3.4"
PREFIX = "v3.4"                 # derivation labels and verification ids of this version
SEED_LABEL = "seed/synthetic"   # as in version 1
SHAPE_BYTE, DEPTH_BYTE = 2, 7   # in the PRF ADRS, as in the synthetic cases of version 1
LEAF_INDEX, LEAF_HEIGHT = 5, 252
MESSAGE, CONTEXT = b"synthetic", b"ctx"
ZERO = bytes(16)
FIRST_BIT, LAST_BIT = b"\x80" + bytes(15), bytes(15) + b"\x01"
# The first label of its series whose root starts with a zero byte (found by trying 0, 1, 2, ...).
SF_ZERO_BYTE_TRY = 562
SL_ZERO_BYTE_TRY = 434


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


class Builder:
    """Signs with the synthetic key for a public key whose roots are chosen."""

    def __init__(self):
        seed = V2.bytes_n(SEED_LABEL, 48)
        self.sk_seed, self.sk_prf, self.pk_seed = seed[:16], seed[16:32], seed[32:]
        self.hs = S._Hasher(self.pk_seed)
        self.sl_root = self.sl_tree(self.sk_seed)

    def sl_tree(self, sk_seed):
        return S.xmss_tree_levels(self.hs, sk_seed, S.SPHX_LAYER_COUNT - 1, 0)[S.SPHX_XMSS_HEIGHT][0]

    def sf_tree(self, height, index, path):
        leaf = S.wots_c_pubkey_gen(self.hs, self.sk_seed, height, index, SHAPE_BYTE, DEPTH_BYTE)
        return S._climb(self.hs, leaf, index, path,
                        lambda lvl, pi: S.adrs(height + lvl + 1, pi, S.SF_FXMSS_TREE))

    def stateful(self, height, index, path, sf_root, sl_root, bad_counter=False):
        """(public key, signature): correct in everything for the roots given."""
        bound = b"\x00" + bytes([len(CONTEXT)]) + CONTEXT + sl_root + MESSAGE
        R = S.PRF_msg_sf(self.sk_prf, self.pk_seed, height, index, bound)
        digest = S.H_msg_sf(R, self.pk_seed, sf_root, height, index, bound)
        w = S.wots_c_sign(self.hs, digest, self.sk_seed, height, index, SHAPE_BYTE, DEPTH_BYTE)
        assert not isinstance(w, S.Err)
        if bad_counter:         # the next counter that misses the constant sum
            c = next(x for x in range(int.from_bytes(w[:2], "big") + 1, 2**16)
                     if S.wots_c_map_digest(self.hs, digest, height, index, x) is None)
            w = c.to_bytes(2, "big") + w[2:]
        width = S._leaf_index_width(S.FXMSS_HEIGHT - height)
        sig = bytes([height]) + R + index.to_bytes(width, "big") + w + b"".join(path)
        return self.pk_seed + sl_root + sf_root, sig

    def stateless(self, sk_seed, sf_root, sl_root):
        body = S.slh_dsa_sign(sf_root + MESSAGE, CONTEXT, sk_seed, self.sk_prf, self.pk_seed, sl_root, None)
        return self.pk_seed + sl_root + sf_root, bytes([S.FXMSS_HEIGHT]) + body


def add_v3_4(V, tm):
    V["meta"]["version"] = VERSION
    hx, bytes_n = V2.hx, V2.bytes_n
    b = Builder()
    h, li = LEAF_HEIGHT, LEAF_INDEX
    path = [bytes_n(PREFIX + "/path/%d" % j, 16) for j in range(S.FXMSS_HEIGHT - h)]
    root = b.sf_tree(h, li, path)
    other8, other16 = bytes_n(PREFIX + "/other8", 8), bytes_n(PREFIX + "/other16", 16)

    # a tree whose root starts with a zero byte: only the last path node changes
    def sf_try(n):
        return path[:-1] + [bytes_n(PREFIX + "/sf-zero-byte/%d" % n, 16)]

    path0 = sf_try(SF_ZERO_BYTE_TRY)
    root0 = b.sf_tree(h, li, path0)
    sk0 = bytes_n(PREFIX + "/sl-zero-byte/%d" % SL_ZERO_BYTE_TRY, 16)
    sl0 = b.sl_tree(sk0)
    assert root0[0] == sl0[0] == 0
    zero_other = b"\x00" + other16[1:]
    leaf0 = b.sf_tree(S.FXMSS_HEIGHT, 0, [])

    def sf(p, sf_root, sl_root=b.sl_root, index=li, bad_counter=False):
        sf_root = root if sf_root is None else sf_root
        return tm("sign-sf", b.stateful, h, index, p, sf_root, sl_root, bad_counter)

    def sl(sf_root, sl_root, sk_seed=b.sk_seed):
        return tm("sign-sl", b.stateless, sk_seed, sf_root, sl_root)

    # the bases of the failures under a root of zeros(16); they fail only at the last comparison
    pkz, sigz = sf(path, ZERO)
    pkz2, sigz2 = sl(other16, ZERO)
    where = "leaf [%d, %d], path nodes bytes_n('%s/path/j', 16)" % (li, h, PREFIX)
    accepts = "a verifier that %s accepts it"
    cases = [
        # (name, (pubkey, signature), stage or "ok", what the case is, which verifier it catches)
        ("sf-root-zeros-stateless", sl(ZERO, b.sl_root), "ok",
         "valid stateless signature on a public key with sf_root = zeros(16)",
         "accepted: BIP-363 allows this value to disable the stateful component, and shrincs_verify gives it no "
         "special meaning"),
        ("sl-root-zeros-stateful", sf(path, None, sl_root=ZERO), "ok",
         "valid stateful signature, %s, on a public key with sl_root = zeros(16)" % where,
         "accepted: BIP-363 allows this value to disable the stateless component, and shrincs_verify gives it no "
         "special meaning"),
        ("sf-root-first-bit", sf(path, _xor(root, FIRST_BIT)), "sf-root",
         "stateful signature, %s; the sf_root of the public key is the recomputed root with its first bit flipped" % where,
         accepts % "leaves out the first byte"),
        ("sl-root-first-bit", sl(other16, _xor(b.sl_root, FIRST_BIT)), "sl-root",
         "stateless signature; the sl_root of the public key is the recomputed root with its first bit flipped",
         accepts % "leaves out the first byte"),
        ("sf-root-last-bit", sf(path, _xor(root, LAST_BIT)), "sf-root",
         "stateful signature, %s; the sf_root of the public key is the recomputed root with its last bit flipped" % where,
         accepts % "compares only the first bytes, 8 for example,"),
        ("sl-root-last-bit", sl(other16, _xor(b.sl_root, LAST_BIT)), "sl-root",
         "stateless signature; the sl_root of the public key is the recomputed root with its last bit flipped",
         accepts % "compares only the first bytes, 8 for example,"),
        ("sf-root-zero-byte", sf(path0, zero_other), "sf-root",
         "stateful signature, leaf [%d, %d], last path node bytes_n('%s/sf-zero-byte/%d', 16); the recomputed root and "
         "the sf_root of the public key both start with 0x00 and differ after it" % (li, h, PREFIX, SF_ZERO_BYTE_TRY),
         accepts % "compares the roots as C strings"),
        ("sl-root-zero-byte", sl(other16, zero_other, sk0), "sl-root",
         "stateless signature with sk_seed = bytes_n('%s/sl-zero-byte/%d', 16); the recomputed root and the sl_root of "
         "the public key both start with 0x00 and differ after it" % (PREFIX, SL_ZERO_BYTE_TRY),
         accepts % "compares the roots as C strings"),
        ("sf-root-xor-halves", sf(path, _xor(root, other8 * 2)), "sf-root",
         "stateful signature, %s; both halves of the sf_root of the public key are those of the recomputed root XOR the "
         "same 8 bytes" % where,
         accepts % "compares the XOR of the two halves"),
        ("sl-root-xor-halves", sl(other16, _xor(b.sl_root, other8 * 2)), "sl-root",
         "stateless signature; both halves of the sl_root of the public key are those of the recomputed root XOR the "
         "same 8 bytes",
         accepts % "compares the XOR of the two halves"),
        ("sf-root-in-sl-root", sf(path, other16, sl_root=root), "sf-root",
         "stateful signature, %s; the recomputed root is the sl_root of the public key, not its sf_root" % where,
         accepts % "takes either root of the key"),
        ("sl-root-in-sf-root", sl(b.sl_root, other16), "sl-root",
         "stateless signature; the recomputed root is the sf_root of the public key, not its sl_root",
         accepts % "takes either root of the key"),
        ("zeros-wots-c-sum", sf(path, ZERO, bad_counter=True), "wots-c-sum",
         "stateful signature on a public key with sf_root = zeros(16); its WOTS+C counter misses the constant sum",
         accepts % "goes on with an all-zero root after this failure"),
        ("zeros-index-range", sf(path, ZERO, index=2**(S.FXMSS_HEIGHT - h)), "sf-index-range",
         "stateful signature on a public key with sf_root = zeros(16), signed at leaf index 2**3 at depth 3, out of range",
         accepts % "goes on with an all-zero root after this failure"),
        ("zeros-length", (pkz, sigz + b"\x00"), "sf-length",
         "stateful signature on a public key with sf_root = zeros(16), followed by one 0x00 byte",
         accepts % "goes on with an all-zero root after this failure"),
        ("zeros-stateless-length", (pkz2, sigz2 + b"\x00"), "sl-length",
         "stateless signature on a public key with sl_root = zeros(16), followed by one 0x00 byte",
         accepts % "goes on with an all-zero root after this failure"),
        ("indicator-255-depth-0", tm("sign-sf", b.stateful, S.FXMSS_HEIGHT, 0, [], leaf0, b.sl_root), "sl-length",
         "indicator 255 with the body of a stateful signature at leaf depth 0 (no index, no path) on a public key whose "
         "sf_root is that WOTS+C public key",
         accepts % "reads the indicator 255 with a length other than the stateless one as leaf height 255, "
         "without the minimum length of a stateful signature,"),
    ]
    assert V2.reject_stage(MESSAGE, sigz, CONTEXT, pkz) == "sf-root"
    assert V2.reject_stage(MESSAGE, sigz2, CONTEXT, pkz2) == "sl-root"
    seen = {(v["pubkey"], v["signature"]) for v in V["verify"]}
    ids = []
    for name, (pk, sig), stage, what, why in cases:
        ok = stage == "ok"
        assert len(pk) == 48 and V2.reject_stage(MESSAGE, sig, CONTEXT, pk) == stage, name
        assert S.shrincs_verify(MESSAGE, sig, CONTEXT, pk) is ok, name
        assert (hx(pk), hx(sig)) not in seen, name
        vid = "verify-%s-%s-%s" % ("ok" if ok else "bad", PREFIX, name)
        text = "%s; %s" % (what, why) if ok else "%s; rejected at %s: %s" % (what, stage, why)
        V["verify"].append({"id": vid, "pubkey": hx(pk), "message": hx(MESSAGE), "ctx": hx(CONTEXT),
                            "signature": hx(sig), "expected": ok, "comment": text})
        ids.append(vid)
    return {"summary": {"verify_only": ids}}
