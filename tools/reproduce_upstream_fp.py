#!/usr/bin/env python3
"""Regenerate the CSV test vectors that SHRINCS/shrincs-bip commits as fingerprints,
with impl/shrincs_indep.py, and compare their SHA-256 with the committed values.

Usage:  python3 -I tools/reproduce_upstream_fp.py [--branch | --branch-1b72f16 | --pr170 | --rule64] [OUTPUT_DIR]

The SHRINCS repository commits only vectors/<name>.csv.fp, the SHA-256 of each CSV
written by its tools/gen_test_vectors.py. The inputs and CSV layout here follow
that generator (read as text, never run); the expected fingerprints are the
committed ones. With OUTPUT_DIR, the CSV files are written there.

  (default)  main since 74180e3 (2026-12-15, the merge of SHRINCS/shrincs-bip#167, BIP-363
             with the 32-bit FXMSS index), unchanged at 72c56c1 (2026-12-18):
               keygen.csv.fp             bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a
               signatures_valid.csv.fp   7db1e21015b7bba6b8b70dc9e547038472ef9c86644086ffaf93d5c8154cd279
  --branch   the negative-test-vectors branch at b53ebe2 (SHRINCS/shrincs-bip#144,
             2026-12-18): 15 valid signatures (the 12 of 1b72f16 below, a 255-byte
             context on each path and a stateless empty message) and 275 invalid ones
             built from them, 19 on each stateful and 17 on each stateless signature;
             keygen.csv is the same as on main:
               keygen.csv.fp             bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a
               signatures_valid.csv.fp   369a02b90c6d2831a4ea550f35850f88bf7f16d3dcb2a070f8bcb23a5cae0f34
               signatures_invalid.csv.fp 2a6b60b428ebdda4e5c220216e369fdcf80641500eebece379e208941b6621be
  --branch-1b72f16
             the same branch at 1b72f16, its head from its rewrite on 2026-12-18 on the
             32-bit main (cd5a7f9) until b53ebe2: 12 valid signatures (the 6 of main,
             UXMSS depth 32, 40 and 64, a 7-byte context, two stateless ones with
             opt_rand, one of them with a long message) and 180 invalid ones. Kept
             because ci/negative_check.py must still flag its 3 WOTS-TW vectors, which
             b53ebe2 replaced (ad8b78b):
               keygen.csv.fp             bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a
               signatures_valid.csv.fp   89f3ba1fff8e30bcb008b0718bfd2f2581f3c490b8a9c0d6f8f93b31efbc8827
               signatures_invalid.csv.fp 818629456fb8b4baa25eb069baaa14a024486ed633032264eb1b57f9ed4fd80c
  --pr170    SHRINCS/shrincs-bip#170 at 1ad8847 (2026-12-12, not in main): one stateful
             signature made with the second WOTS+C counter that reaches the constant
             sum, which a verifier must accept and the signer does not produce:
               signatures_verify_only.csv.fp 07d15cacba8027614480834cdcb33b35bf1dab4124a42ba5fb4da4cf3b258e97
  --rule64   under the 64-bit FXMSS index used before BIP-363 (gen_vectors_v3.rule64),
             the fingerprints committed under that rule:
               main from c08ba91 (2026-12-10) to e53fecc, the last commit before #167
               was merged: keygen.csv.fp as above,
               signatures_valid.csv.fp   d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a
               negative-test-vectors at eec73d1 (2026-12-11; the branch was rewritten
               since and no branch of the remote holds that commit), which added UXMSS
               depth 32, 40 and 64, and 140 invalid signatures built on the 9 valid ones
               in the same categories as at 1b72f16 (written to OUTPUT_DIR/eec73d1/):
               signatures_valid.csv.fp   7bb32efe92b6e2f54fceb21a0cba7c570c4c67b7891a3e15cd5473a3fdde179b
               signatures_invalid.csv.fp 9340b708a3a6e8b9eacd75416ea1ae9b19f0512b7176f31d8ed0af439b0f6a06
             Matching them shows that the 64-bit model used by ci/rules.py signs exactly
             as that rule did.

Some invalid signatures are signed by monkey-patched code upstream; the same
changes are made here to impl/shrincs_indep.py. At b53ebe2, two categories (20
signatures): the WOTS+C chain iterator goes one step further (clamped to the
last chain index), and WOTS+C grinding takes the first counter whose indexes do
NOT reach the constant sum. At 1b72f16 and eec73d1, a third one: the WOTS-TW
chain iterator goes one step further too, and the hypertree signs each layer's
root as recomputed from the signature below it (FIPS 205 ht_sign;
shrincs_indep.hypertree_sign uses the root of the tree and checks that both
agree, which the over-iterated chains would trip).
The exit status is 0 if every fingerprint matches, 1 otherwise, 2 on a usage error.
"""
import collections, contextlib, csv, hashlib, importlib.util, io, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("shrincs_indep", os.path.join(HERE, "..", "impl", "shrincs_indep.py"))
S = importlib.util.module_from_spec(spec); sys.modules["shrincs_indep"] = S; spec.loader.exec_module(S)
sys.path.insert(0, os.path.join(HERE, "..", "impl"))
import gen_vectors_v3 as V3   # noqa: E402  (uses the module loaded above)
sha = lambda b: hashlib.sha256(b).digest()

KEYGEN = [(b"bxmss-5", True, 5), (b"bxmss-8", True, 8), (b"uxmss-5", False, 5),
          (b"uxmss-6", False, 6), (b"uxmss-8", False, 8), (b"uxmss-255", False, 255)]
SK_U6 = bytes.fromhex("9808b8a20a3985fe718939c9346d8965d46620508f040f53774de8070795a061"
                      "759a6b5e090187b5ec68cd47e03b7339b001fdf281e15e0cdf8f43c54ebc8a96"
                      "000608aaad9493ab2c607c3c3addfa746b6b")
SK_B5 = bytes.fromhex("659f1db58b8e2d879fc3915ba778c93b62262cbc144bf4707d0705780ba2e2e8"
                      "fd88bc133af444b91aa77bcd01bd27dda8750154f486a3e00a563d51d96729ad"
                      "0105d5dab9e1d2e67006791e40f0a8e5f1a9")
SK_U255 = bytes.fromhex("da5224d25101b32ec768fe5d206ec439c1fd6eedad5b4f07ead77a8a36b1158b"
                        "18c9d2e2458f0582e6c6b00c8730d32e4f1e1570c8dba6513f40863fb1182bd0"
                        "00ff3f9abe47a311611b9c19528571e21f23")
SK_U32 = bytes.fromhex("849f3f161d4492431accc55c6995c4a78ea6f0af01653da4121c330c7ec89543"
                       "50cc83a3f94c1e06d1922f7c1996bf5114dabe85ae3da81d17155287a1c2fcbe"
                       "00206d93d9b1632dd13f8c7192bb8a18d596")
SK_U40 = bytes.fromhex("27c470e262300e8f3f88e4b33bf3b82ff92984497cdb286c85c3107ab688f7db"
                       "88292ea25cfb71cf06d546aec38567421c2f2a1da29afeab06f9d2c80f5dbe96"
                       "00289ce7352723337a445135a110db1f6447")
SK_U64 = bytes.fromhex("0b01ada39bf4d6d322fb8159223a54c1969732cf7b0fe111e163401dfd3a8273"
                       "bd3f0d7282ea1c003115b57b430cdfe9c917df70edaa0dfe211fce230f48236f"
                       "0040066d76ceae7231b4bc3417776170d265")
SK_U8 = bytes.fromhex("3edbbe89d5b82d9d2f89bdcdf480aab8a8de3d78576b7c58e652e26211ab0fbd"
                      "2080979af8391a86a5ddcd3b9701474b0f1c1fdeba71a47d117eb9d6331af294"
                      "000898115f44cc415dd6729a5c628b9ba208")
SK_U8_SL = bytes.fromhex("e4daa18d4d3d8f7cfe6104fe5aabb2693ac6fb705fa74d891ea82c91363aa8a6"
                         "84c511b51848a5d57d3114a2aa8c84b6ef6fb9bb2f0fdbb52d01a406deed9c2a"
                         "0008760f261e1f8153883e04df63f7e5e0b8")
OPT_RAND = bytes.fromhex("dbb99b54a5145b965c91d4ef4f9dd411")
# Two adjacent literals upstream, joined without a space ("interfere" "with").
LONG_MSG = (b"hello this is a very long message and i hope it does not interfere"
            b"with the way message hashing works in SHRINCS or anything")

Sign = collections.namedtuple("Sign", "message ctx seckey state_ctr opt_rand")


def hello(sk, ctr):
    return Sign(b"hello", b"", sk, ctr, None)


# SIGNATURES_VALID_TEST_VEC_INPUTS of the upstream generator, in its order.
SIGN_MAIN = [hello(SK_U6, 0), hello(SK_U6, 2), hello(SK_B5, 22), hello(SK_U6, None),
             hello(SK_U255, 64), hello(SK_U255, 254)]
SIGN_EEC73D1 = SIGN_MAIN[:4] + [hello(SK_U32, 30), hello(SK_U40, 38), hello(SK_U64, 62)] + SIGN_MAIN[4:]
SIGN_1B72F16 = SIGN_EEC73D1 + [Sign(b"hello", b"bitcoin", SK_U8, 0, None),
                               Sign(b"hello", b"", SK_U8_SL, None, OPT_RAND),
                               Sign(LONG_MSG, b"", SK_U8_SL, None, OPT_RAND)]
SIGN_B53EBE2 = SIGN_1B72F16 + [Sign(b"hello", b"x" * 255, SK_U8_SL, 0, None),
                               Sign(b"hello", b"x" * 255, SK_U8_SL, None, None),
                               Sign(b"", b"", SK_U8_SL, None, None)]

KEYGEN_FP = "bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a"
EXPECTED = {"keygen.csv": KEYGEN_FP,
            "signatures_valid.csv": "7db1e21015b7bba6b8b70dc9e547038472ef9c86644086ffaf93d5c8154cd279"}
EXPECTED_BRANCH = {"keygen.csv": KEYGEN_FP,
                   "signatures_valid.csv": "369a02b90c6d2831a4ea550f35850f88bf7f16d3dcb2a070f8bcb23a5cae0f34",
                   "signatures_invalid.csv": "2a6b60b428ebdda4e5c220216e369fdcf80641500eebece379e208941b6621be"}
EXPECTED_1B72F16 = {"keygen.csv": KEYGEN_FP,
                    "signatures_valid.csv": "89f3ba1fff8e30bcb008b0718bfd2f2581f3c490b8a9c0d6f8f93b31efbc8827",
                    "signatures_invalid.csv": "818629456fb8b4baa25eb069baaa14a024486ed633032264eb1b57f9ed4fd80c"}
EXPECTED_PR170 = {"signatures_verify_only.csv": "07d15cacba8027614480834cdcb33b35bf1dab4124a42ba5fb4da4cf3b258e97"}
EXPECTED_RULE64 = {"keygen.csv": KEYGEN_FP,
                   "signatures_valid.csv": "d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a"}
EXPECTED_EEC73D1 = {"signatures_valid.csv": "7bb32efe92b6e2f54fceb21a0cba7c570c4c67b7891a3e15cd5473a3fdde179b",
                    "signatures_invalid.csv": "9340b708a3a6e8b9eacd75416ea1ae9b19f0512b7176f31d8ed0af439b0f6a06"}


def flip_bit(data, i):
    if not 0 <= i < 8 * len(data):      # as upstream since b53ebe2
        raise ValueError("bit index %d out of range for %d bytes" % (i, len(data)))
    m = bytearray(data)
    m[i // 8] ^= 0x80 >> (i % 8)
    return bytes(m)


def write_csv(header, rows):
    out = io.StringIO(newline="")
    w = csv.writer(out)
    w.writerow(header)
    w.writerows(rows)
    return out.getvalue().encode("utf-8")


def h(b):
    return "" if b is None else b.hex()


def keygen_csv():
    rows = []
    for seed, balanced, depth in KEYGEN:
        structure = bytes([1 if balanced else 0, depth])
        derived = sha(seed + b"1") + sha(seed + b"2")
        r = S.shrincs_keygen(derived[:48], structure)
        assert not isinstance(r, S.Err), r
        sk, pk = r
        rows.append([derived[:48].hex(), structure.hex(), sk.hex(), pk.hex()])
    return write_csv(["seed", "structure", "seckey", "pubkey"], rows)


def sign(inp):
    sig = S.shrincs_sign(inp.message, inp.ctx, inp.seckey, inp.state_ctr, inp.opt_rand)
    assert not isinstance(sig, S.Err), sig
    # the component used must be the one requested (upstream checks the same)
    assert (sig[0] == S.FXMSS_HEIGHT) == (inp.state_ctr is None)
    return sig


def signatures_valid_csv(inputs=SIGN_MAIN):
    rows = []
    for inp in inputs:
        sig = sign(inp)
        pk = S.shrincs_pubkey_from_seckey(inp.seckey)
        assert S.shrincs_verify(inp.message, sig, inp.ctx, pk)
        rows.append([inp.seckey.hex(), pk.hex(), inp.message.hex(), inp.ctx.hex(), h(inp.opt_rand),
                     "" if inp.state_ctr is None else inp.state_ctr, sig.hex()])
    return write_csv(["seckey", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"], rows)


# ---- the monkey-patches of the upstream generator, on impl/shrincs_indep.py ----

@contextlib.contextmanager
def patched(obj, name, value):
    saved = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, saved)


_CHAIN = S._Hasher.chain
assert S.W_C == S.W_TW     # one chain function serves WOTS+C and WOTS-TW here


def over_incremented_chain(self, node, start, stop, prefix18):
    """Upstream wots_c_chain_iter / wots_tw_chain_iter patched to min(stop + 1, last index).
    Key generation and verification run the chains to the last index, which the clamp
    leaves unchanged; only the chains of the signature go one step further."""
    return _CHAIN(self, node, start, min(stop + 1, S.W_C), prefix18)


def grind_first_non_constant_sum(hs, digest, nh, ni):
    """Upstream grind_to_first_non_constant_sum: the first counter whose indexes do
    NOT sum to WOTS_C_CONSTANT_SUM."""
    for ctr in range(2**16):
        hashed = hs.H_grind(S.adrs(nh, ni, S.SF_WOTS_C_GRIND), digest, ctr)
        idx = S.base_2b(hashed, S.WOTS_C_CHAIN_BITS, S.WOTS_C_CHAIN_COUNT)
        if sum(idx) != S.WOTS_C_CONSTANT_SUM:
            return ctr, idx
    return S.WotsCGrindExhausted()


def grind_second_valid_counter(hs, digest, nh, ni):
    """grind_to_second_valid_counter of SHRINCS/shrincs-bip#170: the second counter
    whose indexes reach the constant sum."""
    first = True
    for ctr in range(2**16):
        idx = S.wots_c_map_digest(hs, digest, nh, ni, ctr)
        if idx is not None:
            if not first:
                return ctr, idx
            first = False
    return S.WotsCGrindExhausted()


def hypertree_sign_fips205(hs, message, sk_seed, tree_index, leaf_index):
    """The upstream hypertree_sign (FIPS 205 ht_sign): each layer signs the root
    recomputed from the signature of the layer below."""
    out = []
    for layer in range(S.SPHX_LAYER_COUNT):
        levels = S.xmss_tree_levels(hs, sk_seed, layer, tree_index)
        auth = b"".join(levels[j][(leaf_index >> j) ^ 1] for j in range(S.SPHX_XMSS_HEIGHT))
        layer_sig = S.wots_tw_sign(hs, message, sk_seed, layer, tree_index, leaf_index) + auth
        message = S.xmss_pubkey_from_sig(hs, leaf_index, layer_sig, message, layer, tree_index)
        out.append(layer_sig)
        leaf_index = tree_index & (2**S.SPHX_XMSS_HEIGHT - 1)
        tree_index >>= S.SPHX_XMSS_HEIGHT
    return b"".join(out)


class Fixture:
    """A valid base signature, as the Fixture of the upstream generator."""

    def __init__(self, inp):
        self.inp = inp
        self.sig = sign(inp)
        self.pk = S.shrincs_pubkey_from_seckey(inp.seckey)
        self.path = "stateless" if inp.state_ctr is None else "stateful"

    def mutation(self, comment, pk=None, msg=None, ctx=None, sig=None):
        """(comment, pubkey, message, ctx, signature): the base with the given changes."""
        return (comment, self.pk if pk is None else pk, self.inp.message if msg is None else msg,
                self.inp.ctx if ctx is None else ctx, self.sig if sig is None else sig)

    def changed(self, pos, x):
        m = bytearray(self.sig)
        m[pos] ^= x
        return bytes(m)

    def resign(self, ctx=None, patches=()):
        with contextlib.ExitStack() as stack:
            for obj, name, value in patches:
                stack.enter_context(patched(obj, name, value))
            return sign(self.inp._replace(ctx=self.inp.ctx if ctx is None else ctx))

    def index_width(self):
        return S.ceildiv(min(S.FXMSS_HEIGHT - self.sig[0], S.FXMSS_INDEX_BITS), 8)


# ---- the case builders of the upstream generator, one per category ----

def message_flip(fx):
    if not fx.inp.message:
        return fx.mutation("Empty message changed to a nonempty message (%s)" % fx.path, msg=b"\x00")
    return fx.mutation("Bit flipped in the message (%s)" % fx.path, msg=flip_bit(fx.inp.message, 8 * len(fx.inp.message) // 2))


def sl_root_flip(fx):
    return fx.mutation("Bit flipped in the sl_root portion of the pubkey (%s)" % fx.path, pk=flip_bit(fx.pk, 8 * 16 + 3))


def sf_root_flip(fx):
    return fx.mutation("Bit flipped in the sf_root portion of the pubkey (%s)" % fx.path, pk=flip_bit(fx.pk, 8 * 32 + 3))


def empty_pubkey(fx):
    return fx.mutation("Empty pubkey (%s)" % fx.path, pk=b"")


def pk_seed_flip(fx):
    return fx.mutation("Bit flipped in the pk_seed portion of the pubkey (%s)" % fx.path, pk=flip_bit(fx.pk, 3))


_OTHER_PK = []


def wrong_pubkey(fx):
    """A valid public key of an unrelated key: seed bytes 0..47, UXMSS depth 1."""
    if not _OTHER_PK:
        r = S.shrincs_keygen(bytes(range(48)), bytes([S.FXMSS_SHAPE_UNBALANCED, 1]))
        assert not isinstance(r, S.Err), r
        _OTHER_PK.append(r[1])
    assert _OTHER_PK[0] != fx.pk
    return fx.mutation("Valid signature verified under a different pubkey (%s)" % fx.path, pk=_OTHER_PK[0])


def randomizer_flip(fx):
    return fx.mutation("Bit flipped in the randomizer (%s)" % fx.path, sig=fx.changed(1, 0x80))


def signature_body_flip(fx):
    return fx.mutation("Bit flipped in the signature body (%s)" % fx.path, sig=fx.changed(-1, 0x80))


def fors_preimage_flip(fx):
    assert fx.path == "stateless"
    return fx.mutation("Bit flipped in the first FORS preimage (stateless)", sig=flip_bit(fx.sig, 8 * (1 + 16)))


def intermediate_xmss_auth_flip(fx):
    assert fx.path == "stateless"
    offset = 1 + 16 + S.FORS_SIGNATURE_SIZE + S.SPHX_XMSS_SIGNATURE_SIZE + S.WOTS_TW_CHAINS_SIZE
    return fx.mutation("Bit flipped in an intermediate XMSS authentication node (stateless)",
                       sig=flip_bit(fx.sig, 8 * offset))


def wots_node_flip(fx):
    offset = 1 + 16 + fx.index_width() + 2 if fx.path == "stateful" else 1 + 16 + S.FORS_SIGNATURE_SIZE
    return fx.mutation("Bit flipped in the first WOTS node (%s)" % fx.path, sig=flip_bit(fx.sig, 8 * offset))


def trailing_zero_byte(fx):
    return fx.mutation("Zero byte appended to the signature (%s)" % fx.path, sig=fx.sig + b"\x00")


def trailing_random_bytes(fx):
    return fx.mutation("16 random bytes appended to the signature (%s)" % fx.path,
                       sig=fx.sig + sha(fx.inp.message + b"trailing-random-bytes")[:16])


def empty_signature(fx):
    return fx.mutation("Empty signature (%s)" % fx.path, sig=b"")


def missing_context(fx):
    return fx.mutation("Context string mismatch: signature made under an empty context (%s)" % fx.path,
                       ctx=b"other-context", sig=fx.resign(ctx=b""))


def extra_context(fx):
    return fx.mutation("Context string mismatch: signature made under a non-empty context (%s)" % fx.path,
                       ctx=b"", sig=fx.resign(ctx=b"other-context"))


def incorrect_indicator(fx):
    return fx.mutation("Incorrect indicator byte (%s)" % fx.path, sig=fx.changed(0, 0x02))


def incorrect_wots_c_counter(fx):
    assert fx.path == "stateful"
    off = 17 + fx.index_width()
    counter = bytearray(fx.sig)
    counter[off:off + 2] = ((S.from_bytes(fx.sig[off:off + 2]) + 1) & 0xFFFF).to_bytes(2, "big")
    return fx.mutation("Incorrect WOTS+C counter: no longer maps to the index set of the signed chains (stateful)",
                       sig=bytes(counter))


def invalid_wots_c_signature(fx):
    assert fx.path == "stateful"
    return fx.mutation("Invalid WOTS+C signature: correct target sum, chains not incremented correctly (stateful)",
                       sig=fx.resign(patches=[(S._Hasher, "chain", over_incremented_chain)]))


def invalid_wots_c_constant_sum(fx):
    assert fx.path == "stateful"
    return fx.mutation("Invalid WOTS+C constant sum: chains match the index set of the carried counter,"
                       " which does not sum to the target (stateful)",
                       sig=fx.resign(patches=[(S, "wots_c_grind", grind_first_non_constant_sum)]))


def invalid_fxmss_node_index(fx):
    assert fx.path == "stateful"
    depth, w = S.FXMSS_HEIGHT - fx.sig[0], fx.index_width()
    if depth < S.FXMSS_INDEX_BITS and depth % 8 != 0:
        index = 2**depth
    else:
        index = S.from_bytes(fx.sig[17:17 + w]) + 1
        assert index < 256**w
    return fx.mutation("Invalid FXMSS node index (stateful)", sig=fx.sig[:17] + index.to_bytes(w, "big") + fx.sig[17 + w:])


def invalid_wots_tw_signature(fx):
    """Up to 1b72f16; replaced by wots_node_flip in ad8b78b."""
    assert fx.path == "stateless"
    return fx.mutation("Invalid WOTS-TW signature: correct checksum, chains not incremented correctly (stateless)",
                       sig=fx.resign(patches=[(S._Hasher, "chain", over_incremented_chain),
                                              (S, "hypertree_sign", hypertree_sign_fips205)]))


# generate_signatures_invalid_test_vectors of each version: (generic, stateful only,
# stateless only, last on every fixture), in the order of the upstream generator.
BUILDERS_1B72F16 = ([message_flip, sl_root_flip, sf_root_flip, empty_pubkey, randomizer_flip, signature_body_flip,
                     trailing_zero_byte, trailing_random_bytes, empty_signature, missing_context, extra_context],
                    [incorrect_indicator, incorrect_wots_c_counter, invalid_wots_c_signature,
                     invalid_wots_c_constant_sum, invalid_fxmss_node_index],
                    [invalid_wots_tw_signature], [])
BUILDERS_B53EBE2 = ([message_flip, sl_root_flip, sf_root_flip, empty_pubkey, pk_seed_flip, randomizer_flip,
                     signature_body_flip, wots_node_flip, trailing_zero_byte, trailing_random_bytes, empty_signature,
                     incorrect_indicator, missing_context, extra_context],
                    [incorrect_wots_c_counter, invalid_wots_c_signature, invalid_wots_c_constant_sum,
                     invalid_fxmss_node_index],
                    [fors_preimage_flip, intermediate_xmss_auth_flip], [wrong_pubkey])


def invalid_vectors(inp, builders):
    """The negative vectors that generate_signatures_invalid_test_vectors builds on one
    valid input: [(comment, pubkey, message, ctx, signature)]."""
    fx = Fixture(inp)
    generic, stateful, stateless, last = builders
    return [b(fx) for b in generic + (stateful if fx.path == "stateful" else stateless) + last]


def signatures_invalid_csv(inputs, builders):
    rows = []
    for inp in inputs:
        for comment, pk, msg, ctx, sig in invalid_vectors(inp, builders):
            assert not S.shrincs_verify(msg, sig, ctx, pk), comment
            rows.append([comment, pk.hex(), msg.hex(), ctx.hex(), h(inp.opt_rand),
                         "" if inp.state_ctr is None else inp.state_ctr, sig.hex()])
    return write_csv(["comment", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"], rows)


def signatures_verify_only_csv():
    inp = SIGN_MAIN[0]
    with patched(S, "wots_c_grind", grind_second_valid_counter):
        sig = sign(inp)
    pk = S.shrincs_pubkey_from_seckey(inp.seckey)
    assert S.shrincs_verify(inp.message, sig, inp.ctx, pk)
    assert sig != sign(inp)
    return write_csv(["comment", "pubkey", "message", "ctx", "signature"],
                     [["Second valid WOTS+C grinding counter (stateful)", pk.hex(), inp.message.hex(),
                       inp.ctx.hex(), sig.hex()]])


# (label, 64-bit rule, output subdirectory, {file: (generator, expected SHA-256)})
STATES = {
    "main": ("main since 74180e3 (BIP-363)", False, "",
             {"keygen.csv": (keygen_csv, EXPECTED["keygen.csv"]),
              "signatures_valid.csv": (lambda: signatures_valid_csv(SIGN_MAIN), EXPECTED["signatures_valid.csv"])}),
    "branch": ("negative-test-vectors @ b53ebe2, SHRINCS/shrincs-bip#144 (BIP-363)", False, "",
               {"keygen.csv": (keygen_csv, EXPECTED_BRANCH["keygen.csv"]),
                "signatures_valid.csv": (lambda: signatures_valid_csv(SIGN_B53EBE2),
                                         EXPECTED_BRANCH["signatures_valid.csv"]),
                "signatures_invalid.csv": (lambda: signatures_invalid_csv(SIGN_B53EBE2, BUILDERS_B53EBE2),
                                           EXPECTED_BRANCH["signatures_invalid.csv"])}),
    "branch-1b72f16": ("negative-test-vectors @ 1b72f16, its head until b53ebe2 (BIP-363)", False, "",
                       {"keygen.csv": (keygen_csv, EXPECTED_1B72F16["keygen.csv"]),
                        "signatures_valid.csv": (lambda: signatures_valid_csv(SIGN_1B72F16),
                                                 EXPECTED_1B72F16["signatures_valid.csv"]),
                        "signatures_invalid.csv": (lambda: signatures_invalid_csv(SIGN_1B72F16, BUILDERS_1B72F16),
                                                   EXPECTED_1B72F16["signatures_invalid.csv"])}),
    "pr170": ("SHRINCS/shrincs-bip#170 @ 1ad8847", False, "",
              {"signatures_verify_only.csv": (signatures_verify_only_csv,
                                              EXPECTED_PR170["signatures_verify_only.csv"])}),
    "rule64": ("main @ c08ba91..e53fecc, 64-bit rule", True, "",
               {"keygen.csv": (keygen_csv, EXPECTED_RULE64["keygen.csv"]),
                "signatures_valid.csv": (lambda: signatures_valid_csv(SIGN_MAIN),
                                         EXPECTED_RULE64["signatures_valid.csv"])}),
    "eec73d1": ("negative-test-vectors @ eec73d1 (no longer on a branch), 64-bit rule", True, "eec73d1",
                {"signatures_valid.csv": (lambda: signatures_valid_csv(SIGN_EEC73D1),
                                          EXPECTED_EEC73D1["signatures_valid.csv"]),
                 "signatures_invalid.csv": (lambda: signatures_invalid_csv(SIGN_EEC73D1, BUILDERS_1B72F16),
                                            EXPECTED_EEC73D1["signatures_invalid.csv"])}),
}
MODES = {None: ["main"], "--branch": ["branch"], "--branch-1b72f16": ["branch-1b72f16"], "--pr170": ["pr170"],
         "--rule64": ["rule64", "eec73d1"]}


def regenerate(state):
    """[(file name, CSV bytes, expected SHA-256)] of one state of STATES."""
    _, rule64, _, files = STATES[state]
    with (V3.rule64() if rule64 else contextlib.nullcontext()):
        return [(name, gen(), expected) for name, (gen, expected) in files.items()]


def main(argv):
    args = argv[1:]
    modes = [a for a in args if a.startswith("-")]
    rest = [a for a in args if not a.startswith("-")]
    if len(modes) > 1 or (modes and modes[0] not in MODES) or len(rest) > 1:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    out_dir = rest[0] if rest else None
    ok = True
    for state in MODES[modes[0] if modes else None]:
        label, _, sub, _ = STATES[state]
        print("inputs of %s" % label)
        for name, data, expected in regenerate(state):
            got = hashlib.sha256(data).hexdigest()
            same = got == expected
            ok &= same
            print("  %-26s %s  %s" % (name, got, "MATCH" if same else "MISMATCH (upstream %s)" % expected))
            if out_dir:
                os.makedirs(os.path.join(out_dir, sub), exist_ok=True)
                with open(os.path.join(out_dir, sub, name), "wb") as f:
                    f.write(data)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
