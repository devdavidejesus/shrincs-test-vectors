"""
shrincs_indep.py -- an independent implementation of SHRINCS (BIP-363, version 0.2.0,
bitcoin/bips#2407 @ 0e04c85, with the 32-bit FXMSS index of 2026-12-15), written
from the specification text only.

Only the Python standard library is used.  Run with `python3 -I`.

Structure (deliberately different from the spec's reference layout):
  * parameters + derived constants, every constant recomputed from its formula
    and checked against the value transcribed from the spec tables at import;
  * a `_Hasher` object per pk_seed that caches the SHA-256 midstate of the
    64-byte padded pk_seed (spec: "Implementation Notes") and implements the
    tweakable hashes / PRF on top of it;
  * ADRS values are packed straight into 22-byte strings with `struct`
    (`struct.pack` raises on any value that does not fit its field, which is
    what the spec's "Value Types" section demands);
  * Merkle trees are built bottom-up once per signature (treehash style)
    instead of the spec's recursive node functions; a generic recursive FXMSS
    node function is kept only as a cross-check (`fxmss_node_generic`);
  * every SHA-256 compression is counted in STATS, so the "Performance"
    tables of the spec can be reproduced from real runs.
"""

import hashlib
import struct

__all__ = [
    "shrincs_keygen", "shrincs_pubkey_from_seckey", "shrincs_sf_leaf_select",
    "shrincs_sign", "shrincs_verify", "shrincs_seckey_matches_seed",
    "Err", "ContextTooLong", "InvalidFxmssStructure", "WotsCGrindExhausted",
]

# ---------------------------------------------------------------------------
# Integer helpers (spec "Utilities")
# ---------------------------------------------------------------------------

def ceildiv(a, b):
    assert a >= 0 and b > 0
    return -(-a // b)


def to_bytes(x, n):
    return x.to_bytes(n, "big")      # raises OverflowError if x does not fit


def from_bytes(s):
    return int.from_bytes(s, "big")


# ---------------------------------------------------------------------------
# Parameters (spec "Parameters")
# ---------------------------------------------------------------------------

N = 16                       # hash output length (FIPS-205 n)
WOTS_C_CHAIN_BITS = 4
WOTS_C_CHAIN_COUNT = 32
FXMSS_HEIGHT = 255
BXMSS_MAX_DEPTH = 32
FXMSS_INDEX_BITS = 32

WOTS_TW_CHAIN_BITS = 4       # lg_w
SPHX_LAYER_COUNT = 5         # d
SPHX_XMSS_HEIGHT = 9         # h'
SPHX_FORS_HEIGHT = 13        # a
SPHX_FORS_COUNT = 10         # k

FXMSS_SHAPE_UNBALANCED = 0
FXMSS_SHAPE_BALANCED = 1

# ---------------------------------------------------------------------------
# Derived constants: computed from the formulas of "Derived Constants"
# ---------------------------------------------------------------------------

def _derive():
    d = {}
    d["WOTS_C_CHAINS_SIZE"] = WOTS_C_CHAIN_COUNT * 16
    d["WOTS_C_CONSTANT_SUM"] = ceildiv(
        (WOTS_C_CHAIN_COUNT - 1) * (2**WOTS_C_CHAIN_BITS - 1)
        + 2**WOTS_C_CHAIN_BITS - 2**(WOTS_C_CHAIN_BITS * WOTS_C_CHAIN_COUNT - 128), 2)
    d["FXMSS_SIGNATURE_SIZE_MIN"] = 2 + d["WOTS_C_CHAINS_SIZE"] + 16
    d["FXMSS_SIGNATURE_SIZE_MAX"] = 2 + d["WOTS_C_CHAINS_SIZE"] + 16 * FXMSS_HEIGHT
    d["SHRINCS_SF_SIGNATURE_SIZE_MIN"] = 1 + 16 + 1 + d["FXMSS_SIGNATURE_SIZE_MIN"]
    d["SHRINCS_SF_SIGNATURE_SIZE_MAX"] = 1 + 16 + ceildiv(FXMSS_INDEX_BITS, 8) + d["FXMSS_SIGNATURE_SIZE_MAX"]

    d["WOTS_TW_CHAIN_COUNT1"] = ceildiv(128, WOTS_TW_CHAIN_BITS)
    d["WOTS_TW_CHECKSUM_MAX"] = d["WOTS_TW_CHAIN_COUNT1"] * (2**WOTS_TW_CHAIN_BITS - 1)
    # "minimum number of bits needed to represent WOTS_TW_CHECKSUM_MAX, divided
    #  by WOTS_TW_CHAIN_BITS, rounding up"
    d["WOTS_TW_CHAIN_COUNT2"] = ceildiv(d["WOTS_TW_CHECKSUM_MAX"].bit_length(), WOTS_TW_CHAIN_BITS)
    d["WOTS_TW_CHAIN_COUNT"] = d["WOTS_TW_CHAIN_COUNT1"] + d["WOTS_TW_CHAIN_COUNT2"]
    d["WOTS_TW_CHAINS_SIZE"] = d["WOTS_TW_CHAIN_COUNT"] * 16
    d["SPHX_XMSS_SIGNATURE_SIZE"] = d["WOTS_TW_CHAINS_SIZE"] + 16 * SPHX_XMSS_HEIGHT
    d["HYPERTREE_SIGNATURE_SIZE"] = SPHX_LAYER_COUNT * d["SPHX_XMSS_SIGNATURE_SIZE"]
    d["FORS_DIGEST_SIZE"] = ceildiv(SPHX_FORS_COUNT * SPHX_FORS_HEIGHT, 8)
    d["FORS_SIGNATURE_SIZE"] = 16 * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1)
    d["SPHX_SIGNATURE_SIZE"] = 16 + d["FORS_SIGNATURE_SIZE"] + d["HYPERTREE_SIGNATURE_SIZE"]
    d["SHRINCS_SL_SIGNATURE_SIZE"] = 1 + d["SPHX_SIGNATURE_SIZE"]
    d["SPHX_TREE_INDEX_BITS"] = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1)
    d["SPHX_DIGEST_TREE_INDEX_SIZE"] = ceildiv(d["SPHX_TREE_INDEX_BITS"], 8)
    d["SPHX_DIGEST_LEAF_INDEX_SIZE"] = ceildiv(SPHX_XMSS_HEIGHT, 8)
    d["h"] = SPHX_LAYER_COUNT * SPHX_XMSS_HEIGHT
    d["SPHX_DIGEST_PREFIX_SIZE"] = (d["FORS_DIGEST_SIZE"] + d["SPHX_DIGEST_TREE_INDEX_SIZE"]
                                    + d["SPHX_DIGEST_LEAF_INDEX_SIZE"])
    return d


# Values transcribed by hand from the "Derived Constants" tables (bip-0363.md, lines 458-486).
SPEC_TABLE_VALUES = {
    "WOTS_C_CHAINS_SIZE": 512, "WOTS_C_CONSTANT_SUM": 240,
    "FXMSS_SIGNATURE_SIZE_MIN": 530, "FXMSS_SIGNATURE_SIZE_MAX": 4594,
    "SHRINCS_SF_SIGNATURE_SIZE_MIN": 548, "SHRINCS_SF_SIGNATURE_SIZE_MAX": 4615,
    "WOTS_TW_CHAIN_COUNT1": 32, "WOTS_TW_CHECKSUM_MAX": 480, "WOTS_TW_CHAIN_COUNT2": 3,
    "WOTS_TW_CHAIN_COUNT": 35, "WOTS_TW_CHAINS_SIZE": 560, "SPHX_XMSS_SIGNATURE_SIZE": 704,
    "HYPERTREE_SIGNATURE_SIZE": 3520, "FORS_DIGEST_SIZE": 17, "FORS_SIGNATURE_SIZE": 2240,
    "SPHX_SIGNATURE_SIZE": 5776, "SHRINCS_SL_SIGNATURE_SIZE": 5777, "SPHX_TREE_INDEX_BITS": 36,
    "SPHX_DIGEST_TREE_INDEX_SIZE": 5, "SPHX_DIGEST_LEAF_INDEX_SIZE": 2, "h": 45,
    "SPHX_DIGEST_PREFIX_SIZE": 24,
}

DERIVED = _derive()
_mismatch = {k: (DERIVED[k], v) for k, v in SPEC_TABLE_VALUES.items() if DERIVED[k] != v}
if _mismatch:
    raise AssertionError("derived constant mismatch (formula, table): %r" % _mismatch)
# FIPS-205 Algorithm 1 form of len2, as an extra cross-check of the prose formula.
assert (DERIVED["WOTS_TW_CHECKSUM_MAX"].bit_length() - 1) // WOTS_TW_CHAIN_BITS + 1 == DERIVED["WOTS_TW_CHAIN_COUNT2"]
# Stated invariant (line 463): stateful max must stay below the stateless size.
assert DERIVED["SHRINCS_SF_SIGNATURE_SIZE_MAX"] < DERIVED["SHRINCS_SL_SIGNATURE_SIZE"]

globals().update(DERIVED)
del globals()["h"]           # do not shadow; available as DERIVED["h"]

W_C = 2**WOTS_C_CHAIN_BITS - 1     # last chain index (15)
W_TW = 2**WOTS_TW_CHAIN_BITS - 1   # last chain index (15)

# ---------------------------------------------------------------------------
# Errors (spec "Value Types": Result[T, E]; error records carry no fields)
# ---------------------------------------------------------------------------

class Err:
    name = "Err"

    def __eq__(self, other):
        return type(self) is type(other)

    def __hash__(self):
        return hash(type(self))

    def __repr__(self):
        return "Err(%s())" % self.name


class ContextTooLong(Err):
    name = "ContextTooLong"


class InvalidFxmssStructure(Err):
    name = "InvalidFxmssStructure"


class WotsCGrindExhausted(Err):
    name = "WotsCGrindExhausted"


# ---------------------------------------------------------------------------
# Compression accounting
# ---------------------------------------------------------------------------
# STATS[0]: SHA-256 compressions, counting the padded-pk_seed block only once
#           per key (midstate cached, as the spec recommends).
# STATS[1]: of those, compressions spent on the 64-byte HMAC key blocks
#           (ipad/opad); an implementation may cache these as well.
STATS = [0, 0]


def reset_stats():
    STATS[0] = 0
    STATS[1] = 0


def _nblocks(nbytes):
    return (nbytes + 9 + 63) // 64


def sha256(m):
    assert len(m) <= 2**61 - 1
    STATS[0] += _nblocks(len(m))
    return hashlib.sha256(m).digest()


def hmac_sha256(key, message):
    assert len(key) <= 64
    padded = key + bytes(64 - len(key))
    ipad = bytes(b ^ 0x36 for b in padded)
    opad = bytes(b ^ 0x5C for b in padded)
    inner = sha256(ipad + message)
    out = sha256(opad + inner)
    STATS[1] += 2
    return out


# ---------------------------------------------------------------------------
# ADRS (spec "ADRS", 22 bytes: height/layer u8, index/tree u64, type u8, 3 x u32)
# ---------------------------------------------------------------------------

SL_WOTS_TW_HASH = 0
SL_WOTS_TW_PK = 1
SL_XMSS_TREE = 2
SL_FORS_TREE = 3
SL_FORS_ROOTS = 4
SL_WOTS_TW_PRF = 5
SL_FORS_PRF = 6
SF_WOTS_C_HASH = 16
SF_WOTS_C_PK = 17
SF_FXMSS_TREE = 18
SF_WOTS_C_PRF = 21
SF_WOTS_C_GRIND = 22

_ADRS = struct.Struct(">BQBIII")
_ADRS18 = struct.Struct(">BQBII")      # everything but the last payload word
assert _ADRS.size == 22 and _ADRS18.size == 18


def adrs(hl, idx, typ, w1=0, w2=0, w3=0):
    return _ADRS.pack(hl, idx, typ, w1, w2, w3)


_U32 = [i.to_bytes(4, "big") for i in range(16)]   # chain-step words


# ---------------------------------------------------------------------------
# Tweakable hashes and PRF, keyed by a cached pk_seed midstate
# ---------------------------------------------------------------------------

class _Hasher:
    __slots__ = ("pk_seed", "mid")

    def __init__(self, pk_seed):
        assert len(pk_seed) == 16
        self.pk_seed = pk_seed
        self.mid = hashlib.sha256(pk_seed + bytes(48))
        # The midstate block itself is not counted (it is a one-off per key).

    def _th(self, a, data):
        h = self.mid.copy()
        h.update(a)
        h.update(data)
        STATS[0] += _nblocks(64 + len(a) + len(data)) - 1
        return h.digest()[:16]

    # The five tweakable hashes differ only in input length (spec Impl. Notes).
    def F(self, a, m1):
        assert len(a) == 22 and len(m1) == 16
        return self._th(a, m1)

    def H(self, a, m2):
        assert len(a) == 22 and len(m2) == 32
        return self._th(a, m2)

    def T_sl(self, a, ml):
        assert len(ml) == WOTS_TW_CHAINS_SIZE
        return self._th(a, ml)

    def T_sf(self, a, ml):
        assert len(ml) == WOTS_C_CHAINS_SIZE
        return self._th(a, ml)

    def T_k(self, a, mk):
        assert len(mk) == SPHX_FORS_COUNT * 16
        return self._th(a, mk)

    def PRF(self, sk_seed, a):
        assert len(sk_seed) == 16
        return self._th(a, sk_seed)

    def H_grind(self, a, digest, counter):
        assert len(digest) == 32
        # only the leading 10 bytes of the WotsCGrind ADRS are hashed
        return self._th(a[:10], digest + bytes(8) + to_bytes(counter, 2))

    def chain(self, node, start, stop, prefix18):
        """Iterate F from chain index `start` to `stop` (shared WOTS-TW/WOTS+C)."""
        assert 0 <= start <= stop <= 15
        mid = self.mid
        for j in range(start, stop):
            h = mid.copy()
            h.update(prefix18)
            h.update(_U32[j])
            h.update(node)
            node = h.digest()[:16]
        STATS[0] += stop - start          # 64 | 22 + 16 + 9 <= 64: one block each
        return node


def PRF_msg_sl(sk_prf, opt_rand, M):
    assert len(sk_prf) == 16 and len(opt_rand) == 16
    return hmac_sha256(sk_prf, opt_rand + M)[:16]


def PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, M):
    assert len(sk_prf) == 16 and len(pk_seed) == 16
    pos = to_bytes(leaf_height, 1) + to_bytes(leaf_index, 8)
    return hmac_sha256(sk_prf + b"\xff" * 48, pk_seed + pos + M)[:16]


def H_msg_sl(R, pk_seed, sl_root, M):
    inner = sha256(R + pk_seed + sl_root + M)
    return sha256(R + pk_seed + inner + bytes(4))


def H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, M):
    pos = to_bytes(leaf_height, 1) + to_bytes(leaf_index, 8)
    inner = sha256(R + pk_seed + sf_root + pos + M)
    return sha256(R + pk_seed + inner + pos)


# ---------------------------------------------------------------------------
# base_2b and the two WOTS message maps
# ---------------------------------------------------------------------------

def base_2b(x, b, out_len):
    """Read the leading out_len*b bits of x as b-bit big-endian groups; missing
    trailing bits count as zero (spec base_2b)."""
    assert b > 0 and out_len > 0
    nbits = out_len * b
    nbytes = ceildiv(nbits, 8)
    buf = bytes(x[:nbytes]) + bytes(max(0, nbytes - len(x)))
    acc = from_bytes(buf) >> (nbytes * 8 - nbits)
    mask = (1 << b) - 1
    return [(acc >> (b * (out_len - 1 - i))) & mask for i in range(out_len)]


def wots_tw_message_to_indexes(message):
    """FIPS-205 style: checksum shifted left so its bits sit at the top of
    ceil(len2*lg_w/8) bytes, then read with base_2b."""
    assert len(message) == 16
    msg = base_2b(message, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT1)
    csum = WOTS_TW_CHECKSUM_MAX - sum(msg)
    bits = WOTS_TW_CHAIN_COUNT2 * WOTS_TW_CHAIN_BITS
    nbytes = ceildiv(bits, 8)
    csum_bytes = to_bytes(csum << (nbytes * 8 - bits), nbytes)
    return msg + base_2b(csum_bytes, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT2)


def wots_tw_message_to_indexes_digits(message):
    """Second, independent formulation: checksum written as len2 base-w digits,
    most significant first.  Used to cross-check the function above."""
    msg = base_2b(message, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT1)
    csum = WOTS_TW_CHECKSUM_MAX - sum(msg)
    digits = []
    for _ in range(WOTS_TW_CHAIN_COUNT2):
        digits.append(csum % (W_TW + 1))
        csum //= (W_TW + 1)
    assert csum == 0
    return msg + digits[::-1]


def checksum_indexes_from_message_indexes(msg_indexes):
    """Helper for reproducing the spec's worked example (index list input)."""
    csum = WOTS_TW_CHECKSUM_MAX - sum(msg_indexes)
    out = []
    for i in range(WOTS_TW_CHAIN_COUNT2):
        out.append((csum >> (WOTS_TW_CHAIN_BITS * (WOTS_TW_CHAIN_COUNT2 - 1 - i))) & W_TW)
    return csum, out


# ---------------------------------------------------------------------------
# WOTS-TW (stateless leaves)
# ---------------------------------------------------------------------------

def _wots_tw_secrets_and_prefixes(hs, sk_seed, layer, tree, kp):
    for i in range(WOTS_TW_CHAIN_COUNT):
        sk = hs.PRF(sk_seed, adrs(layer, tree, SL_WOTS_TW_PRF, kp, i, 0))
        yield i, sk, _ADRS18.pack(layer, tree, SL_WOTS_TW_HASH, kp, i)


def wots_tw_pubkey_gen(hs, sk_seed, layer, tree, kp):
    tips = [hs.chain(sk, 0, W_TW, pre)
            for _, sk, pre in _wots_tw_secrets_and_prefixes(hs, sk_seed, layer, tree, kp)]
    return hs.T_sl(adrs(layer, tree, SL_WOTS_TW_PK, kp), b"".join(tips))


def wots_tw_sign(hs, message, sk_seed, layer, tree, kp):
    idx = wots_tw_message_to_indexes(message)
    return b"".join(hs.chain(sk, 0, idx[i], pre)
                    for i, sk, pre in _wots_tw_secrets_and_prefixes(hs, sk_seed, layer, tree, kp))


def wots_tw_pubkey_from_sig(hs, sig, message, layer, tree, kp):
    assert len(sig) == WOTS_TW_CHAINS_SIZE
    idx = wots_tw_message_to_indexes(message)
    tips = []
    for i in range(WOTS_TW_CHAIN_COUNT):
        pre = _ADRS18.pack(layer, tree, SL_WOTS_TW_HASH, kp, i)
        tips.append(hs.chain(sig[16 * i:16 * i + 16], idx[i], W_TW, pre))
    return hs.T_sl(adrs(layer, tree, SL_WOTS_TW_PK, kp), b"".join(tips))


# ---------------------------------------------------------------------------
# WOTS+C (stateful leaves)
# ---------------------------------------------------------------------------

def _wots_c_prf_adrs(nh, ni, shape, depth, i):
    return adrs(nh, ni, SF_WOTS_C_PRF, (shape << 24) | (depth << 16), i, 0)


def wots_c_pubkey_gen(hs, sk_seed, nh, ni, shape, depth):
    tips = []
    for i in range(WOTS_C_CHAIN_COUNT):
        sk = hs.PRF(sk_seed, _wots_c_prf_adrs(nh, ni, shape, depth, i))
        tips.append(hs.chain(sk, 0, W_C, _ADRS18.pack(nh, ni, SF_WOTS_C_HASH, 0, i)))
    return hs.T_sf(adrs(nh, ni, SF_WOTS_C_PK), b"".join(tips))


def wots_c_map_digest(hs, digest, nh, ni, counter):
    hashed = hs.H_grind(adrs(nh, ni, SF_WOTS_C_GRIND), digest, counter)
    idx = base_2b(hashed, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT)
    return idx if sum(idx) == WOTS_C_CONSTANT_SUM else None


def wots_c_grind(hs, digest, nh, ni):
    for ctr in range(2**16):            # smallest counter wins (determinism)
        idx = wots_c_map_digest(hs, digest, nh, ni, ctr)
        if idx is not None:
            return ctr, idx
    return WotsCGrindExhausted()


def wots_c_sign(hs, digest, sk_seed, nh, ni, shape, depth):
    g = wots_c_grind(hs, digest, nh, ni)
    if isinstance(g, Err):
        return g
    ctr, idx = g
    parts = [to_bytes(ctr, 2)]
    for i in range(WOTS_C_CHAIN_COUNT):
        sk = hs.PRF(sk_seed, _wots_c_prf_adrs(nh, ni, shape, depth, i))
        parts.append(hs.chain(sk, 0, idx[i], _ADRS18.pack(nh, ni, SF_WOTS_C_HASH, 0, i)))
    return b"".join(parts)


def wots_c_pubkey_from_sig(hs, sig, digest, nh, ni):
    assert len(sig) == 2 + WOTS_C_CHAINS_SIZE
    idx = wots_c_map_digest(hs, digest, nh, ni, from_bytes(sig[:2]))
    if idx is None:
        return None
    tips = [hs.chain(sig[2 + 16 * i:18 + 16 * i], idx[i], W_C,
                     _ADRS18.pack(nh, ni, SF_WOTS_C_HASH, 0, i))
            for i in range(WOTS_C_CHAIN_COUNT)]
    return hs.T_sf(adrs(nh, ni, SF_WOTS_C_PK), b"".join(tips))


# ---------------------------------------------------------------------------
# Generic Merkle helpers
# ---------------------------------------------------------------------------

def _climb(hs, leaf, idx, path, adrs_of_parent):
    """Fold an authentication path; adrs_of_parent(level, parent_index)."""
    node = leaf
    for lvl, sib in enumerate(path):
        a = adrs_of_parent(lvl, idx >> 1)
        node = hs.H(a, sib + node) if idx & 1 else hs.H(a, node + sib)
        idx >>= 1
    return node


# ---------------------------------------------------------------------------
# XMSS (stateless, balanced, height SPHX_XMSS_HEIGHT)
# ---------------------------------------------------------------------------

def xmss_tree_levels(hs, sk_seed, layer, tree):
    level = [wots_tw_pubkey_gen(hs, sk_seed, layer, tree, kp)
             for kp in range(2**SPHX_XMSS_HEIGHT)]
    levels = [level]
    for hgt in range(1, SPHX_XMSS_HEIGHT + 1):
        level = [hs.H(adrs(layer, tree, SL_XMSS_TREE, 0, hgt, i), level[2 * i] + level[2 * i + 1])
                 for i in range(len(level) // 2)]
        levels.append(level)
    return levels


def xmss_pubkey_from_sig(hs, kp, sig, message, layer, tree):
    assert len(sig) == SPHX_XMSS_SIGNATURE_SIZE and kp < 2**SPHX_XMSS_HEIGHT
    leaf = wots_tw_pubkey_from_sig(hs, sig[:WOTS_TW_CHAINS_SIZE], message, layer, tree, kp)
    path = [sig[WOTS_TW_CHAINS_SIZE + 16 * k: WOTS_TW_CHAINS_SIZE + 16 * k + 16]
            for k in range(SPHX_XMSS_HEIGHT)]
    return _climb(hs, leaf, kp, path,
                  lambda lvl, pi: adrs(layer, tree, SL_XMSS_TREE, 0, lvl + 1, pi))


def hypertree_sign(hs, message, sk_seed, tree_index, leaf_index):
    assert tree_index < 2**SPHX_TREE_INDEX_BITS and leaf_index < 2**SPHX_XMSS_HEIGHT
    out = []
    for layer in range(SPHX_LAYER_COUNT):
        levels = xmss_tree_levels(hs, sk_seed, layer, tree_index)
        wsig = wots_tw_sign(hs, message, sk_seed, layer, tree_index, leaf_index)
        auth = b"".join(levels[j][(leaf_index >> j) ^ 1] for j in range(SPHX_XMSS_HEIGHT))
        layer_sig = wsig + auth
        root = levels[SPHX_XMSS_HEIGHT][0]
        # Fault countermeasure suggested by "Computation Faults": recompute the
        # root a second way and compare.
        if xmss_pubkey_from_sig(hs, leaf_index, layer_sig, message, layer, tree_index) != root:
            raise RuntimeError("XMSS root mismatch (computation fault?)")
        out.append(layer_sig)
        message = root
        leaf_index = tree_index & (2**SPHX_XMSS_HEIGHT - 1)
        tree_index >>= SPHX_XMSS_HEIGHT
    return b"".join(out)


def hypertree_verify(hs, message, sig, tree_index, leaf_index, sl_root):
    assert len(sig) == HYPERTREE_SIGNATURE_SIZE
    for layer in range(SPHX_LAYER_COUNT):
        part = sig[layer * SPHX_XMSS_SIGNATURE_SIZE:(layer + 1) * SPHX_XMSS_SIGNATURE_SIZE]
        message = xmss_pubkey_from_sig(hs, leaf_index, part, message, layer, tree_index)
        leaf_index = tree_index & (2**SPHX_XMSS_HEIGHT - 1)
        tree_index >>= SPHX_XMSS_HEIGHT
    return message == sl_root


# ---------------------------------------------------------------------------
# FORS
# ---------------------------------------------------------------------------

def fors_sign(hs, md, sk_seed, layer, tree, kp):
    assert len(md) == FORS_DIGEST_SIZE
    sel = base_2b(md, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT)
    parts = []
    for t in range(SPHX_FORS_COUNT):
        base = t << SPHX_FORS_HEIGHT
        secrets = [hs.PRF(sk_seed, adrs(layer, tree, SL_FORS_PRF, kp, 0, base + l))
                   for l in range(2**SPHX_FORS_HEIGHT)]
        level = [hs.F(adrs(layer, tree, SL_FORS_TREE, kp, 0, base + l), secrets[l])
                 for l in range(2**SPHX_FORS_HEIGHT)]
        auth = []
        local = sel[t]
        for hgt in range(1, SPHX_FORS_HEIGHT + 1):
            auth.append(level[(local >> (hgt - 1)) ^ 1])
            off = t << (SPHX_FORS_HEIGHT - hgt)          # forest-wide index offset
            level = [hs.H(adrs(layer, tree, SL_FORS_TREE, kp, hgt, off + i),
                          level[2 * i] + level[2 * i + 1])
                     for i in range(len(level) // 2)]
        parts.append(secrets[local] + b"".join(auth))
    return b"".join(parts)


def fors_pubkey_from_sig(hs, sig, md, layer, tree, kp):
    assert len(sig) == FORS_SIGNATURE_SIZE and len(md) == FORS_DIGEST_SIZE
    sel = base_2b(md, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT)
    roots = []
    step = 16 * (SPHX_FORS_HEIGHT + 1)
    for t in range(SPHX_FORS_COUNT):
        chunk = sig[t * step:(t + 1) * step]
        gidx = (t << SPHX_FORS_HEIGHT) + sel[t]
        leaf = hs.F(adrs(layer, tree, SL_FORS_TREE, kp, 0, gidx), chunk[:16])
        path = [chunk[16 * (j + 1):16 * (j + 2)] for j in range(SPHX_FORS_HEIGHT)]
        roots.append(_climb(hs, leaf, gidx, path,
                            lambda lvl, pi: adrs(layer, tree, SL_FORS_TREE, kp, lvl + 1, pi)))
    return hs.T_k(adrs(layer, tree, SL_FORS_ROOTS, kp), b"".join(roots))


# ---------------------------------------------------------------------------
# SLH-DSA (non-standard parameter set; FIPS-205 Alg. 22/24 shape)
# ---------------------------------------------------------------------------

def slh_dsa_digest_message(R, pk_seed, sl_root, msg):
    dg = H_msg_sl(R, pk_seed, sl_root, msg)
    a = FORS_DIGEST_SIZE
    b = a + SPHX_DIGEST_TREE_INDEX_SIZE
    c = b + SPHX_DIGEST_LEAF_INDEX_SIZE
    assert c == SPHX_DIGEST_PREFIX_SIZE
    return (dg[:a], from_bytes(dg[a:b]) % 2**SPHX_TREE_INDEX_BITS,
            from_bytes(dg[b:c]) % 2**SPHX_XMSS_HEIGHT)


def _ctx_prefix(ctx):
    assert len(ctx) <= 255
    return b"\x00" + to_bytes(len(ctx), 1) + ctx


def slh_dsa_sign(message, ctx, sk_seed, sk_prf, pk_seed, sl_root, opt_rand):
    m2 = _ctx_prefix(ctx) + message
    if opt_rand is None:
        opt_rand = pk_seed
    R = PRF_msg_sl(sk_prf, opt_rand, m2)
    md, ti, li = slh_dsa_digest_message(R, pk_seed, sl_root, m2)
    hs = _Hasher(pk_seed)
    fsig = fors_sign(hs, md, sk_seed, 0, ti, li)
    fpk = fors_pubkey_from_sig(hs, fsig, md, 0, ti, li)
    return R + fsig + hypertree_sign(hs, fpk, sk_seed, ti, li)


def slh_dsa_verify(message, sig, ctx, pk_seed, sl_root):
    m2 = _ctx_prefix(ctx) + message
    if len(sig) != SPHX_SIGNATURE_SIZE:
        return False
    R = sig[:16]
    fsig = sig[16:16 + FORS_SIGNATURE_SIZE]
    htsig = sig[16 + FORS_SIGNATURE_SIZE:]
    md, ti, li = slh_dsa_digest_message(R, pk_seed, sl_root, m2)
    hs = _Hasher(pk_seed)
    fpk = fors_pubkey_from_sig(hs, fsig, md, 0, ti, li)
    return hypertree_verify(hs, fpk, htsig, ti, li, sl_root)


# ---------------------------------------------------------------------------
# FXMSS (stateful)
# ---------------------------------------------------------------------------

def structure_is_supported(shape, depth):
    if shape not in (FXMSS_SHAPE_UNBALANCED, FXMSS_SHAPE_BALANCED):
        return False
    if depth == 0:
        return False
    if shape == FXMSS_SHAPE_BALANCED and depth > BXMSS_MAX_DEPTH:
        return False
    return True


def fxmss_is_leaf(shape, depth, nh, ni):
    """Is FXMSS position (height nh, index ni) a WOTS+C leaf of this structure?"""
    nd = FXMSS_HEIGHT - nh
    if shape == FXMSS_SHAPE_BALANCED:
        return nd == depth
    # UXMSS: right children of the left spine, plus the left-most node at the bottom
    return nd >= 1 and (ni == 1 or (ni == 0 and nd == depth))


def fxmss_node_generic(hs, sk_seed, nh, ni, shape, depth):
    """Straightforward recursive node evaluation; cross-check only."""
    if fxmss_is_leaf(shape, depth, nh, ni):
        return wots_c_pubkey_gen(hs, sk_seed, nh, ni, shape, depth)
    assert FXMSS_HEIGHT - nh < depth
    l = fxmss_node_generic(hs, sk_seed, nh - 1, 2 * ni, shape, depth)
    r = fxmss_node_generic(hs, sk_seed, nh - 1, 2 * ni + 1, shape, depth)
    return hs.H(adrs(nh, ni, SF_FXMSS_TREE), l + r)


def _bxmss_root_and_path(hs, sk_seed, depth, target):
    lh = FXMSS_HEIGHT - depth
    level = [wots_c_pubkey_gen(hs, sk_seed, lh, i, FXMSS_SHAPE_BALANCED, depth)
             for i in range(2**depth)]
    path = []
    for k in range(depth):
        if target is not None:
            path.append(level[(target >> k) ^ 1])
        hgt = lh + k + 1
        level = [hs.H(adrs(hgt, i, SF_FXMSS_TREE), level[2 * i] + level[2 * i + 1])
                 for i in range(len(level) // 2)]
    return level[0], path


def _uxmss_root_and_path(hs, sk_seed, depth, target):
    """target = (index, height) of a UXMSS leaf, or None."""
    sh = FXMSS_SHAPE_UNBALANCED
    # right leaves R[k] at depth k (index 1), k = 1..depth
    R = {k: wots_c_pubkey_gen(hs, sk_seed, FXMSS_HEIGHT - k, 1, sh, depth)
         for k in range(1, depth + 1)}
    bottom = wots_c_pubkey_gen(hs, sk_seed, FXMSS_HEIGHT - depth, 0, sh, depth)
    S = {depth: bottom}                      # spine node (index 0) at depth k
    for k in range(depth, 0, -1):
        S[k - 1] = hs.H(adrs(FXMSS_HEIGHT - k + 1, 0, SF_FXMSS_TREE), S[k] + R[k])
    path = []
    if target is not None:
        ti, th = target
        kd = FXMSS_HEIGHT - th
        path.append(S[kd] if ti == 1 else R[kd])
        for lvl in range(1, kd):
            path.append(R[kd - lvl])
    return S[0], path


def fxmss_root_and_path(hs, sk_seed, shape, depth, target=None):
    assert structure_is_supported(shape, depth)
    if shape == FXMSS_SHAPE_BALANCED:
        return _bxmss_root_and_path(hs, sk_seed, depth, None if target is None else target[0])
    return _uxmss_root_and_path(hs, sk_seed, depth, target)


def fxmss_sign(hs, digest, sk_seed, leaf_index, leaf_height, shape, depth):
    assert FXMSS_HEIGHT - depth <= leaf_height < FXMSS_HEIGHT
    assert fxmss_is_leaf(shape, depth, leaf_height, leaf_index)
    w = wots_c_sign(hs, digest, sk_seed, leaf_height, leaf_index, shape, depth)
    if isinstance(w, Err):
        return w
    _, path = fxmss_root_and_path(hs, sk_seed, shape, depth, (leaf_index, leaf_height))
    assert len(path) == FXMSS_HEIGHT - leaf_height
    return w + b"".join(path)


def fxmss_pubkey_from_sig(hs, leaf_index, leaf_height, sig, digest):
    depth = FXMSS_HEIGHT - leaf_height
    assert len(sig) == 2 + WOTS_C_CHAINS_SIZE + 16 * depth
    node = wots_c_pubkey_from_sig(hs, sig[:2 + WOTS_C_CHAINS_SIZE], digest, leaf_height, leaf_index)
    if node is None:
        return None
    off = 2 + WOTS_C_CHAINS_SIZE
    path = [sig[off + 16 * k: off + 16 * k + 16] for k in range(depth)]
    return _climb(hs, node, leaf_index, path,
                  lambda lvl, pi: adrs(leaf_height + lvl + 1, pi, SF_FXMSS_TREE))


# ---------------------------------------------------------------------------
# SHRINCS
# ---------------------------------------------------------------------------

def shrincs_keygen(seed, sf_structure):
    assert len(seed) == 48 and len(sf_structure) == 2
    shape, depth = sf_structure[0], sf_structure[1]
    if not structure_is_supported(shape, depth):
        return InvalidFxmssStructure()
    sk_seed, sk_prf, pk_seed = seed[:16], seed[16:32], seed[32:48]
    hs = _Hasher(pk_seed)
    sl_root = xmss_tree_levels(hs, sk_seed, SPHX_LAYER_COUNT - 1, 0)[SPHX_XMSS_HEIGHT][0]
    sf_root, _ = fxmss_root_and_path(hs, sk_seed, shape, depth)
    sk = sk_seed + sk_prf + pk_seed + sl_root + bytes(sf_structure) + sf_root
    pk = pk_seed + sl_root + sf_root
    assert len(sk) == 82 and len(pk) == 48
    return sk, pk


def shrincs_pubkey_from_seckey(sk):
    assert len(sk) == 82
    return sk[32:48] + sk[48:64] + sk[66:82]


def shrincs_seckey_matches_seed(sk):
    """Import check required by the spec (lines 2985-2987): the key must equal
    shrincs_keygen(sk_seed+sk_prf+pk_seed, sf_structure)."""
    if len(sk) != 82:
        return False
    r = shrincs_keygen(sk[:48], sk[64:66])
    return not isinstance(r, Err) and r[0] == sk


def shrincs_sf_leaf_select(sf_structure, state_ctr):
    shape, depth = sf_structure[0], sf_structure[1]
    assert structure_is_supported(shape, depth)
    if state_ctr is None:
        return None
    assert 0 <= state_ctr < 2**64
    if shape == FXMSS_SHAPE_UNBALANCED:
        # counters 0..depth-1 walk the right leaves top-down; counter `depth`
        # takes the left-most bottom leaf
        if state_ctr < depth:
            return (1, FXMSS_HEIGHT - 1 - state_ctr)
        if state_ctr == depth:
            return (0, FXMSS_HEIGHT - depth)
        return None
    if state_ctr < (1 << depth):
        return (state_ctr, FXMSS_HEIGHT - depth)
    return None


def _leaf_index_width(leaf_depth):
    return ceildiv(min(leaf_depth, FXMSS_INDEX_BITS), 8)


def shrincs_sign(message, ctx, sk, state_ctr, opt_rand):
    assert len(sk) == 82
    assert opt_rand is None or len(opt_rand) == 16
    assert len(message) <= 2**61 - 384
    if len(ctx) > 255:
        return ContextTooLong()
    sk_seed, sk_prf, pk_seed = sk[0:16], sk[16:32], sk[32:48]
    sl_root, structure, sf_root = sk[48:64], sk[64:66], sk[66:82]
    shape, depth = structure[0], structure[1]
    if not structure_is_supported(shape, depth):
        return InvalidFxmssStructure()

    pos = shrincs_sf_leaf_select(structure, state_ctr)
    if pos is None:
        sig = slh_dsa_sign(sf_root + message, ctx, sk_seed, sk_prf, pk_seed, sl_root, opt_rand)
        return to_bytes(FXMSS_HEIGHT, 1) + sig

    leaf_index, leaf_height = pos
    bound = _ctx_prefix(ctx) + sl_root + message
    R = PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, bound)
    digest = H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, bound)
    hs = _Hasher(pk_seed)
    fsig = fxmss_sign(hs, digest, sk_seed, leaf_index, leaf_height, shape, depth)
    if isinstance(fsig, Err):
        return fsig
    width = _leaf_index_width(FXMSS_HEIGHT - leaf_height)
    return to_bytes(leaf_height, 1) + R + to_bytes(leaf_index, width) + fsig


def shrincs_verify(message, signature, ctx, pk):
    if len(ctx) > 255 or len(pk) != 48 or len(signature) == 0:
        return False
    pk_seed, sl_root, sf_root = pk[0:16], pk[16:32], pk[32:48]
    ind = signature[0]
    if ind == FXMSS_HEIGHT:
        return slh_dsa_verify(sf_root + message, signature[1:], ctx, pk_seed, sl_root)
    if ind > FXMSS_HEIGHT:            # unreachable while FXMSS_HEIGHT == 255
        return False
    if not (SHRINCS_SF_SIGNATURE_SIZE_MIN <= len(signature) <= SHRINCS_SF_SIGNATURE_SIZE_MAX):
        return False
    leaf_height = ind
    leaf_depth = FXMSS_HEIGHT - leaf_height
    width = _leaf_index_width(leaf_depth)
    R = signature[1:17]
    leaf_index = from_bytes(signature[17:17 + width])
    if leaf_depth < FXMSS_INDEX_BITS and leaf_index >= (1 << leaf_depth):
        return False
    fsig = signature[17 + width:]
    if len(fsig) != 2 + WOTS_C_CHAINS_SIZE + 16 * leaf_depth:
        return False
    bound = _ctx_prefix(ctx) + sl_root + message
    digest = H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, bound)
    root = fxmss_pubkey_from_sig(_Hasher(pk_seed), leaf_index, leaf_height, fsig, digest)
    return root is not None and root == sf_root


# ---------------------------------------------------------------------------
# Helper for verifier-only test vectors: a stateful signature at an arbitrary
# FXMSS position (custom shape) whose authentication path is caller-chosen.
# The verifier is shape-agnostic, so the resulting sf_root is "a tree" from its
# point of view.  NOT a SHRINCS signing algorithm -- for tests only.
# ---------------------------------------------------------------------------

def synthetic_stateful(seed, shape_byte, depth_byte, leaf_index, leaf_height, path, message, ctx):
    sk_seed, sk_prf, pk_seed = seed[:16], seed[16:32], seed[32:48]
    hs = _Hasher(pk_seed)
    sl_root = xmss_tree_levels(hs, sk_seed, SPHX_LAYER_COUNT - 1, 0)[SPHX_XMSS_HEIGHT][0]
    leaf = wots_c_pubkey_gen(hs, sk_seed, leaf_height, leaf_index, shape_byte, depth_byte)
    sf_root = _climb(hs, leaf, leaf_index, path,
                     lambda lvl, pi: adrs(leaf_height + lvl + 1, pi, SF_FXMSS_TREE))
    bound = _ctx_prefix(ctx) + sl_root + message
    R = PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, bound)
    digest = H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, bound)
    w = wots_c_sign(hs, digest, sk_seed, leaf_height, leaf_index, shape_byte, depth_byte)
    width = _leaf_index_width(FXMSS_HEIGHT - leaf_height)
    sig = to_bytes(leaf_height, 1) + R + to_bytes(leaf_index, width) + w + b"".join(path)
    return pk_seed + sl_root + sf_root, sig
