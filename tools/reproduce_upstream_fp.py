#!/usr/bin/env python3
"""Regenerate the SHRINCS repository's committed test-vector CSVs with impl/shrincs_indep.py
and print their SHA-256 fingerprints, to compare with vectors/*.csv.fp upstream.

Usage:  python3 -I tools/reproduce_upstream_fp.py [--rule64 | --branch] [output_dir]

Inputs and CSV layout follow tools/gen_test_vectors.py of SHRINCS/shrincs-bip (unchanged
from 4a01ad5 to c0cccc6). The committed fingerprints on main at c0cccc6 (2026-12-15, BIP-363
with the 32-bit FXMSS index of SHRINCS/shrincs-bip#167) are:
    vectors/keygen.csv.fp            bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a
    vectors/signatures_valid.csv.fp  7db1e21015b7bba6b8b70dc9e547038472ef9c86644086ffaf93d5c8154cd279

The two other modes run the implementation under the 64-bit FXMSS index used before
BIP-363 (gen_vectors_v3.rule64) and compare with fingerprints committed under that rule:
  --rule64  main from 4a01ad5 (2026-12-10) to e53fecc, before #167 was merged: keygen.csv unchanged,
            signatures_valid.csv.fp d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a
  --branch  the negative-test-vectors branch at eec73d1 (2026-12-11), which adds three valid
            signatures (UXMSS depth 32, 40 and 64); keygen.csv unchanged,
            signatures_valid.csv.fp 7bb32efe92b6e2f54fceb21a0cba7c570c4c67b7891a3e15cd5473a3fdde179b
            (the branch also commits signatures_invalid.csv.fp, 9340b708...; that file is
            not regenerated here)
Matching them shows that the 64-bit model used by ci/rules.py signs exactly as that rule did.
"""
import contextlib, csv, hashlib, importlib.util, io, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("shrincs_indep", os.path.join(HERE, "..", "impl", "shrincs_indep.py"))
S = importlib.util.module_from_spec(spec); sys.modules["shrincs_indep"] = S; spec.loader.exec_module(S)
sys.path.insert(0, os.path.join(HERE, "..", "impl"))
import gen_vectors_v3 as V3   # noqa: E402  (uses the module loaded above)
sha = lambda b: hashlib.sha256(b).digest()
EXPECTED = {"keygen.csv": "bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a",
            "signatures_valid.csv": "7db1e21015b7bba6b8b70dc9e547038472ef9c86644086ffaf93d5c8154cd279"}
EXPECTED_RULE64 = dict(EXPECTED, **{"signatures_valid.csv": "d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a"})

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
SIGN = [(SK_U6, 0), (SK_U6, 2), (SK_B5, 22), (SK_U6, None), (SK_U255, 64), (SK_U255, 254)]
SK_U32 = bytes.fromhex("849f3f161d4492431accc55c6995c4a78ea6f0af01653da4121c330c7ec89543"
                       "50cc83a3f94c1e06d1922f7c1996bf5114dabe85ae3da81d17155287a1c2fcbe"
                       "00206d93d9b1632dd13f8c7192bb8a18d596")
SK_U40 = bytes.fromhex("27c470e262300e8f3f88e4b33bf3b82ff92984497cdb286c85c3107ab688f7db"
                       "88292ea25cfb71cf06d546aec38567421c2f2a1da29afeab06f9d2c80f5dbe96"
                       "00289ce7352723337a445135a110db1f6447")
SK_U64 = bytes.fromhex("0b01ada39bf4d6d322fb8159223a54c1969732cf7b0fe111e163401dfd3a8273"
                       "bd3f0d7282ea1c003115b57b430cdfe9c917df70edaa0dfe211fce230f48236f"
                       "0040066d76ceae7231b4bc3417776170d265")
SIGN_BRANCH = SIGN[:4] + [(SK_U32, 30), (SK_U40, 38), (SK_U64, 62)] + SIGN[4:]
EXPECTED_BRANCH = dict(EXPECTED, **{"signatures_valid.csv": "7bb32efe92b6e2f54fceb21a0cba7c570c4c67b7891a3e15cd5473a3fdde179b"})


def keygen_csv():
    out = io.StringIO(newline="")
    w = csv.writer(out)
    w.writerow(["seed", "structure", "seckey", "pubkey"])
    for seed, balanced, depth in KEYGEN:
        structure = bytes([1 if balanced else 0, depth])
        derived = sha(seed + b"1") + sha(seed + b"2")
        r = S.shrincs_keygen(derived[:48], structure)
        assert not isinstance(r, S.Err), r
        sk, pk = r
        w.writerow([derived[:48].hex(), structure.hex(), sk.hex(), pk.hex()])
    return out.getvalue().encode("utf-8")


def signatures_valid_csv(sign=SIGN):
    out = io.StringIO(newline="")
    w = csv.writer(out)
    w.writerow(["seckey", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"])
    for sk, ctr in sign:
        sig = S.shrincs_sign(b"hello", b"", sk, ctr, None)
        assert not isinstance(sig, S.Err), sig
        pk = S.shrincs_pubkey_from_seckey(sk)
        assert S.shrincs_verify(b"hello", sig, b"", pk)
        w.writerow([sk.hex(), pk.hex(), b"hello".hex(), "", "", "" if ctr is None else ctr, sig.hex()])
    return out.getvalue().encode("utf-8")


def main():
    args = sys.argv[1:]
    branch, rule64 = "--branch" in args, "--rule64" in args
    args = [a for a in args if a not in ("--branch", "--rule64")]
    if branch and rule64:
        print("use --rule64 or --branch, not both", file=sys.stderr)
        return 2
    out_dir = args[0] if args else None
    expected = EXPECTED_BRANCH if branch else EXPECTED_RULE64 if rule64 else EXPECTED
    print("inputs of %s" % ("negative-test-vectors @ eec73d1, 64-bit rule" if branch else
                            "main @ 4a01ad5, 64-bit rule" if rule64 else "main @ c0cccc6 (BIP-363)"))
    ok = True
    with (V3.rule64() if branch or rule64 else contextlib.nullcontext()):
        data = (("keygen.csv", keygen_csv()), ("signatures_valid.csv", signatures_valid_csv(SIGN_BRANCH if branch else SIGN)))
    for name, d in data:
        got = hashlib.sha256(d).hexdigest()
        same = got == expected[name]
        ok &= same
        print("%-22s %s  %s" % (name, got, "MATCH" if same else "MISMATCH (upstream %s)" % expected[name]))
        if out_dir:
            with open(os.path.join(out_dir, name), "wb") as f:
                f.write(d)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
