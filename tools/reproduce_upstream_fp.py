#!/usr/bin/env python3
"""Regenerate the SHRINCS repository's committed test-vector CSVs with impl/shrincs_indep.py
and print their SHA-256 fingerprints, to compare with vectors/*.csv.fp upstream.

Usage:  python3 -I tools/reproduce_upstream_fp.py [output_dir]

Inputs and CSV layout follow tools/gen_test_vectors.py of SHRINCS/shrincs-bip at
commit 4a01ad5 (main, 2026-12-10), whose committed fingerprints are:
    vectors/keygen.csv.fp            bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a
    vectors/signatures_valid.csv.fp  d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a
"""
import csv, hashlib, importlib.util, io, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("shrincs_indep", os.path.join(HERE, "..", "impl", "shrincs_indep.py"))
S = importlib.util.module_from_spec(spec); sys.modules["shrincs_indep"] = S; spec.loader.exec_module(S)
sha = lambda b: hashlib.sha256(b).digest()
EXPECTED = {"keygen.csv": "bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a",
            "signatures_valid.csv": "d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a"}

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


def signatures_valid_csv():
    out = io.StringIO(newline="")
    w = csv.writer(out)
    w.writerow(["seckey", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"])
    for sk, ctr in SIGN:
        sig = S.shrincs_sign(b"hello", b"", sk, ctr, None)
        assert not isinstance(sig, S.Err), sig
        pk = S.shrincs_pubkey_from_seckey(sk)
        assert S.shrincs_verify(b"hello", sig, b"", pk)
        w.writerow([sk.hex(), pk.hex(), b"hello".hex(), "", "", "" if ctr is None else ctr, sig.hex()])
    return out.getvalue().encode("utf-8")


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else None
    ok = True
    for name, data in (("keygen.csv", keygen_csv()), ("signatures_valid.csv", signatures_valid_csv())):
        got = hashlib.sha256(data).hexdigest()
        same = got == EXPECTED[name]
        ok &= same
        print("%-22s %s  %s" % (name, got, "MATCH" if same else "MISMATCH (upstream %s)" % EXPECTED[name]))
        if out_dir:
            with open(os.path.join(out_dir, name), "wb") as f:
                f.write(data)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
