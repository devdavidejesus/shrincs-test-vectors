# Changelog

Each version keeps every case of the previous one unchanged, unless the specification changes them.

## Changes since version 2

The vector files are unchanged.

* `vectors.yml`: the vectors are checked on every push to `main` and every pull request; every day against the reference implementation of [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) and of [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407); and every week by a full regeneration ([`554a246`](https://github.com/devdavidejesus/shrincs-test-vectors/commit/554a246afc32616236dda55cce95e9dd341e4c48)).
* `conformance.yml`: the C++ verifier of [Hashcover](https://github.com/bitcoin-hashcover/bitcoin) (`src/crypto/shrincs.cpp`, branch `p2mr-checkshrincs`) runs every day on every verification case, with and without sanitizers ([`d38f7bb`](https://github.com/devdavidejesus/shrincs-test-vectors/commit/d38f7bb574aaebdbe2d29d0b696a8709c828e3df)), and with the checks of its own tests on each valid case.
* `conformance.yml`: the C implementation [shrincs-c](https://github.com/21Fruits/shrincs-c) (`src/shrincs.c`, branch `main`) runs every day on every verification case with a 48-byte key, with and without sanitizers, and with the checks of the C++ driver that its interface allows on each valid case.
* `conformance.yml`: the Rust crate [shrincs](https://github.com/yuvadm/shrincs) (`src/`, branch `main`) runs every day on every verification case, built in debug (with overflow checks) and release, and with the checks of the C++ driver that its interface allows on each valid case.
* `ximpl/flatten_verify.py` writes the verification cases as TSV, or in the format of Hashcover's `src/test/data/shrincs_vectors.json`.

## Version 2 ([`df802df`](https://github.com/devdavidejesus/shrincs-test-vectors/tree/df802df49f261b928db96a658fbc6cab290f488b), 2026-12-11)

689 cases (652 checks in the main set, 37 in the new large set of BXMSS trees of depth 16 and 20). Every case of version 1 is still present and unchanged (`roundtrip.py --subset` checks this against the version 1 `vectors.json`).

| Kind of case | Version 1 | Version 2 |
|---|---|---|
| Key generation, valid structures | 13 | 18 |
| Key generation, invalid structures | 6 | 9 |
| Leaf selection | 22 | 42 |
| Stateful signatures | 38 | 63 |
| Stateless signatures | 7 | 35 |
| Stateless fallback (counter past the last leaf) | 2 | 7 |
| Signing errors | 13 | 13 |
| Verification failures | 34 | 381 |
| Verification successes outside signing cases (custom tree shapes) | 6 | 6 |
| Primitives | 10 | 10 |

The new failure cases cover every category of the SHRINCS authors' negative vector generator. The 345 `verify-bad-v2-` cases have a `comment` naming the first check that rejects each one, and each check that can be isolated has at least one case that it alone rejects. Two targeted mutants that version 1 missed (no WOTS+C constant-sum check, no context length check) are detected.

## Version 1 ([`1a26975`](https://github.com/devdavidejesus/shrincs-test-vectors/tree/1a26975946aeb3ebb62fb771b91c9b97b60f1588), 2026-12-10)

198 cases.
