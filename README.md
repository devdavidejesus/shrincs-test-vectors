# SHRINCS Supplementary Test Vectors

[![vectors](https://github.com/devdavidejesus/shrincs-test-vectors/actions/workflows/vectors.yml/badge.svg?branch=main)](https://github.com/devdavidejesus/shrincs-test-vectors/actions/workflows/vectors.yml)
[![conformance](https://github.com/devdavidejesus/shrincs-test-vectors/actions/workflows/conformance.yml/badge.svg?branch=main)](https://github.com/devdavidejesus/shrincs-test-vectors/actions/workflows/conformance.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11 to 3.15](https://img.shields.io/badge/python-3.11%E2%80%933.15-blue.svg)](.github/workflows/vectors.yml)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](#reproducibility)

Supplementary test vectors for SHRINCS, BIP-363 ([bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407), version 0.2.0, commit `0e04c85`, with the 32-bit FXMSS index of 2026-12-15): 743 deterministic cases, generated from the proposal text by a Python implementation written separately from the reference implementation. They are checked every day against the reference implementation and, for the verification cases, against the C++ verifier of [Hashcover](https://github.com/bitcoin-hashcover/bitcoin), the C implementation [shrincs-c](https://github.com/21Fruits/shrincs-c), the Rust crate [shrincs](https://github.com/yuvadm/shrincs) and the Go package [shrincs-go](https://github.com/phoebeorf/shrincs-go), which also run the upstream vectors of the SHRINCS authors, regenerated here byte for byte (see [Implementations checked](#implementations-checked)).

They are meant to support specification review, implementation testing and debugging, alongside the authors' own tests (see [Scope](#scope)).

## Implementations checked

| Implementation | Source | What runs | Workflow |
|---|---|---|---|
| Reference implementation | [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip), `main`, `impl/shrincs.py` | Main set; large set, verification only; the committed CSV fingerprints | `vectors.yml`, daily |
| Reference implementation in the BIP | [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407), `bip-0363/impl/shrincs.py` | Main set; large set, verification only | `vectors.yml`, daily |
| C++ verifier of Hashcover | [bitcoin-hashcover/bitcoin](https://github.com/bitcoin-hashcover/bitcoin), branch `p2mr-checkshrincs`, `src/crypto/shrincs.cpp` | Every verification case (529) and the upstream cases (193), built with and without sanitizers, with the checks of its own tests on each valid case | `conformance.yml`, daily |
| C implementation shrincs-c | [21Fruits/shrincs-c](https://github.com/21Fruits/shrincs-c), branch `main`, `src/shrincs.c` | Every verification case with a 48-byte key (503 of 529; 181 of the 193 upstream cases), built with and without sanitizers, with the checks of the C++ driver that its interface allows on each valid case | `conformance.yml`, daily |
| Rust crate shrincs | [yuvadm/shrincs](https://github.com/yuvadm/shrincs), branch `main`, `src/` | Every verification case (529) and the upstream cases (193), built in debug (with overflow checks) and release, with the checks of the C++ driver that its interface allows on each valid case | `conformance.yml`, daily |
| Go package shrincs-go | [phoebeorf/shrincs-go](https://github.com/phoebeorf/shrincs-go), branch `main`, `verify.go` and the files it calls | Every verification case (529) and the upstream cases (193), with the checks of the C++ driver that its interface allows on each valid case | `conformance.yml`, daily |
| The implementation of this repository | `impl/shrincs_indep.py` | Every check; the full regeneration of the vectors every week | `vectors.yml` |

The upstream cases are the CSV vectors whose fingerprints the SHRINCS repository commits: the 12 valid and 180 invalid signatures of the `negative-test-vectors` branch at `1b72f16` ([SHRINCS/shrincs-bip#144](https://github.com/SHRINCS/shrincs-bip/pull/144)) and the verify-only signature of [SHRINCS/shrincs-bip#170](https://github.com/SHRINCS/shrincs-bip/pull/170) at `1ad8847`, a stateful signature with the second WOTS+C counter that reaches the constant sum, which a verifier must accept. The upstream repository commits only their fingerprints; each conformance job regenerates the files with `tools/reproduce_upstream_fp.py`, which fails unless every SHA-256 matches the committed one.

For the four other implementations, `ci/rules.py` names the FXMSS index rule each one follows, in the log and the job summary, for each of the two sets: BIP-363, where every case matches, or the 64-bit index used before BIP-363 ([SHRINCS/shrincs-bip#167](https://github.com/SHRINCS/shrincs-bip/pull/167) changed it on 2026-12-15), where exactly the cases on which the two rules disagree differ, each with the result of the 64-bit rule: 21 of the cases of this repository, and 4 of the upstream cases (the valid signatures at leaf depths 39, 63, 65 and 255, which the 64-bit rule rejects; it rejects every upstream invalid signature too). The 64-bit rule is modelled by the implementation of this repository with the earlier constants, and that model reproduces the fingerprints committed upstream under that rule (see [Validation](#validation)). Any other difference fails the job. When version 3 was published, the source of Hashcover, shrincs-c and yuvadm/shrincs still had a 64-bit `FXMSS_INDEX_BITS` (Hashcover at `4c336d6`, shrincs-c at `3d5a695`, yuvadm/shrincs at `fa5eb85`); on 2026-12-18 shrincs-c changed it to 32 bits (`828a4dd`), and Hashcover and yuvadm/shrincs were still at those heads; shrincs-go, added in version 3.1, has the 32-bit index of BIP-363 (`FxmssIndexBits = 32` at `5c5b8e8`).

Each conformance job checks out the branch named in the table (`ref: p2mr-checkshrincs` or `ref: main` in `conformance.yml`), not a fixed commit: every run tests the latest code of that branch, and the commits named above are the heads seen on the dates given, not pins.

The workflows also run on every push to `main` and on every pull request. The `preview` job of `vectors.yml`, started by hand, runs an open SHRINCS pull request that would change the vectors; it is informational and does not fail the workflow.

## Quick start

```sh
# A Python implementation, with the reference API or a _Hasher-based API (a few minutes):
python3 -I tests.py path/to/bip-0363/impl/shrincs.py

# Any other language: every verification case as one TSV line
# (id, pubkey, msg, ctx, signature, expected), byte fields in hex:
python3 -I ximpl/flatten_verify.py cases.tsv vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json

# The same cases in the format of src/test/data/shrincs_vectors.json of Hashcover:
python3 -I ximpl/flatten_verify.py --hashcover shrincs_vectors.json vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json

# The upstream cases as TSV: the CSV files regenerated (with their fingerprints checked), then flattened:
python3 -I tools/reproduce_upstream_fp.py --branch up && python3 -I tools/reproduce_upstream_fp.py --pr170 up
python3 -I ximpl/flatten_verify.py upstream.tsv up/signatures_valid.csv up/signatures_invalid.csv up/signatures_verify_only.csv

# The C++, C, Rust and Go checks of the conformance workflow, on a checkout of
# bitcoin-hashcover/bitcoin, 21Fruits/shrincs-c, yuvadm/shrincs or phoebeorf/shrincs-go:
bash ci/check.sh cxx path/to/bitcoin
bash ci/check.sh c path/to/shrincs-c
bash ci/check.sh rust path/to/shrincs
bash ci/check.sh go path/to/shrincs-go
```

The file written with `--hashcover` has the format of Hashcover's `src/test/data/shrincs_vectors.json` and can be used in its place by the tests of `src/test/shrincs_tests.cpp`. The C++ check applies to each valid case the checks that its `reference_vectors` and `signature_size` tests apply to each valid vector (signature size, changed signature bytes, key, message and context, shortened and extended signatures), reimplemented in `ximpl/cxx/verify_tsv.cpp`.

## Contents

The main set, `vectors/`, holds 706 checks and runs in a few minutes with a straightforward implementation. The large set, `vectors/large/`, holds 37 checks on real BXMSS trees of depth 16 and 20, whose key generation and stateful signing must compute the whole tree (`2**16` and `2**20` WOTS+C keys).

| Kind of case | Cases |
|---|---|
| Key generation, valid structures | 19 (incl. BXMSS depth 16 and 20) |
| Key generation, invalid structures | 10 (incl. BXMSS depth 33, the first above `BXMSS_MAX_DEPTH`) |
| Leaf selection | 51 |
| Stateful signatures | 68 (every leaf of a UXMSS and a BXMSS tree of depth 3; leaf depths 31, 32 and 33 around the 32-bit index; leaf depths 63, 64, 65 and 255; first, middle and last leaf of BXMSS depth 16 and 20) |
| Stateless signatures | 35 on 14 key structures; 28 of them use 12 structures and cover the 12 combinations of message length 0/1/32/1000 and context length 0/1/255, each with `opt_rand` null and with fixed random bytes, plus 4 with `opt_rand` equal to `pk_seed` (5 such cases in all) |
| Stateless fallback (counter past the last leaf) | 8 |
| Signing errors | 13 |
| Verification failures | 412 |
| Verification successes outside signing cases (custom tree shapes) | 6 |
| Primitives | 10 |

Each valid signing case is also verified, so `vectors/test_vectors_summary.md` counts it as two checks.

The invalid signatures cover every category of the SHRINCS authors' negative vector generator (`SHRINCS/shrincs-bip`, branch `negative-test-vectors` at `eec73d1`; the categories are the same at `1b72f16`): message, `sl_root` and `sf_root` flips, empty public key, randomizer flip, signature body flip, appended bytes, empty signature, missing and extra context, incorrect indicator, incorrect WOTS+C counter, a WOTS+C counter whose indexes miss the constant sum, invalid FXMSS node index, and WOTS+C and WOTS-TW signatures whose chains were not iterated correctly. They are built on UXMSS and BXMSS keys, on stateful and stateless signatures. Some extra constructions make sure that only one specific check can reject them. In those, one chain moves a step forward and another a step back, so the required sum or checksum still holds; or the counter is ground again after a header field is changed; or a FORS leaf is taken from the neighbouring position with a consistent path; or a 256-byte context aliases a valid signature when the length byte is reduced modulo 256. Four cases (`index-width-64bit`) take a valid signature at a leaf deeper than 32 and write its leaf index with the width of the 64-bit index used before BIP-363: a verifier that still follows that rule accepts them.

Every failure case whose name starts with `verify-bad-v2-` (345 cases) or `verify-bad-v3-` (31 cases) has a `comment` that names the base signature, what was changed, and the first check of `shrincs_verify` that rejects it. The 34 failure cases of version 1 keep their original comments, and the two synthetic cases `verify-bad-synthetic-index-range-d20` and `-d31` are rejected only by the leaf index range check (depth 31 is the deepest leaf that has one). For every check that can be isolated, the main set holds at least one case that this check alone rejects (see "Isolation" in `vectors/test_vectors_summary.md`).

| Path | What it is |
|---|---|
| `vectors/`, `vectors/large/` | The test vectors, one JSON file per API, laid out like the BIP-445 vectors; `vectors/test_vectors_summary.md` documents every field |
| `tests.py` | Runs any SHRINCS implementation against the vectors |
| `ximpl/flatten_verify.py` | Writes the verification cases, or the upstream CSV vectors, as TSV, or in the format of Hashcover's vectors, for implementations in other languages |
| `ximpl/cxx/verify_tsv.cpp` | Driver for a C++ verifier with the interface of Hashcover's `src/crypto/shrincs.h` |
| `ximpl/c/verify_tsv.c` | Driver for a C verifier with the interface of shrincs-c's `src/shrincs.h` |
| `ximpl/rust/main.rs` | Driver for a Rust verifier with the interface of the `shrincs` crate (`shrincs::verify`) |
| `ximpl/go/main.go` | Driver for a Go verifier with the interface of the shrincs-go package (`shrincs.Verify`) |
| `impl/shrincs_indep.py` | The Python implementation used to generate the vectors (since version 3 with the 32-bit FXMSS index of BIP-363) |
| `impl/gen_vectors.py`, `impl/gen_vectors_v2.py`, `impl/gen_vectors_v3.py` | Generate `impl/vectors.json` (all 743 cases in one file); the version 1 cases come first, then those added in versions 2 and 3 |
| `convert.py` | Converts `impl/vectors.json` into the files in `vectors/` |
| `roundtrip.py` | Checks that `vectors/` holds exactly the cases of `impl/vectors.json`, or (`--subset`) every case of an older `vectors.json` (this held for version 1 within version 2; version 3 changes some earlier cases, see `tools/version_diff.py`) |
| `ci/check.sh`, `.github/workflows/` | The checks of the workflows, which can also be run locally (`bash ci/check.sh` lists them) |
| `ci/rules.py` | Names the FXMSS index rule (BIP-363 or the earlier 64-bit one) that a verifier follows, from the output of its driver |
| `ci/upstream_fp.py` | Checks that a SHRINCS checkout is in one of the known states of main (before or after SHRINCS/shrincs-bip#144, each with or without SHRINCS/shrincs-bip#170) and that every fingerprint of that state is regenerated here |
| `tools/version_diff.py` | Checks that version 3 changes the cases of version 2 only where BIP-363 changed them |
| `tools/reproduce_upstream_fp.py` | Regenerates byte for byte the CSV vectors committed as fingerprints in the SHRINCS repository (main, the `negative-test-vectors` branch, SHRINCS/shrincs-bip#170, and the earlier ones of the 64-bit rule) and compares their SHA-256 |
| `tools/mutate.py` | Mutation testing: generates single-fault variants of an implementation and runs `tests.py` on each |
| `tools/isolation_check.py` | Checks that each isolating failure case is accepted once its check alone is removed from the implementation |
| `tools/upstream_emulation.py` | Builds an emulation of the upstream vectors (valid ones byte-identical, invalid ones rebuilt by category) and runs an implementation against it |
| `MUTATIONS.md`, `tools/mutation_results.json`, `tools/build_mutation_report.py` | Mutation testing report, the outcome for every mutant, and the script that writes the report from it |
| `CHANGELOG.md` | The versions of the collection |

## Validation

* Reference comparison: the reference implementation of SHRINCS/shrincs-bip main at `c0cccc6` (`impl/shrincs.py`, the same file as `bip-0363/impl/shrincs.py` of bitcoin/bips#2407 at `0e04c85`) passes the main set (706/706 checks, 240/240 extra checks), the large set with `--verify-only` (27/27 checks, 20/20 extra checks) and the depth-16 large cases (`--keys B16`, 18/18 checks, 10/10 extra checks), run on macOS arm64 with Python 3.15. The large set is unchanged since version 2, when the reference also passed the depth-20 large cases (`--keys B20`, 19/19 checks, 10/10 extra checks). For version 1, the reference was also compared against the 198 cases (211 comparisons) and in 554 differential checks, with no mismatches.
* Upstream fingerprints: the separate implementation regenerates, byte for byte, every CSV vector file whose fingerprint [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) commits: `vectors/keygen.csv` and `vectors/signatures_valid.csv` on main from `c0cccc6` to `e31cdfe` (`bb95274a...`, `7db1e210...`); the same two files and `vectors/signatures_invalid.csv` on the `negative-test-vectors` branch at `1b72f16`, SHRINCS/shrincs-bip#144 (`bb95274a...`, `89f3ba1f...`, `81862945...`), including the 21 invalid signatures, in three categories, that the upstream generator signs with monkey-patched code; and `vectors/signatures_verify_only.csv` of SHRINCS/shrincs-bip#170 at `1ad8847` (`07d15cac...`). Run with the 64-bit constants used before BIP-363, it also regenerates the fingerprints committed under that rule, on main from `4a01ad5` to `e53fecc`, the last commit before SHRINCS/shrincs-bip#167 was merged (`bb95274a...`, `d63891b6...`), and on the `negative-test-vectors` branch at `eec73d1`, a commit that no branch of the remote holds since the branch was rewritten (`7bb32efe...`, and `9340b708...` for its 140 invalid signatures).
* Version 3 against version 2: `tools/version_diff.py` checks that every case of version 2 is unchanged except those that BIP-363 changed. The 9 stateful signatures with a leaf deeper than 32, the 61 verification cases built on them (all but the two with an empty signature) and the synthetic case at depth 255 with index 0 change only by their leaf index, written in 4 bytes instead of up to 8. 6 leaf selections on BXMSS depth 63 and 64, which are no longer valid structures, are replaced in place by cases at depth 31 and 32. 4 synthetic cases at indices of `2**32` and above move to indices below `2**32`, and `verify-bad-synthetic-index-range-d63` becomes `-d31`.
* Other implementations: see [Implementations checked](#implementations-checked).
* Mutation testing (`MUTATIONS.md`, made on version 2): 1675 single-fault variants of the separate implementation (1665 from syntax-tree operators, 10 targeted ones that each remove one verification check). The vectors detect 1416 of them, plus 3 that hang on a case that expects an error. 74 survive and do not change any output (the reason for each is in `tools/mutation_results.json`), and 3 more time out but give the same output, only slower. The other 179 fail to import, most of them because of the implementation's own consistency check of derived constants. Run again with that check neutralized, 107 of them are detected by the vectors, 64 do not change any output, and 8 cannot be imported at all. Two targeted variants survived version 1 and the first draft of version 2: a verifier without the WOTS+C constant-sum check, and a verifier without the context length check. Version 2 detects both.
* The same variants were run against an emulation of the upstream vectors, made on version 2, before the upstream invalid signatures could be reproduced (see `MUTATIONS.md` for what the emulation does and does not reproduce).

These results describe the tested implementations and inputs; they should not be interpreted as a formal security audit or proof of correctness.

## Reproducibility

Standard library only. The checks of `ci/check.sh self` run with Python 3.11 to 3.15 in the `vectors` workflow; the C++ and C checks need a C++20 and a C99 compiler with AddressSanitizer and UndefinedBehaviorSanitizer (`CXX=g++` and `CC=gcc` on Linux if clang lacks them); the Rust check needs Cargo with Rust 1.85 or newer and downloads the dependencies of the crate; the Go check needs the Go version named by the `go` directive of the module (1.27.5 at `5c5b8e8`).

```sh
# Run an implementation against the main set (a few minutes):
python3 -I tests.py impl/shrincs_indep.py
python3 -I tests.py path/to/bip-0363/impl/shrincs.py

# The large set: every check (long), one key only, or only verification (seconds):
python3 -I tests.py path/to/implementation.py --large
python3 -I tests.py path/to/implementation.py --large --keys B16
python3 -I tests.py path/to/implementation.py --large --verify-only

# Regenerate the vectors and check that nothing changed (about 11 minutes on two cores):
python3 -I impl/gen_vectors.py /tmp/vectors.json && cmp /tmp/vectors.json impl/vectors.json
python3 -I convert.py impl/vectors.json /tmp/out && diff -r /tmp/out vectors
python3 -I roundtrip.py impl/vectors.json

# What version 3 changed in version 2:
git show df802df:impl/vectors.json > /tmp/v2.json && python3 -I tools/version_diff.py /tmp/v2.json impl/vectors.json

# Isolation of the rejection checks, and the upstream fingerprints:
python3 -I tools/isolation_check.py impl/shrincs_indep.py impl/vectors.json
python3 -I tools/reproduce_upstream_fp.py
python3 -I tools/reproduce_upstream_fp.py --branch
python3 -I tools/reproduce_upstream_fp.py --pr170
python3 -I tools/reproduce_upstream_fp.py --rule64

# Mutation testing (about an hour on two cores), and the report:
python3 -I tools/mutate.py run impl/shrincs_indep.py vectors /tmp/mutation.json --jobs 2
python3 -I tools/build_mutation_report.py

# The checks of the workflows:
bash ci/check.sh self
bash ci/check.sh upstream path/to/shrincs-bip
```

`tests.py` accepts both the reference API (module-level `F`, `PRF`, `H_grind` taking an ADRS object, and `Err(error)` results) and a `_Hasher`-based API; see its docstring. Its options are `--large`, `--all`, `--keys K,...`, `--verify-only`, `--fail-fast`, `-q` and `--timing FILE`. `--keys` takes group names as in `tg_id`, case-sensitive (`B16` and `B20` in the large set); a name that matches nothing is a usage error (exit status 2).

Running time of the reference implementation on macOS arm64 (Python 3.15.2), measured with version 2 (652 checks in the main set): main set 197 s; depth-16 large cases (`--keys B16`) 315 to 326 s; depth-20 large cases (`--keys B20`) 7496 s (about 2 hours 5 minutes); large set with `--verify-only` under a second. With the separate implementation on a 2-core machine, version 3: main set 31 s; with version 2, large set 13 minutes.

SHA-256 of the vector files:

| File | SHA-256 |
|---|---|
| `vectors/keygen_vectors.json` | `f72b91507579f234c6a6affa3c5d707b8ad2e3e39ef9ef572b3d4e91c8f4dc30` |
| `vectors/leaf_select_vectors.json` | `1482f02ad7dd879515243572d64002ef228c8d7ac5d74f3e966aaf8041953756` |
| `vectors/sign_verify_vectors.json` | `da344da83a4d61286828fa4d9c92054bfcf95b5140cce0595ca062c9eb1f09fd` |
| `vectors/primitives_vectors.json` | `3a530d31ac32d1eaab8ce3b8f4d325faec50f08179032f8c24f055346d571fa5` |
| `vectors/test_vectors_summary.md` | `b58cda8f3e7d0e42fc5189bfefbf41087795c768771eef6029f5d9a4cabf2266` |
| `vectors/large/keygen_vectors.json` | `db46ca87e42b3e51a48d8fc85bf6412f237c86c564b95795ad46d59f338dec42` |
| `vectors/large/sign_verify_vectors.json` | `1404d77581de4e5d6217df0601a35ca052e6b65d4fa662bdf88f3c7afff2eaaf` |
| `impl/vectors.json` | `9998e5100c752bd0e45079dc35c0c6983aee130c6ac2b6b75414cfb4497415ad` |

## Versions

The current vectors are version 3; version 3.1 changes only the tools and the workflows. The versions are listed in `CHANGELOG.md`. A new version keeps every case of the previous one unchanged unless the specification changes them. To depend on one version, pin its commit rather than `main`.

## Limitations

* All expected values come from one implementation. They have been checked against it, against a wrapper with the reference's calling conventions, against the upstream fingerprints of the valid vectors, against the reference implementation for the main set and the whole large set (depth-16 and depth-20 key generation, signing and verification), and, for the verification cases, against the C++ verifier of Hashcover, the C implementation shrincs-c and the Rust crate shrincs.
* The verification function of shrincs-c takes a key of exactly 48 bytes, so the 26 verification cases with a key of another length (empty, 47, 49 bytes) and the 12 upstream cases with an empty key cannot be passed to it and are skipped by its driver; a caller of that interface must reject such keys itself. The driver also leaves out two checks of the C++ driver: the shortened key, for the same reason, and `SignatureSize(indicator)`, which has no counterpart in shrincs-c. The Rust and Go drivers run every case and leave out only `SignatureSize(indicator)`, which the crate and the package do not expose.
* The stateless cases cover only the SHRINCS parameter set; they are not a test of standard SLH-DSA parameter sets. Upstream work in progress compares the stateless component with SLH-DSA vectors (SHRINCS/shrincs-bip#156).
* The upstream repository commits only the fingerprints of its CSV vectors, so the upstream cases run here are the files regenerated by the separate implementation; they are the upstream files because their SHA-256 match. The comparison in `MUTATIONS.md` (version 2) uses an emulation of the upstream invalid signatures, made before they could be reproduced.
* The rejection stage in each `comment` follows the order of the checks in the specification's `shrincs_verify`. Another correct implementation may reject the same input at a different step; only the boolean result is normative.
* Two checks cannot be isolated by any input: the empty-signature check (without it, reading the indicator byte fails) and the stateful length bounds (implied by the exact length check that follows them).
* The synthetic `verify_pass_tests` (custom tree shapes, including the largest leaf index `2**32 - 1` and depths above `BXMSS_MAX_DEPTH`) follow the verification algorithm of `shrincs_verify`. They check that a verifier adds no restriction of its own.
* One surviving mutant is equivalent in practice rather than in theory: a grinding loop limited to `2**15` counters differs only for a digest whose smallest valid counter is at least 32768, which has a probability of about `e**-500`.
* The large set was left out of the mutation testing; it exercises the same code as the depth-12 key with larger loops.
* The `ctx-missing`, `ctx-extra` and `ctx256-aliased` failure cases on the stateful path sign a second message with the same leaf, which a real signer must never do. The keys are test keys whose secret keys are published in the vectors.
* The full generation, including the large keys, ran with Python 3.13 and, for version 3, also with Python 3.15 on macOS arm64 (with 3.11 and 3.12 the generator reproduced the same `impl/vectors.json` when reusing the large keys); the weekly regeneration in the `vectors` workflow uses Python 3.13. The tools that the workflows do not run (mutation testing and the emulation of the upstream vectors) were run on version 2, with Python 3.11, 3.12 and 3.13.

## Scope

These vectors are supplementary material for the SHRINCS proposal.
They are intended to complement the authors' existing tests and ongoing vector-generation work, not replace the upstream test suite.

## Feedback

Suggestions, additional test cases, and alternative formats are welcome.
The collection can be adapted or incorporated into the project's preferred testing workflow.

## License

MIT, see [LICENSE](LICENSE).
