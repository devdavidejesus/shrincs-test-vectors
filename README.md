# SHRINCS Supplementary Test Vectors

[![vectors](https://github.com/devdavidejesus/shrincs-test-vectors/actions/workflows/vectors.yml/badge.svg?branch=main)](https://github.com/devdavidejesus/shrincs-test-vectors/actions/workflows/vectors.yml)
[![conformance](https://github.com/devdavidejesus/shrincs-test-vectors/actions/workflows/conformance.yml/badge.svg?branch=main)](https://github.com/devdavidejesus/shrincs-test-vectors/actions/workflows/conformance.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11 to 3.15](https://img.shields.io/badge/python-3.11%E2%80%933.15-blue.svg)](.github/workflows/vectors.yml)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](#reproducibility)

Supplementary test vectors for SHRINCS, BIP-363, for implementers and reviewers of the proposal: 773 deterministic cases, generated from the proposal text by a Python implementation written separately from the reference implementation.

They are checked every day against other implementations (see [Implementations checked](#implementations-checked)):

* **The reference implementation**, in [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) and in [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407): it passes the main set and the verification of the large set.
* **[shrincs-c](https://github.com/21Fruits/shrincs-c) (C) and [shrincs-go](https://github.com/phoebeorf/shrincs-go) (Go):** they agree with every verification case they can take.
* **[Hashcover](https://github.com/bitcoin-hashcover/bitcoin) (C++):** as of 2026-12-25 it follows the 64-bit index used before BIP-363, so its results differ from the expected ones on 21 of the 553 verification cases, exactly those that the earlier rule predicts (see [FXMSS index rule](#fxmss-index-rule)).

These are test results on the vectors, not an endorsement or an audit of any implementation.
shrincs-c, shrincs-go and Hashcover also run the upstream vectors of the SHRINCS authors, regenerated here byte for byte; with the implementation of this repository, each upstream invalid signature is also checked to fail for the reason its label gives (see [Upstream negative vectors](#upstream-negative-vectors)).

Specification: BIP-363, [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407), version 0.2.0, with the 32-bit FXMSS index of 2026-12-15, at commit `19e3902` (2026-12-18).
The vectors of version 3 were made on `0e04c85`; the ten commits since then do not change the result of key generation, signing or verification (see `CHANGELOG.md`). The cases added in versions 3.3 and 3.4 were checked against the text at `19e3902`.

The vectors are meant to support specification review, implementation testing and debugging, alongside the authors' own tests (see [Scope](#scope)).

[Quick start](#quick-start) · [Using these vectors](#using-these-vectors-in-your-implementation) · [Checked every day](#what-is-checked-every-day) · [Upstream negative vectors](#upstream-negative-vectors) · [Contents](#contents) · [Validation](#validation) · [Reproducibility](#reproducibility) · [Versions](#versions) · [Limitations](#limitations)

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

# The C++, C and Go checks of the conformance workflow, on a checkout of
# bitcoin-hashcover/bitcoin, 21Fruits/shrincs-c or phoebeorf/shrincs-go:
bash ci/check.sh cxx path/to/bitcoin
bash ci/check.sh c path/to/shrincs-c
bash ci/check.sh go path/to/shrincs-go
```

## Using these vectors in your implementation

### Python

`tests.py` runs the module directly (`python3 -I tests.py path/to/your_shrincs.py`).
It accepts the API of the reference implementation and a `_Hasher`-based one.
Its options are listed under [Reproducibility](#reproducibility).

### Any other language

1. Write the verification cases as TSV with `ximpl/flatten_verify.py`, one case per line: `id`, `pubkey`, `msg`, `ctx`, `signature` in lower-case hex (possibly empty), and `expected` (`1` valid, `0` invalid).
   To get the upstream cases, add the upstream CSV files, regenerated as in the Quick start, to the same command.
2. Write a driver.
   It reads the TSV on standard input and prints one line per case: `OK` or `MISMATCH`, the id, the expected and the obtained result (`SKIP` for a case its interface cannot take).
   `ximpl/cxx/verify_tsv.cpp`, `ximpl/c/verify_tsv.c` and `ximpl/go/main.go` are such drivers for three interfaces.
   Each also applies, to each valid case, changes that must make it fail: flipped bytes, shortened and extended signatures, another message or context.
   Adapting one of them to another interface is usually a matter of the call to the verifier.
3. Run `python3 -I ci/rules.py cases.tsv driver.out`.
   It says whether the output follows BIP-363, the 64-bit index used before it, or neither.

`bash ci/check.sh cxx|c|go DIR` does all of this for the three interfaces above.

For the other APIs (key generation, leaf selection, signing), read the JSON files of `vectors/`, documented field by field in `vectors/test_vectors_summary.md`.

### Hashcover format

The file written with `--hashcover` has the format of Hashcover's `src/test/data/shrincs_vectors.json`.
It can be used in its place by the tests of `src/test/shrincs_tests.cpp`.
The C++ check applies to each valid case the checks that its `reference_vectors` and `signature_size` tests apply to each valid vector: signature size, changed signature bytes, key, message and context, shortened and extended signatures.
These checks are reimplemented in `ximpl/cxx/verify_tsv.cpp`.

### When a case fails

Its `comment` in `vectors/` names the change.
For the `verify-bad-v2-` and `verify-bad-v3-` cases, the comment also names the first check of `shrincs_verify` that rejects it.
An upstream label names only the change.
`diagnose(message, signature, ctx, pk)` of `impl/shrincs_diag.py` gives, for any input, that check and every intermediate value of the verification, to compare with yours.

## What is checked every day

### Implementations checked

| Implementation | Source | What runs | Workflow |
|---|---|---|---|
| Reference implementation | [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip), `main`, `impl/shrincs.py` | Main set; large set, verification only; the committed CSV fingerprints | `vectors.yml`, daily |
| Reference implementation in the BIP | [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407), `bip-0363/impl/shrincs.py` | Main set; large set, verification only | `vectors.yml`, daily |
| C++ verifier of Hashcover | [bitcoin-hashcover/bitcoin](https://github.com/bitcoin-hashcover/bitcoin), branch `p2mr-checkshrincs`, `src/crypto/shrincs.cpp` | Every verification case (553) and the upstream cases (291), built with and without sanitizers, with the checks of its own tests on each valid case | `conformance.yml`, daily |
| C implementation shrincs-c | [21Fruits/shrincs-c](https://github.com/21Fruits/shrincs-c), branch `main`, `src/shrincs.c` | Every verification case with a 48-byte key (527 of 553; 276 of the 291 upstream cases), built with and without sanitizers, with the checks of the C++ driver that its interface allows on each valid case | `conformance.yml`, daily |
| Go package shrincs-go | [phoebeorf/shrincs-go](https://github.com/phoebeorf/shrincs-go), branch `main`, `verify.go` and the files it calls | Every verification case (553) and the upstream cases (291), with the checks of the C++ driver that its interface allows on each valid case | `conformance.yml`, daily |
| The implementation of this repository | `impl/shrincs_indep.py` | Every check; the full regeneration of the vectors every week | `vectors.yml` |

The workflows also run on every push to `main` and on every pull request.
The `preview` job of `vectors.yml`, started by hand, runs an open SHRINCS pull request that would change the vectors.
It is informational and does not fail the workflow.

### Upstream cases

The upstream cases are the CSV vectors whose fingerprints the SHRINCS repository commits:

* the 15 valid and 275 invalid signatures of the `negative-test-vectors` branch at `b53ebe2` ([SHRINCS/shrincs-bip#144](https://github.com/SHRINCS/shrincs-bip/pull/144));
* the verify-only signature of [SHRINCS/shrincs-bip#170](https://github.com/SHRINCS/shrincs-bip/pull/170) at `1ad8847`: a stateful signature with the second WOTS+C counter that reaches the constant sum, which a verifier must accept.

Since only the fingerprints are committed, each conformance job regenerates the files with `tools/reproduce_upstream_fp.py`, which fails unless every SHA-256 matches the committed one.

### FXMSS index rule

For the C++, C and Go implementations, `ci/rules.py` names the FXMSS index rule that each one follows, for each of the two sets (the cases of this repository and the upstream cases), in the log and in the job summary:

* **BIP-363:** every case matches.
* **The 64-bit index used before BIP-363** ([SHRINCS/shrincs-bip#167](https://github.com/SHRINCS/shrincs-bip/pull/167) changed it on 2026-12-15): exactly the cases on which the two rules disagree differ, each with the result of the 64-bit rule.
  These are 21 of the cases of this repository, and 4 of the upstream cases: the valid signatures at leaf depths 39, 63, 65 and 255, which the 64-bit rule rejects.
  That rule rejects every upstream invalid signature too.

Any other difference fails the job.
The 64-bit rule is modelled by the implementation of this repository with the earlier constants.
That model reproduces the fingerprints committed upstream under that rule (see [Validation](#validation)).
The summary of each conformance job starts with the repository and the commit that were checked.

### Status on 2026-12-25

The index width is read from the source of each head; the rule each run finds is in its job summary.

| Implementation | Head | `FXMSS_INDEX_BITS` in the source | Rule expected |
|---|---|---|---|
| Hashcover, `p2mr-checkshrincs` | `4c336d6` (2026-12-13 UTC) | 64 (`src/crypto/shrincs.cpp`) | the 64-bit index used before BIP-363 |
| shrincs-c, `main` | `34992dc` (2026-12-18) | 32 (`src/shrincs.c`, since `828a4dd`; 64 at `3d5a695`, its head when version 3 was published) | BIP-363 |
| shrincs-go, `main` | `5c5b8e8` (2026-12-17) | 32 (`FxmssIndexBits`, `params.go`) | BIP-363 |

Each conformance job checks out the branch named in the table (`ref: p2mr-checkshrincs` or `ref: main` in `conformance.yml`), not a fixed commit.
Every run tests the latest code of that branch.
The commits named above are the heads seen on the dates given, not pins.

### Inclusion criterion

An implementation is checked every day if its license allows it (all three are MIT) and either:

* it is the implementation of a published proposal (Hashcover), or
* it follows BIP-363 as it stands: its daily run finds the BIP-363 rule on both sets (shrincs-c and shrincs-go on 2026-12-25).

When a change of BIP-363 changes verification results, an implementation of the second kind that does not follow it within 30 days leaves the workflow.
One that meets the criterion can be added with a driver in `ximpl/`.

## Upstream negative vectors

Reproducing the upstream generator byte for byte shows that it is deterministic.
It does not show that each invalid signature tests what its label says.
`ci/negative_check.py` checks that, with the implementation of this repository, for every invalid signature of the upstream CSV files:

* **The mutation.** The vector differs from its base valid signature (the valid row it is built on) only where the label says, and in the way it says: one bit, appended bytes, the indicator byte, one more step of each changed chain, another context...
* **The stage.** The first check of `shrincs_verify` that rejects it is the one that the label implies.
  When the change is in the signature or the digest, so is the first intermediate value that differs from the base, read with the diagnostic mode of `impl/shrincs_diag.py`.
  For example, a flipped bit in a WOTS node must reach the final root through that WOTS public key, not fail a length check.
* **The inverse.** Undoing the change gives a valid signature.
  Where the label says that only one check rejects the vector (the WOTS+C constant sum), the vector verifies once that check alone is removed.

Each vector is then declared (fails for the stated reason), other, or accepted (a wrong vector).
A label without a rule fails the check, so a new upstream category is looked at before it is accepted.

Where it runs:

* `ci/check.sh self` runs it on `b53ebe2` (275 of 275 declared) and on `1b72f16`.
  On `1b72f16` it must flag exactly its 3 WOTS-TW vectors.
  They were signed with chains one step too far in all five hypertree layers, and layers 1 to 4 each sign the wrong root of the layer below.
  The author replaced them by a single bit flip in `ad8b78b`.
* The daily `upstream` job runs it on the CSV files of the SHRINCS checkout if it commits them, else on those regenerated for its state.
  A state that commits them is not accepted by `ci/upstream_fp.py` yet, so the job fails anyway, naming the wrong vectors too.
  When a vector does not pass, the job fails with the vector, its label and the reason.

## Contents

### The two sets

The main set, `vectors/`, holds 736 checks and runs in a few minutes with a straightforward implementation.
The large set, `vectors/large/`, holds 37 checks on real BXMSS trees of depth 16 and 20.
Their key generation and stateful signing must compute the whole tree (`2**16` and `2**20` WOTS+C keys).

| Kind of case | Cases |
|---|---|
| Key generation, valid structures | 19 (incl. BXMSS depth 16 and 20) |
| Key generation, invalid structures | 10 (incl. BXMSS depth 33, the first above `BXMSS_MAX_DEPTH`) |
| Leaf selection | 51 |
| Stateful signatures | 72 (every leaf of a UXMSS and a BXMSS tree of depth 3; leaf depths 17, 24 and 25 around the 3-byte leaf index; leaf depths 31, 32 and 33 around the 32-bit index; leaf depths 63, 64, 65 and 255; first, middle and last leaf of BXMSS depth 16 and 20; one signing case with `opt_rand`, which the stateful path ignores) |
| Stateless signatures | 35 on 14 key structures; 28 of them use 12 structures and cover the 12 combinations of message length 0/1/32/1000 and context length 0/1/255, each with `opt_rand` null and with fixed random bytes, plus 4 with `opt_rand` equal to `pk_seed` (5 such cases in all) |
| Stateless fallback (counter past the last leaf) | 10 (2 of them at the counters `2**32 + 17` and `2**64 - 1`, one with `opt_rand`) |
| Signing errors | 13 |
| Verification failures | 427 |
| Verification successes outside signing cases | 9 (6 on custom tree shapes; 1 with a WOTS+C counter that is not the smallest; 2 on a public key with one root set to `zeros(16)`) |
| Primitives | 10 |

Each valid signing case is also verified, so `vectors/test_vectors_summary.md` counts it as two checks.

### Invalid signatures

The invalid signatures cover every category of the SHRINCS authors' negative vector generator (`SHRINCS/shrincs-bip`, branch `negative-test-vectors` at `eec73d1`; the categories are the same at `1b72f16`; those added at `b53ebe2` run here as upstream cases).
The categories are: message, `sl_root` and `sf_root` flips, empty public key, randomizer flip, signature body flip, appended bytes, empty signature, missing and extra context, incorrect indicator, incorrect WOTS+C counter, a WOTS+C counter whose indexes miss the constant sum, invalid FXMSS node index, and WOTS+C and WOTS-TW signatures whose chains were not iterated correctly.
They are built on UXMSS and BXMSS keys, on stateful and stateless signatures.

Some extra constructions make sure that only one specific check can reject them:

* one chain moves a step forward and another a step back, so the required sum or checksum still holds;
* the counter is ground again after a header field is changed;
* a FORS leaf is taken from the neighbouring position with a consistent path;
* a 256-byte context aliases a valid signature when the length byte is reduced modulo 256.

Four cases (`index-width-64bit`) take a valid signature at a leaf deeper than 32 and write its leaf index with the width of the 64-bit index used before BIP-363.
A verifier that still follows that rule accepts them.

### Comments and isolation

Every failure case whose name starts with `verify-bad-v2-` (345 cases) or `verify-bad-v3-` (31 cases) has a `comment`.
It names the base signature, what was changed, and the first check of `shrincs_verify` that rejects it.
The 34 failure cases of version 1 keep their original comments.
The two synthetic cases `verify-bad-synthetic-index-range-d20` and `-d31` are rejected only by the leaf index range check (depth 31 is the deepest leaf that has one).
For every check that can be isolated, the main set holds at least one case that this check alone rejects (see "Isolation" in `vectors/test_vectors_summary.md`).

### Cases added in version 3.3

Each of them catches a fault of an implementation that no case of version 3 catches.
Here, upstream means the CSV vectors of the SHRINCS repository on 2026-12-19: main at `72c56c1`, the `negative-test-vectors` branch at `b53ebe2` and SHRINCS/shrincs-bip#170 at `1ad8847` (see [Upstream cases](#upstream-cases)).

* `sign-U3-ctr1-optrand`: the signing case of `sign-U3-ctr1` with `opt_rand` set.
  The stateful path ignores `opt_rand` (`PRF_msg_sf` takes no additional randomness, so stateful signing is deterministic), and the expected signature is that of `sign-U3-ctr1`.
  A signer that mixes `opt_rand` into the stateful randomizer signs two different digests with one WOTS+C key when a call is repeated with the same counter.
  No upstream vector has a stateful signature with `opt_rand`.
* `sign-B5-ctr4294967313` and `sign-U3-ctr18446744073709551615`: the stateless fallback at the state counters `2**32 + 17` and `2**64 - 1`, the largest `UInt64`.
  A signer that truncates the counter to 32 bits signs with leaf 17 of B5, which `sign-B5-ctr17` already used; one that reads it as a signed 64-bit integer gets -1.
  The second case also has `opt_rand`, which the fallback, a stateless signature, uses.
  Before, only the leaf selection cases had a counter of `2**32` or more, and no signing case did.
* `sign-U255-ctr16`, `sign-U255-ctr23` and `sign-U255-ctr24`: stateful signatures at leaf depths 17 and 24, the first and the last with a 3-byte leaf index, and 25, the first with 4 bytes.
  Before, the only valid signatures with a 3-byte index were in the large set, at depth 20, and no valid signature had a leaf at depth 17, 24 or 25, here or upstream.
* `verify-ok-v3.3-B3-ctr5-next-counter`, in the `verify_pass_tests` of the group `B3`: the signature of `sign-B3-ctr5` with the next WOTS+C counter that reaches the constant sum (150 instead of 42) and the chains signed for that counter.
  `shrincs_verify` accepts every counter that reaches the constant sum; a verifier that requires the smallest one, which a signer must use, rejects it.
  Upstream, only the verify-only vector of SHRINCS/shrincs-bip#170 has this property.

A WOTS+C counter of 0 was already in version 3, in `sign-U2-ctr2` and `verify-ok-synthetic-2`; the upstream vectors have none.

### Cases added in version 3.4

Seventeen verification cases, in a group of their own, `chosen-roots`, which comes last in `vectors/sign_verify_vectors.json`, so no earlier case changes its `tc_id`.
Each of them catches a fault of a verifier that no other case catches, here or among the 290 signatures of the `negative-test-vectors` branch at `b53ebe2` (15 valid, 275 invalid); `ci/fault_check.py` plants each fault and checks this.

The root that a verifier recomputes from a correctly signed digest depends only on the one-time keys and the authentication path, not on the roots written in the public key.
The holder of the secret key can therefore write another root in the public key and sign for that key: every check passes except the final comparison.
Setting a root to a constant such as `zeros(16)` is also one of the ways in which BIP-363 allows a component to be disabled.

| Cases (`verify-ok-v3.4-` or `verify-bad-v3.4-` and this name) | Result | Faulty verifier that they catch |
|---|---|---|
| `sf-root-zeros-stateless`, `sl-root-zeros-stateful` | valid | Refuses a public key with one component disabled by `zeros(16)`, for a signature of the other component |
| `sf-root-first-bit`, `sl-root-first-bit` | invalid | Leaves the first byte of the root out of the comparison, for example by comparing only the last 8 or 15 bytes |
| `sf-root-last-bit`, `sl-root-last-bit` | invalid | Leaves the last byte of the root out of the comparison, for example by comparing only the first 8 or 15 bytes |
| `sf-root-zero-byte`, `sl-root-zero-byte` | invalid | Compares the roots as C strings, which end at the first zero byte |
| `sf-root-xor-halves`, `sl-root-xor-halves` | invalid | Compares the XOR of the two halves of each root |
| `sf-root-in-sl-root`, `sl-root-in-sf-root` | invalid | Accepts a signature that matches either root of the public key |
| `zeros-wots-c-sum`, `zeros-index-range`, `zeros-length`, `zeros-stateless-length` | invalid | Turns that failed check into an all-zero root and compares it with the public key, so that anyone can sign for a disabled component |
| `indicator-255-depth-0` | invalid | Reads the indicator 255 with a length other than 5777 as a stateful leaf at height 255, without the minimum length of a stateful signature |

The faults come from the list that Bortlesboat [posted on SHRINCS/shrincs-bip#144](https://github.com/SHRINCS/shrincs-bip/pull/144) on 2026-12-22, read from the text of the comment, with variants added here: on the other root, on 15 bytes and on the last bytes of the root.

### Files

| Path | What it is |
|---|---|
| `vectors/`, `vectors/large/` | The test vectors, one JSON file per API, laid out like the BIP-445 vectors; `vectors/test_vectors_summary.md` documents every field |
| `tests.py` | Runs any SHRINCS implementation against the vectors |
| `ximpl/flatten_verify.py` | Writes the verification cases, or the upstream CSV vectors, as TSV, or in the format of Hashcover's vectors, for implementations in other languages |
| `ximpl/cxx/verify_tsv.cpp` | Driver for a C++ verifier with the interface of Hashcover's `src/crypto/shrincs.h` |
| `ximpl/c/verify_tsv.c` | Driver for a C verifier with the interface of shrincs-c's `src/shrincs.h` |
| `ximpl/go/main.go` | Driver for a Go verifier with the interface of the shrincs-go package (`shrincs.Verify`) |
| `impl/shrincs_indep.py` | The Python implementation used to generate the vectors (since version 3 with the 32-bit FXMSS index of BIP-363) |
| `impl/shrincs_diag.py` | Diagnostic mode of that implementation: the first check that rejects an input and the intermediate values of the verification, without changing the implementation |
| `impl/gen_vectors.py`, `impl/gen_vectors_v2.py`, `impl/gen_vectors_v3.py`, `impl/gen_vectors_v3_3.py`, `impl/gen_vectors_v3_4.py` | Generate `impl/vectors.json` (all 773 cases in one file); the version 1 cases come first, then those added in versions 2, 3, 3.3 and 3.4 |
| `convert.py` | Converts `impl/vectors.json` into the files in `vectors/` |
| `roundtrip.py` | Checks that `vectors/` holds exactly the cases of `impl/vectors.json`, or (`--subset`) every case of an older `vectors.json` (this held for version 1 within version 2, and holds for versions 3 and 3.3 within version 3.4; version 3 changes some cases of version 2, see `tools/version_diff.py`) |
| `ci/check.sh`, `.github/workflows/` | The checks of the workflows, which can also be run locally (`bash ci/check.sh` lists them) |
| `ci/rules.py` | Names the FXMSS index rule (BIP-363 or the earlier 64-bit one) that a verifier follows, from the output of its driver |
| `ci/upstream_fp.py` | Checks that a SHRINCS checkout is in one of the known states of main (before or after SHRINCS/shrincs-bip#144, each with or without SHRINCS/shrincs-bip#170) and that every fingerprint of that state is regenerated here |
| `ci/negative_check.py` | Checks that each upstream invalid signature fails for the reason its label gives (see [Upstream negative vectors](#upstream-negative-vectors)) |
| `ci/negative_check_test.py` | Changes single upstream invalid signatures so that they fail for another reason, or verify, builds the ones the branch does not have (WOTS-TW chains one step further in one layer), and checks that `ci/negative_check.py` flags the former and accepts the latter; also its output, its summary and its usage errors |
| `ci/shrincs_diag_test.py` | Checks `impl/shrincs_diag.py` beyond its own test: the events of every valid signature, random changes of the verification cases with a fixed seed (the result of `shrincs_verify`, the stage of `gen_vectors_v2.reject_stage`, the module left as it was), and that its test fails on a wrong diagnosis |
| `ci/upstream_fp_test.py` | Builds the `vectors/` directory of a SHRINCS checkout in each known state of main and in others, also at random with a fixed seed, and checks that `ci/upstream_fp.py` accepts exactly the known states |
| `ci/rules_test.py` | Writes the output of a driver that follows each FXMSS index rule, and changes of it, and checks that `ci/rules.py` names the rule for the former only |
| `ci/fault_check.py` | Plants faults in a verifier, one at a time, and checks that each is caught by the vectors, those of version 3.4 by their own case alone, and (`--upstream`) that the vectors of the `negative-test-vectors` branch catch none of them |
| `ci/version_diff_test.py` | Changes single cases of versions 3.3 and 3.4, their order and `meta`, and checks that `tools/version_diff.py --appended` flags each change |
| `tools/version_diff.py` | Checks that version 3 changes the cases of version 2 only where BIP-363 changed them, and (`--appended`) that versions 3.3 and 3.4 only append cases to the version before them |
| `tools/reproduce_upstream_fp.py` | Regenerates byte for byte the CSV vectors committed as fingerprints in the SHRINCS repository (main, the `negative-test-vectors` branch at `b53ebe2` and at `1b72f16`, SHRINCS/shrincs-bip#170, and the earlier ones of the 64-bit rule) and compares their SHA-256 |
| `tools/mutate.py` | Mutation testing: generates single-fault variants of an implementation and runs `tests.py` on each |
| `tools/isolation_check.py` | Checks that each isolating failure case is accepted once its check alone is removed from the implementation |
| `tools/upstream_emulation.py` | Builds an emulation of the upstream vectors (valid ones byte-identical, invalid ones rebuilt by category) and runs an implementation against it |
| `MUTATIONS.md`, `tools/mutation_results.json`, `tools/build_mutation_report.py` | Mutation testing report, the outcome for every mutant, and the script that writes the report from it and from `impl/vectors.json` |
| `CHANGELOG.md` | The versions of the collection |

## Validation

* **Reference comparison.** The reference implementation of SHRINCS/shrincs-bip main at `c0cccc6` (`impl/shrincs.py`, the same file as `bip-0363/impl/shrincs.py` of bitcoin/bips#2407 at `0e04c85`) passes, run on macOS arm64 with Python 3.15:
  * the main set: 706/706 checks, 240/240 extra checks;
  * the large set with `--verify-only`: 27/27 checks, 20/20 extra checks;
  * the depth-16 large cases (`--keys B16`): 18/18 checks, 10/10 extra checks.

  The large set is unchanged since version 2, when the reference also passed the depth-20 large cases (`--keys B20`, 19/19 checks, 10/10 extra checks).
  These figures are those of version 3. The 30 checks that versions 3.3 and 3.4 add to the main set are run on the reference by the daily jobs of `vectors.yml`.
  For version 1, the reference was also compared against the 198 cases (211 comparisons) and in 554 differential checks, with no mismatches.
* **Upstream fingerprints.** The separate implementation regenerates, byte for byte, every CSV vector file whose fingerprint [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) commits.
  Run with the 64-bit constants used before BIP-363, it also regenerates the fingerprints committed under that rule.

  | Upstream state | `tools/reproduce_upstream_fp.py` | Files | SHA-256 |
  |---|---|---|---|
  | main since `74180e3`, the merge of SHRINCS/shrincs-bip#167 (`f1af5a7` on 2026-12-25) | no option | `vectors/keygen.csv`, `vectors/signatures_valid.csv` | `bb95274a...`, `7db1e210...` |
  | the `negative-test-vectors` branch at `b53ebe2`, SHRINCS/shrincs-bip#144 | `--branch` | the same two files and `vectors/signatures_invalid.csv` | `bb95274a...`, `369a02b9...`, `2a6b60b4...` |
  | the same branch at its previous head `1b72f16` | `--branch-1b72f16` | the same three files | `bb95274a...`, `89f3ba1f...`, `81862945...` |
  | SHRINCS/shrincs-bip#170 at `1ad8847` | `--pr170` | `vectors/signatures_verify_only.csv` | `07d15cac...` |
  | 64-bit rule: main from `c08ba91` to `e53fecc`, the last commit before SHRINCS/shrincs-bip#167 was merged | `--rule64` | `vectors/keygen.csv`, `vectors/signatures_valid.csv` | `bb95274a...`, `d63891b6...` |
  | 64-bit rule: the `negative-test-vectors` branch at `eec73d1`, a commit that no branch of the remote holds since the branch was rewritten | `--rule64` | `vectors/signatures_valid.csv`, `vectors/signatures_invalid.csv` (its 140 invalid signatures) | `7bb32efe...`, `9340b708...` |

  The upstream generator signs some invalid signatures with monkey-patched code: 20 of them, in two categories, at `b53ebe2`, and 21 such signatures, in three categories, at `1b72f16`.
  They are regenerated byte for byte too.
* **Upstream negative vectors.** Every one of the 275 invalid signatures of `b53ebe2` fails for the reason its label gives, and only that change was made to its base signature (see [Upstream negative vectors](#upstream-negative-vectors)).
  At `1b72f16`, 177 of 180 do; the 3 others are the WOTS-TW vectors that `b53ebe2` replaced.
* **Version 3 against version 2.** `tools/version_diff.py` checks that every case of version 2 is unchanged except those that BIP-363 changed:
  * the 9 stateful signatures with a leaf deeper than 32, the 61 verification cases built on them (all but the two with an empty signature) and the synthetic case at depth 255 with index 0: only their leaf index changes, now written in 4 bytes instead of up to 8;
  * 6 leaf selections on BXMSS depth 63 and 64, which are no longer valid structures, are replaced in place by cases at depth 31 and 32;
  * 4 synthetic cases at indices of `2**32` and above move to indices below `2**32`;
  * `verify-bad-synthetic-index-range-d63` becomes `-d31`.
* **Version 3.3 against version 3, and 3.4 against 3.3.** `tools/version_diff.py --appended` checks that every case of the earlier version is unchanged and in its place, and that exactly the cases listed above are appended.
* **Planted faults.** `ci/fault_check.py` runs a verifier with one of 29 faults at a time on the 553 verification cases: each of the 21 faults of version 3.4 changes the result of its own case only, and each of the 8 others is caught by an earlier case.
  None of the 29 is caught by the 290 signatures of the `negative-test-vectors` branch at `b53ebe2`.
* **Other implementations.** See [Implementations checked](#implementations-checked).
* **Mutation testing** (`MUTATIONS.md`, made on version 2). 1675 single-fault variants of the separate implementation: 1665 from syntax-tree operators, and 10 targeted ones that each remove one verification check.
  * The vectors detect 1416 of them, plus 3 that hang on a case that expects an error.
  * 74 survive and do not change any output (the reason for each is in `tools/mutation_results.json`).
    3 more time out but give the same output, only slower.
  * The other 179 fail to import, most of them because of the implementation's own consistency check of derived constants.
    Run again with that check neutralized, 107 of them are detected by the vectors, 64 do not change any output, and 8 cannot be imported at all.
  * Two targeted variants survived version 1 and the first draft of version 2: a verifier without the WOTS+C constant-sum check, and a verifier without the context length check.
    Version 2 detects both.

  The same variants were run against an emulation of the upstream vectors, made on version 2, before the upstream invalid signatures could be reproduced (see `MUTATIONS.md` for what the emulation does and does not reproduce).
  `MUTATIONS.md` is kept as it was made on version 2: `tools/build_mutation_report.py` also reads the isolating cases from `impl/vectors.json`, so on the current version it would change the isolation counts of `sf-root` (70 and 84 to 93 and 107), `sl-root` (112 and 112 to 117 and 117) and `wots-c-sum` (7 and 9 to 9 and 11).
* **Mutation testing of the version 3.2 checks** (`ci/negative_check.py`, `impl/shrincs_diag.py`, `ci/upstream_fp.py`, `ci/rules.py`), each mutant run with the checks of `ci/check.sh self`, led to tests for the mutants that survived, in the four `ci/*_test.py` files (see `CHANGELOG.md`).

These results describe the tested implementations and inputs; they should not be interpreted as a formal security audit or proof of correctness.

## Reproducibility

Standard library only.
The checks of `ci/check.sh self` run with Python 3.11 to 3.15 in the `vectors` workflow.
The C++ and C checks need a C++20 and a C99 compiler with AddressSanitizer and UndefinedBehaviorSanitizer (`CXX=g++` and `CC=gcc` on Linux if clang lacks them).
The Go check needs the Go version named by the `go` directive of the module (1.27.5 at `5c5b8e8`).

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

# What version 3 changed in version 2, and what versions 3.3 and 3.4 added:
git show df802df:impl/vectors.json > /tmp/v2.json && git show bc36456:impl/vectors.json > /tmp/v3.json
git show 2430ef3:impl/vectors.json > /tmp/v3.3.json
python3 -I tools/version_diff.py /tmp/v2.json /tmp/v3.json
python3 -I tools/version_diff.py --appended /tmp/v3.json /tmp/v3.3.json
python3 -I tools/version_diff.py --appended /tmp/v3.3.json impl/vectors.json
python3 -I ci/version_diff_test.py /tmp/v3.3.json impl/vectors.json

# Planted faults, each caught by the vectors:
python3 -I ci/fault_check.py vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json

# Isolation of the rejection checks, and the upstream fingerprints:
python3 -I tools/isolation_check.py impl/shrincs_indep.py impl/vectors.json
python3 -I tools/reproduce_upstream_fp.py
python3 -I tools/reproduce_upstream_fp.py --branch
python3 -I tools/reproduce_upstream_fp.py --branch-1b72f16
python3 -I tools/reproduce_upstream_fp.py --pr170
python3 -I tools/reproduce_upstream_fp.py --rule64

# The upstream negative vectors fail for the reasons they give, and the diagnostic mode is right:
python3 -I tools/reproduce_upstream_fp.py --branch up && python3 -I ci/negative_check.py up
python3 -I impl/shrincs_diag.py vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json

# At 1b72f16, exactly its 3 WOTS-TW vectors are flagged; then the tests of the checks:
python3 -I tools/reproduce_upstream_fp.py --branch-1b72f16 up-1b72f16 && python3 -I ci/negative_check.py --known 1b72f16 up-1b72f16
python3 -I ci/negative_check_test.py up up-1b72f16
python3 -I ci/upstream_fp_test.py up
python3 -I ci/shrincs_diag_test.py vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json
python3 -I ximpl/flatten_verify.py cases.tsv vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json && python3 -I ci/rules_test.py cases.tsv

# Mutation testing (about an hour on two cores), and the report:
python3 -I tools/mutate.py run impl/shrincs_indep.py vectors /tmp/mutation.json --jobs 2
python3 -I tools/build_mutation_report.py

# The checks of the workflows:
bash ci/check.sh self
bash ci/check.sh upstream path/to/shrincs-bip
```

`tests.py` accepts both the reference API (module-level `F`, `PRF`, `H_grind` taking an ADRS object, and `Err(error)` results) and a `_Hasher`-based API; see its docstring.
Its options are `--large`, `--all`, `--keys K,...`, `--verify-only`, `--fail-fast`, `-q` and `--timing FILE`.
`--keys` takes group names as in `tg_id`, case-sensitive (`B16` and `B20` in the large set); a name that matches nothing is a usage error (exit status 2).

Running times:

* the reference implementation on macOS arm64 (Python 3.15.2), measured with version 2 (652 checks in the main set): main set 197 s; depth-16 large cases (`--keys B16`) 315 to 326 s; depth-20 large cases (`--keys B20`) 7496 s (about 2 hours 5 minutes); large set with `--verify-only` under a second;
* the separate implementation on a 2-core machine: main set 31 s with version 3; large set 13 minutes with version 2.

SHA-256 of the vector files:

| File | SHA-256 |
|---|---|
| `vectors/keygen_vectors.json` | `f72b91507579f234c6a6affa3c5d707b8ad2e3e39ef9ef572b3d4e91c8f4dc30` |
| `vectors/leaf_select_vectors.json` | `1482f02ad7dd879515243572d64002ef228c8d7ac5d74f3e966aaf8041953756` |
| `vectors/sign_verify_vectors.json` | `dd2aa26e7becdaf438b79ee21d45d5fafcb58e2553628ea268dd8d89996b3d7f` |
| `vectors/primitives_vectors.json` | `3a530d31ac32d1eaab8ce3b8f4d325faec50f08179032f8c24f055346d571fa5` |
| `vectors/test_vectors_summary.md` | `2c5c24a29189efb551a911689a950efcddb769c27e0a43f4a551ad2a2d4cb316` |
| `vectors/large/keygen_vectors.json` | `db46ca87e42b3e51a48d8fc85bf6412f237c86c564b95795ad46d59f338dec42` |
| `vectors/large/sign_verify_vectors.json` | `1404d77581de4e5d6217df0601a35ca052e6b65d4fa662bdf88f3c7afff2eaaf` |
| `impl/vectors.json` | `cd8f9e49fedf1a3df47e3d071497a6b4c07cd5e61c1e4ffce11e4df610f6de9d` |

## Versions

The current vectors are version 3.4: the cases of version 3, unchanged, the 13 cases added in version 3.3 (see [Cases added in version 3.3](#cases-added-in-version-33)) and 17 verification cases (see [Cases added in version 3.4](#cases-added-in-version-34)), all in the main set; versions 3.1 and 3.2 changed only the tools, the workflows and the documentation.
The versions are listed in `CHANGELOG.md`.
A new version keeps every case of the previous one unchanged unless the specification changes them.
To depend on one version, pin its commit rather than `main`.

## Limitations

* All expected values come from one implementation.
  They have been checked against it, against a wrapper with the reference's calling conventions, and against the upstream fingerprints of the valid vectors.
  They have also been checked against the reference implementation for the main set and the whole large set (depth-16 and depth-20 key generation, signing and verification).
  The verification cases have also been checked against the C++ verifier of Hashcover, the C implementation shrincs-c and the Go package shrincs-go.
* The verification function of shrincs-c takes a key of exactly 48 bytes.
  The 26 verification cases with a key of another length (empty, 47, 49 bytes) and the 15 upstream cases with an empty key cannot be passed to it, so its driver skips them.
  A caller of that interface must reject such keys itself.
  The driver also leaves out two checks of the C++ driver: the shortened key, for the same reason, and `SignatureSize(indicator)`, which has no counterpart in shrincs-c.
  The Go driver runs every case and leaves out only `SignatureSize(indicator)`, which the package does not expose.
* The stateless cases cover only the SHRINCS parameter set; they are not a test of standard SLH-DSA parameter sets.
  Upstream work in progress compares the stateless component with SLH-DSA vectors (SHRINCS/shrincs-bip#156).
* The upstream repository commits only the fingerprints of its CSV vectors, so the upstream cases run here are the files regenerated by the separate implementation.
  They are the upstream files because their SHA-256 match.
  The comparison in `MUTATIONS.md` (version 2) uses an emulation of the upstream invalid signatures, made before they could be reproduced.
* The rejection stage in each `comment` follows the order of the checks in the specification's `shrincs_verify`.
  Another correct implementation may reject the same input at a different step; only the boolean result is normative.
* Two checks cannot be isolated by any input: the empty-signature check (without it, reading the indicator byte fails) and the stateful length bounds (implied by the exact length check that follows them).
* The synthetic `verify_pass_tests` (custom tree shapes, including the largest leaf index `2**32 - 1` and depths above `BXMSS_MAX_DEPTH`) follow the verification algorithm of `shrincs_verify`.
  They check that a verifier adds no restriction of its own.
* One surviving mutant is equivalent in practice rather than in theory: a grinding loop limited to `2**15` counters differs only for a digest whose smallest valid counter is at least 32768, which has a probability of about `e**-500`.
* The large set was left out of the mutation testing; it exercises the same code as the depth-12 key with larger loops.
* The `ctx-missing`, `ctx-extra` and `ctx256-aliased` failure cases on the stateful path sign a second message with the same leaf, which a real signer must never do.
  `verify-ok-v3.3-B3-ctr5-next-counter` signs the message of `sign-B3-ctr5` with the same leaf and a second counter, which reveals other chain values of that WOTS+C key.
  The keys are test keys whose secret keys are published in the vectors, or, for the `synthetic` and `chosen-roots` groups, derived from published labels.
* BIP-363 lets a signer restrict the counter range it supports (On Managing State); its caller then passes `None` once that range is exhausted.
  A signer whose interface cannot take the counters `2**32 + 17` and `2**64 - 1` cannot run `sign-B5-ctr4294967313` and `sign-U3-ctr18446744073709551615`; it must not reduce them to a smaller counter either.
* The full generation, including the large keys, ran with Python 3.13 and, for version 3, also with Python 3.15 on macOS arm64.
  With 3.11 and 3.12 the generator reproduced the same `impl/vectors.json` when reusing the large keys.
  The weekly regeneration in the `vectors` workflow uses Python 3.13.
  The tools that the workflows do not run (mutation testing and the emulation of the upstream vectors) were run on version 2, with Python 3.11, 3.12 and 3.13.

## Scope

These vectors are supplementary material for the SHRINCS proposal.
They are intended to complement the authors' existing tests and ongoing vector-generation work, not replace the upstream test suite.

## Feedback

Suggestions, additional test cases, and alternative formats are welcome.
The collection can be adapted or incorporated into the project's preferred testing workflow.

## License

MIT, see [LICENSE](LICENSE).
