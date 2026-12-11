# SHRINCS Supplementary Test Vectors

Supplementary test vectors and reproducibility tools for the SHRINCS BIP proposal ([bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407), version 0.2.0, commit `7bfbd44`).

This repository provides additional deterministic test cases and cross-implementation checks intended to support specification review, implementation testing, and debugging.

This is version 2. Every case of version 1 is still present and unchanged (`roundtrip.py --subset` checks this against the version 1 `vectors.json`). Version 1, with its 198 cases, is commit [`1a26975`](https://github.com/devdavidejesus/shrincs-test-vectors/tree/1a26975946aeb3ebb62fb771b91c9b97b60f1588).

## Contents

The collection holds 689 deterministic test cases (version 1: 198), in two sets with the same layout:

* the main set, `vectors/`: 652 checks, a few minutes with a straightforward implementation;
* the large set, `vectors/large/`: 37 checks on real BXMSS trees of depth 16 and 20, whose key generation and stateful signing must compute the whole tree (`2**16` and `2**20` WOTS+C keys).

| Kind of case | version 1 | version 2 |
|---|---|---|
| Key generation, valid structures | 13 | 18 (incl. BXMSS depth 16 and 20) |
| Key generation, invalid structures | 6 | 9 |
| Leaf selection | 22 | 42 |
| Stateful signatures | 38 | 63 (every leaf of a UXMSS and a BXMSS tree of depth 3; leaf depths 63, 64, 65; first, middle and last leaf of BXMSS depth 16 and 20) |
| Stateless signatures | 7 | 35 on 14 key structures; the 28 added in version 2 use 12 structures and cover the 12 combinations of message length 0/1/32/1000 and context length 0/1/255, each with `opt_rand` null and with fixed random bytes, plus 4 with `opt_rand` equal to `pk_seed` (5 such cases in all) |
| Stateless fallback (counter past the last leaf) | 2 | 7 |
| Signing errors | 13 | 13 |
| Verification failures | 34 | 381 |
| Verification successes outside signing cases (custom tree shapes) | 6 | 6 |
| Primitives | 10 | 10 |

Each valid signing case is also verified, so `vectors/test_vectors_summary.md` counts it as two checks.

The invalid signatures added in version 2 cover every category of the SHRINCS authors' negative vector generator (`SHRINCS/shrincs-bip`, branch `negative-test-vectors` at `eec73d1`): message, `sl_root` and `sf_root` flips, empty public key, randomizer flip, signature body flip, appended bytes, empty signature, missing and extra context, incorrect indicator, incorrect WOTS+C counter, a WOTS+C counter whose indexes miss the constant sum, invalid FXMSS node index, and WOTS+C and WOTS-TW signatures whose chains were not iterated correctly. They are built on UXMSS and BXMSS keys, on stateful and stateless signatures. Some extra constructions make sure that only one specific check can reject them. In those, one chain moves a step forward and another a step back, so the required sum or checksum still holds; or the counter is ground again after a header field is changed; or a FORS leaf is taken from the neighbouring position with a consistent path; or a 256-byte context aliases a valid signature when the length byte is reduced modulo 256.

Every failure case added in version 2 whose name starts with `verify-bad-v2-` (345 cases) has a `comment` that names the base signature, what was changed, and the first check of `shrincs_verify` that rejects it. The 34 version 1 failure cases keep their original comments, and the two synthetic cases added in version 2 (`verify-bad-synthetic-index-range-d20` and `-d63`) are rejected only by the leaf index range check. For every check that can be isolated, the main set holds at least one case that this check alone rejects (see "Isolation" in `vectors/test_vectors_summary.md`).

| Path | What it is |
|---|---|
| `vectors/`, `vectors/large/` | The test vectors, one JSON file per API, laid out like the BIP-445 vectors; `vectors/test_vectors_summary.md` documents every field |
| `tests.py` | Runs any SHRINCS implementation against the vectors |
| `impl/shrincs_indep.py` | The Python implementation used to generate the vectors (unchanged since version 1) |
| `impl/gen_vectors.py`, `impl/gen_vectors_v2.py` | Generate `impl/vectors.json` (all 689 cases in one file); the version 1 cases come first, built by unchanged code |
| `convert.py` | Converts `impl/vectors.json` into the files in `vectors/` |
| `roundtrip.py` | Checks that `vectors/` holds exactly the cases of `impl/vectors.json`, or (`--subset`) every case of an older `vectors.json` |
| `tools/reproduce_upstream_fp.py` | Regenerates the CSV vectors committed as fingerprints in the SHRINCS repository and prints their SHA-256 |
| `tools/mutate.py` | Mutation testing: generates single-fault variants of an implementation and runs `tests.py` on each |
| `tools/isolation_check.py` | Checks that each isolating failure case is accepted once its check alone is removed from the implementation |
| `tools/upstream_emulation.py` | Builds an emulation of the upstream vectors (valid ones byte-identical, invalid ones rebuilt by category) and runs an implementation against it |
| `MUTATIONS.md`, `tools/mutation_results.json`, `tools/build_mutation_report.py` | Mutation testing report, the outcome for every mutant, and the script that writes the report from it |

## Validation

The vectors were generated using a Python implementation written separately from the reference implementation, based on the SHRINCS proposal text.

* Reference comparison: the reference implementation (`bip-XXXX/impl/shrincs.py` at `7bfbd44`) passes the version 2 main set (652/652 checks, 226/226 extra checks), the large set with `--verify-only` (27/27), the depth-16 large cases (`--keys B16`, 18/18 checks, 10/10 extra checks) and the depth-20 large cases (`--keys B20`, 19/19 checks, 10/10 extra checks), run on macOS arm64 with Python 3.15.2. For version 1, the reference was also compared against the 198 cases (211 comparisons) and in 554 differential checks, with no mismatches.
* Upstream fingerprints: the separate implementation regenerates `vectors/keygen.csv` and `vectors/signatures_valid.csv` of [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) with exactly the committed fingerprints, both on main at `4a01ad5` (`bb95274a...`, `d63891b6...`) and on the `negative-test-vectors` branch at `eec73d1` (`bb95274a...`, `7bb32efe...`).
* Mutation testing (`MUTATIONS.md`): 1675 single-fault variants of the separate implementation (1665 from syntax-tree operators, 10 targeted ones that each remove one verification check). The vectors detect 1416 of them, plus 3 that hang on a case that expects an error. 74 survive and do not change any output (the reason for each is in `tools/mutation_results.json`), and 3 more time out but give the same output, only slower. The other 179 fail to import, most of them because of the implementation's own consistency check of derived constants. Run again with that check neutralized, 107 of them are detected by the vectors, 64 do not change any output, and 8 cannot be imported at all. Two targeted variants survived version 1 and the first draft of version 2: a verifier without the WOTS+C constant-sum check, and a verifier without the context length check. Version 2 detects both.
* The same variants were run against an emulation of the upstream vectors (see `MUTATIONS.md` for what the emulation does and does not reproduce).

These results describe the tested implementations and inputs; they should not be interpreted as a formal security audit or proof of correctness.

## Reproducibility

Standard library only. Tested with Python 3.11, 3.12, 3.13 and 3.15.

```sh
# Run an implementation against the main set (a few minutes):
python3 -I tests.py impl/shrincs_indep.py
python3 -I tests.py path/to/bip-XXXX/impl/shrincs.py

# The large set: every check (long), one key only, or only verification (seconds):
python3 -I tests.py path/to/implementation.py --large
python3 -I tests.py path/to/implementation.py --large --keys B16
python3 -I tests.py path/to/implementation.py --large --verify-only

# Regenerate the vectors and check that nothing changed (about 11 minutes on two cores):
python3 -I impl/gen_vectors.py /tmp/vectors.json && cmp /tmp/vectors.json impl/vectors.json
python3 -I convert.py impl/vectors.json /tmp/out && diff -r /tmp/out vectors
python3 -I roundtrip.py impl/vectors.json
python3 -I roundtrip.py --subset path/to/version-1/impl/vectors.json

# Isolation of the rejection checks, and the upstream fingerprints:
python3 -I tools/isolation_check.py impl/shrincs_indep.py impl/vectors.json
python3 -I tools/reproduce_upstream_fp.py
python3 -I tools/reproduce_upstream_fp.py --branch

# Mutation testing (about an hour on two cores), and the report:
python3 -I tools/mutate.py run impl/shrincs_indep.py vectors /tmp/mutation.json --jobs 2
python3 -I tools/build_mutation_report.py
```

`tests.py` accepts both the reference API (module-level `F`, `PRF`, `H_grind` taking an ADRS object, and `Err(error)` results) and a `_Hasher`-based API; see its docstring. Its options are `--large`, `--all`, `--keys K,...`, `--verify-only`, `--fail-fast`, `-q` and `--timing FILE`. `--keys` takes group names as in `tg_id`, case-sensitive (`B16` and `B20` in the large set); a name that matches nothing is a usage error (exit status 2).

Running time of the reference implementation on macOS arm64 (Python 3.15.2): main set 197 s; depth-16 large cases (`--keys B16`) 315 to 326 s; depth-20 large cases (`--keys B20`) 7496 s (about 2 hours 5 minutes); large set with `--verify-only` under a second. With the separate implementation on a 2-core machine: main set 30 s, large set 13 minutes.

SHA-256 of the vector files:

| File | SHA-256 |
|---|---|
| `vectors/keygen_vectors.json` | `2d0e362f1020c64c583c16bbe4de8bf85babf1812978f1b905d9abd037458f92` |
| `vectors/leaf_select_vectors.json` | `1654fca76d5696cbddf7f9594b58380fcd5c702de03f7f4bc981618fff88a40c` |
| `vectors/sign_verify_vectors.json` | `3a15c4ebc55b19cd89c34a6b915806099d26369f9ed82cd1832741633173021d` |
| `vectors/primitives_vectors.json` | `3a530d31ac32d1eaab8ce3b8f4d325faec50f08179032f8c24f055346d571fa5` |
| `vectors/test_vectors_summary.md` | `5bd7906f082ffcac761eb6204d2017238ce4cca2a683592b594d98b2ddc7ac06` |
| `vectors/large/keygen_vectors.json` | `db46ca87e42b3e51a48d8fc85bf6412f237c86c564b95795ad46d59f338dec42` |
| `vectors/large/sign_verify_vectors.json` | `1404d77581de4e5d6217df0601a35ca052e6b65d4fa662bdf88f3c7afff2eaaf` |
| `impl/vectors.json` | `e5b07797c293bb21d66aba61bb741e3600f75f44575b744ebd7931dae196cd34` |

## Limitations

* All expected values come from one implementation. The version 2 cases have been checked against it, against a wrapper with the reference's calling conventions, against the upstream fingerprints of the valid vectors, and against the reference implementation for the main set and the whole large set (depth-16 and depth-20 key generation, signing and verification).
* The stateless cases cover only the SHRINCS parameter set; they are not a test of standard SLH-DSA parameter sets. Upstream work in progress compares the stateless component with SLH-DSA vectors (SHRINCS/shrincs-bip#156).
* The upstream `signatures_invalid.csv` is not reproduced byte for byte, so its fingerprint (`9340b708...` at `eec73d1`) is not compared. The comparison in `MUTATIONS.md` uses an emulation of its categories.
* The rejection stage in each `comment` follows the order of the checks in the specification's `shrincs_verify`. Another correct implementation may reject the same input at a different step; only the boolean result is normative.
* Two checks cannot be isolated by any input: the empty-signature check (without it, reading the indicator byte fails) and the stateful length bounds (implied by the exact length check that follows them).
* The synthetic `verify_pass_tests` (leaf indices of `2**32` and above, custom tree shapes) follow the verification algorithm of `shrincs_verify`, which places no such limit; a conforming signer would not produce them, since `fxmss_sign` and the custom shapes use indices below `2**32`. They check that a verifier adds no restriction of its own.
* One surviving mutant is equivalent in practice rather than in theory: a grinding loop limited to `2**15` counters differs only for a digest whose smallest valid counter is at least 32768, which has a probability of about `e**-500`.
* The large set was left out of the mutation testing; it exercises the same code as the depth-12 key with larger loops.
* The `ctx-missing`, `ctx-extra` and `ctx256-aliased` failure cases on the stateful path sign a second message with the same leaf, which a real signer must never do. The keys are test keys whose secret keys are published in the vectors.
* The tools were run with Python 3.11, 3.12 and 3.13, and `tests.py`, `roundtrip.py`, `tools/isolation_check.py` and `tools/reproduce_upstream_fp.py` also with Python 3.15; the full generation, including the large keys, only with Python 3.13 (with 3.11 and 3.12 the generator reproduced the same `impl/vectors.json` when reusing the large keys).

## Scope

These vectors are supplementary material for the SHRINCS proposal.
They are intended to complement the authors' existing tests and ongoing vector-generation work, not replace the upstream test suite.

## Feedback

Suggestions, additional test cases, and alternative formats are welcome.
The collection can be adapted or incorporated into the project's preferred testing workflow.

## License

MIT, see [LICENSE](LICENSE).
