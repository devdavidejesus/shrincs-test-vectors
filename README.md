# SHRINCS Supplementary Test Vectors

Supplementary test vectors and reproducibility tools for the SHRINCS BIP proposal ([bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407), version 0.2.0, commit `7bfbd44`).

This repository provides additional deterministic test cases and cross-implementation checks intended to support specification review, implementation testing, and debugging.

## Contents

The collection includes 198 deterministic test cases covering:

* Key generation and invalid parameter combinations
* Leaf selection, including exhaustion and boundary conditions
* Stateful signing
* Stateless signing and fallback behavior
* Valid and invalid signature verification
* Primitive-level test cases
* Intermediate values for debugging and cross-implementation comparisons
* Boundary cases involving large leaf indices and tree depths

| Path | What it is |
|---|---|
| `vectors/` | The test vectors, one JSON file per API, laid out like the BIP-445 vectors; `vectors/test_vectors_summary.md` documents every field |
| `tests.py` | Runs any SHRINCS implementation against `vectors/` |
| `impl/shrincs_indep.py` | The Python implementation used to generate the vectors |
| `impl/gen_vectors.py` | Generates `impl/vectors.json` (all 198 cases in one file) |
| `convert.py` | Converts `impl/vectors.json` into the files in `vectors/` |
| `roundtrip.py` | Checks that `vectors/` holds exactly the 198 cases of `impl/vectors.json` |
| `tools/reproduce_upstream_fp.py` | Regenerates the CSV vectors committed as fingerprints in the SHRINCS repository and prints their SHA-256 |

## Validation

The vectors were generated using a Python implementation written separately from the reference implementation, based on the SHRINCS proposal text.

* Reference comparison: the reference implementation (`bip-XXXX/impl/shrincs.py` at `7bfbd44`) was compared against all 198 cases (211 comparisons, including 13 `shrincs_pubkey_from_seckey` checks), plus 554 deterministic differential checks against the separate implementation: 765 comparisons in total, with no mismatches.
* Upstream fingerprints: the separate implementation regenerates `vectors/keygen.csv` and `vectors/signatures_valid.csv` of [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) (main, `4a01ad5`) with exactly the committed fingerprints (`bb95274a...` and `d63891b6...`).
* Mutation testing: 62 single-fault variants of the separate implementation were run against the vectors; 60 were detected, and the other 2 do not change any output for valid inputs.

These results describe the tested implementations and inputs; they should not be interpreted as a formal security audit or proof of correctness.

## Reproducibility

Python 3.9 or later, standard library only.

```sh
# Run an implementation against the vectors (the separate implementation, or the
# reference shrincs.py from bitcoin/bips#2407):
python3 -I tests.py impl/shrincs_indep.py
python3 -I tests.py path/to/bip-XXXX/impl/shrincs.py

# Regenerate the vectors and check that nothing changed:
python3 -I impl/gen_vectors.py /tmp/vectors.json && cmp /tmp/vectors.json impl/vectors.json
python3 -I convert.py impl/vectors.json /tmp/out && diff -r /tmp/out vectors
python3 -I roundtrip.py impl/vectors.json

# Regenerate the upstream CSV vectors and compare their fingerprints:
python3 -I tools/reproduce_upstream_fp.py
```

`tests.py` accepts both the reference API (module-level `F`, `PRF`, `H_grind` taking an ADRS object, and `Err(error)` results) and a `_Hasher`-based API; see its docstring.

SHA-256 of the vector files:

| File | SHA-256 |
|---|---|
| `vectors/keygen_vectors.json` | `b665c69c081dd42bba6f00008dc0ec35a5e14071e97132cfce7f6f8f2ff39cc7` |
| `vectors/leaf_select_vectors.json` | `8b6c5c6e43a086b14d20fdef4072215f55cd13c24727e3145e940074c9e32208` |
| `vectors/sign_verify_vectors.json` | `ac6143ac4bce0446617dcfb5c20d5ad72d208d524513200da29e0b9bbd44c021` |
| `vectors/primitives_vectors.json` | `3a530d31ac32d1eaab8ce3b8f4d325faec50f08179032f8c24f055346d571fa5` |
| `vectors/test_vectors_summary.md` | `aa41ef5c3febc212206d1f233648fac2db7c3b138d02928b36e547144f2f796f` |
| `impl/vectors.json` | `87eb00736cf638d67f26bacb41382b7902b44ffeaa7da59815b30ca40cc98aa5` |

## Scope

These vectors are supplementary material for the SHRINCS proposal.
They are intended to complement the authors' existing tests and ongoing vector-generation work, not replace the upstream test suite.

## Feedback

Suggestions, additional test cases, and alternative formats are welcome.
The collection can be adapted or incorporated into the project's preferred testing workflow.

## License

MIT, see [LICENSE](LICENSE).
