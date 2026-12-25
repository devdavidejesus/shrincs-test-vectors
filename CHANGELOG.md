# Changelog

Each version keeps every case of the previous one unchanged, unless the specification changes them.

## Version 3.4 (2026-12-25)

773 cases (736 checks in the main set, 37 in the large set, which is unchanged). Version 3.4 adds 17 verification cases to the main set and changes no case of version 3.3, which `tools/version_diff.py --appended` checks. Each case catches a fault of a verifier that no other case of this repository catches, and no signature of the `negative-test-vectors` branch at `b53ebe2` ([SHRINCS/shrincs-bip#144](https://github.com/SHRINCS/shrincs-bip/pull/144)) either. The new cases follow BIP-363 at [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407) `19e3902`.

The faults come from the list that Bortlesboat posted on SHRINCS/shrincs-bip#144 on 2026-12-22, read from the text of the comment: thanks to him for it. Variants were added here: on the other root, on 15 bytes and on the last bytes of the root. The cases were built here.

| Kind of case | Version 3.3 | Version 3.4 |
|---|---|---|
| Verification failures | 412 | 427 |
| Verification successes outside signing cases | 7 | 9 |

The other kinds are unchanged.

Added (`impl/gen_vectors_v3_4.py`), all in the new group `chosen-roots`, which holds only public keys:

* `verify-ok-v3.4-sf-root-zeros-stateless` and `verify-ok-v3.4-sl-root-zeros-stateful`: a valid signature on a public key whose other component is disabled by a root of `zeros(16)`, as BIP-363 allows. A verifier that refuses such a key rejects them.
* `verify-bad-v3.4-sf-root-first-bit`, `-sf-root-last-bit`, `-sf-root-zero-byte`, `-sf-root-xor-halves` and the same three for `sl-root`: the root of the public key differs from the recomputed one only in its first bit or only in its last bit, or agrees with it in a zero first byte or in the XOR of its halves. They catch a verifier that leaves the first or the last byte out of the comparison (one that compares only the first 8, or 15, for example), compares C strings, or folds the root before comparing.
* `verify-bad-v3.4-sf-root-in-sl-root` and `verify-bad-v3.4-sl-root-in-sf-root`: the recomputed root is the other root of the public key.
* `verify-bad-v3.4-zeros-wots-c-sum`, `-zeros-index-range`, `-zeros-length` and `-zeros-stateless-length`: signatures of a component disabled by `zeros(16)` that fail at the check named. A verifier whose failed check returns an all-zero root instead of rejecting accepts them, and anyone can make one.
* `verify-bad-v3.4-indicator-255-depth-0`: a stateful signature body of depth 0 behind the indicator 255, on a key whose `sf_root` is the WOTS+C public key of that leaf. It catches a verifier that takes it as a stateful signature and does not enforce the minimum length of one.

The final comparison can be tested this closely because the recomputed root depends only on the one-time keys and the authentication path: the holder of the secret key chooses the root of the public key, signs for that key, and every check but the last passes. The changelog of version 3.3 said that such a case would take about `2**64` attempts; that was wrong and is corrected there.

Tools:

* `ci/fault_check.py` (new), run by `ci/check.sh self`: a verifier that can run with one of 29 faults. Each of the 21 faults above must change the result of its own case only, and each of 8 others (leaf index, counter, key and context lengths) must be caught by an earlier case. With `--upstream` it checks that the 290 signatures of the branch at `b53ebe2` catch none of them, and that they do catch a verifier that compares no root.
* `tools/version_diff.py --appended` and `ci/version_diff_test.py` take versions 3 and 3.3 or versions 3.3 and 3.4; `ci/check.sh self` runs both pairs.
* `convert.py` and `roundtrip.py`: the group `chosen-roots`. It comes last in `vectors/sign_verify_vectors.json`, so every earlier case keeps its `tc_id`. In `impl/vectors.json`, `meta.version` is the string `"3.4"`.

## Version 3.3 (2026-12-19)

756 cases (719 checks in the main set, 37 in the large set, which is unchanged). Version 3.3 adds 13 cases to the main set: 6 signing cases, the 6 verification cases of their signatures, and 1 more verification case. It changes no case of version 3: `tools/version_diff.py --appended` checks that every section of version 3 is unchanged and in its place and that exactly these cases come after it. Each of the 6 signing cases and the extra verification case catches a fault of an implementation that no case of version 3 catches, and no upstream vector either (except the verify-only vector of [SHRINCS/shrincs-bip#170](https://github.com/SHRINCS/shrincs-bip/pull/170) for the last one). Each fault was written into a copy of `impl/shrincs_indep.py`: the copy passes every case of version 3 and fails the new case. The new cases follow BIP-363 at [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407) `19e3902` (with `bip-0363/impl/shrincs.py` the same file as `impl/shrincs.py` of SHRINCS main at `72c56c1`).

| Kind of case | Version 3 | Version 3.3 |
|---|---|---|
| Key generation, valid structures | 19 | 19 |
| Key generation, invalid structures | 10 | 10 |
| Leaf selection | 51 | 51 |
| Stateful signatures | 68 | 72 |
| Stateless signatures | 35 | 35 |
| Stateless fallback (counter past the last leaf) | 8 | 10 |
| Signing errors | 13 | 13 |
| Verification failures | 412 | 412 |
| Verification successes outside signing cases | 6 | 7 |
| Primitives | 10 | 10 |

Added (`impl/gen_vectors_v3_3.py`):

* `sign-U3-ctr1-optrand`: the signing case of `sign-U3-ctr1` with `opt_rand = bytes_n('v3.3/rand/stateful', 16)`. The stateful path ignores `opt_rand` (`shrincs_sign`; `PRF_msg_sf` takes no additional randomness, so stateful signing is deterministic), so the expected bytes are those of `sign-U3-ctr1`, which the generator checks. A signer that mixes `opt_rand` into the stateful randomizer `R` signs two different digests with one WOTS+C key when a call is repeated with the same counter. Neither this repository nor the upstream vectors had a stateful signing case with `opt_rand`.
* `sign-B5-ctr4294967313` and `sign-U3-ctr18446744073709551615`: the stateless fallback at the state counters `2**32 + 17` and `2**64 - 1`; `state_ctr` is a `UInt64`. A signer that truncates the counter to 32 bits signs with leaf 17 of B5, the leaf of `sign-B5-ctr17` (the generator checks this); one that reads it as a signed 64-bit integer gets -1. The second case has `opt_rand = bytes_n('v3.3/rand/fallback', 16)`, which the fallback, a stateless signature, uses: it catches a signer that drops `opt_rand` whenever a counter is given. Before, the largest counter of a signing case was `2**20` (large set), and only the leaf selection cases reached `2**32`.
* `sign-U255-ctr16`, `sign-U255-ctr23` and `sign-U255-ctr24`: stateful signatures at leaf depths 17, 24 and 25, the first and the last depths with a 3-byte leaf index and the first with 4 bytes. The valid signatures of the main set had 1, 2 and 4-byte indexes only; a 3-byte one was in the large set (depth 20), which the daily reference jobs only verify. An off-by-one at either change of width passed every case.
* `verify-ok-v3.3-B3-ctr5-next-counter`, the first `verify_pass_tests` case of a key group: the signature of `sign-B3-ctr5` with the next WOTS+C counter that reaches the constant sum, 150 instead of 42, and the chains signed for it. The verifier accepts every counter that reaches the constant sum; a verifier that requires the smallest one, which a signer must use, rejects it. It combines the version 2 failure cases `counter-next-valid` and `chains-for-next-counter` of the same base.

Not added: a second signature with the WOTS+C counter 0, since `sign-U2-ctr2` (and `verify-ok-synthetic-2`) already has it and catches a grinding loop that starts at 1 and a verifier that rejects the counter 0; and a case for a verifier that compares only 8 of the 16 bytes of the recomputed root (a `memcmp` with the size of a pointer, or a comparison as `uint64`): `sf_root` and `sl_root` are inputs of the hashes, so any change of the public key changes the whole recomputed root, and a signature whose recomputed root matches in those 8 bytes but not in all 16 takes about `2**64` attempts to find.

Correction (2026-12-25): the reason given for the last one is wrong, and version 3.4 adds such cases. The roots of the public key are inputs of the message digest, but the root that the verifier recomputes from a correctly signed digest does not depend on them; the holder of the secret key can choose the root of the public key and needs one signature, not `2**64` attempts.

Tools:

* `convert.py` and `roundtrip.py`: a stateful or fallback signing case may have `opt_rand`, with its `opt_rand_label`; a stateful one needs a deterministic case of the same group with the same bytes. A key group has `verify_pass_tests` when it holds some, each with a comment `From <tc_name>: <what was changed>; accepted: <why>` that names a stateful signature of the group, on the same key, message and context. The summary names the cases with integers above `2**53` in `sign_verify_vectors.json` too, by file and `tc_id`, and says that versions 2, 3 and 3.3 keep the same derivation prefix `P`.
* `tools/version_diff.py --appended` (new form) checks version 3.3 against version 3, comparing the cases with their JSON types (`true` is not `1`, `5` is not `5.0`). `ci/check.sh self` runs the first form on versions 2 and 3 (`bc36456`), and the new one on version 3 and the current vectors.
* `ci/version_diff_test.py`, run by `ci/check.sh self`: changes single cases, their order and `meta` of version 3.3, and requires `tools/version_diff.py --appended` to flag each change.

In `vectors/sign_verify_vectors.json`, where `tc_id` numbers the cases in file order, the new cases sit in their key groups, so 395 of the 515 cases of version 3 have a new `tc_id`; their `tc_name`, their content and their relative order are unchanged (`roundtrip.py --subset` with the `impl/vectors.json` of version 3: 743/743). In `impl/vectors.json`, `meta.version` is now the string `"3.3"`; it was the integer `3`.

## Version 3.2 (2026-12-18)

The vector files are those of version 3, unchanged; version 3.2 changes the tools, the workflows and the documentation. On the SHRINCS side, the `negative-test-vectors` branch ([SHRINCS/shrincs-bip#144](https://github.com/SHRINCS/shrincs-bip/pull/144)) moved on 2026-12-18 from `1b72f16` to `b53ebe2`, in five commits (`63cff5d`, `7badaf4`, `ad8b78b`, `a805828`, `b53ebe2`); main moved from `e31cdfe` to `72c56c1` with the same fingerprints: in `impl/shrincs.py`, SHRINCS/shrincs-bip#203 (`ddcefe0`) adds a cache and SHRINCS/shrincs-bip#182 changes a docstring; the other merges change documentation, a test and CI; and SHRINCS/shrincs-bip#170 is still at `1ad8847`. [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407) moved on 2026-12-18 from `0e04c85` to `19e3902`, in ten commits that change no result of key generation, signing or verification: the text and `bip-0363/docs` (among them the 32-bit width of the FXMSS node index in the address description, as `FXMSS_INDEX_BITS` already was, and a section on key pairs with a disabled signing component, which are not outputs of `shrincs_keygen`), and `bip-0363/impl/shrincs.py`, now the same file as `impl/shrincs.py` of SHRINCS main at `72c56c1` (a faster `replicate`, a cache for `zeros`, type annotations and docstrings).

* `ci/negative_check.py` (new) checks that each upstream invalid signature fails for the reason its label gives: the vector differs from its base valid signature only as the label says, the first check of `shrincs_verify` that rejects it and the first intermediate value that differs from the base are the ones the label implies, and undoing the change makes it valid (or, for the WOTS+C constant-sum vectors, removing that check alone does). A label without a rule fails the check. On `b53ebe2`, the 275 invalid signatures pass. On `1b72f16` it flags exactly the 3 vectors `Invalid WOTS-TW signature: correct checksum, chains not incremented correctly (stateless)`: their chains go one step too far in all five hypertree layers, and layers 1 to 4 sign the wrong root recomputed from the layer below (31 to 34 of the 35 chains of each layer differ from the base); `ad8b78b` replaced them with a single bit flip. `ci/check.sh self` runs both, and `ci/negative_check_test.py` (new) changes single vectors so that they fail for another reason, or verify, and requires the check to flag each one; the daily `upstream` job of `vectors.yml` runs it on the CSV files of the SHRINCS checkout if it commits them (a state that `ci/upstream_fp.py` does not accept yet, so the job fails anyway, naming the wrong vectors too), else on those regenerated for its state, and fails naming the vector, its label and the reason.
* `impl/shrincs_diag.py` (new): a diagnostic mode of `impl/shrincs_indep.py`, which is unchanged. It runs `shrincs_verify` with some of its functions wrapped for the duration of the call, and returns the first check that rejects the input and every intermediate value (digest, FORS roots, WOTS public keys, layer roots). Its test, in `ci/check.sh self`, runs it on the 529 verification cases: same results as without it, the module left as it was, and the same rejection stage as the 376 case comments that name one and as `gen_vectors_v2.reject_stage`.
* `tools/reproduce_upstream_fp.py --branch` regenerates the branch at `b53ebe2` byte for byte: `signatures_valid.csv` with 15 signatures (`369a02b9...`) and `signatures_invalid.csv` with 275 (`2a6b60b4...`), including the 20 that the upstream generator signs with monkey-patched code; `keygen.csv` is unchanged. The previous head is now `--branch-1b72f16`, with the same fingerprints as before, kept because `ci/negative_check.py` must still flag its 3 WOTS-TW vectors. The case builders follow the upstream generator one category at a time.
* `ci/upstream_fp.py` accepts SHRINCS main with SHRINCS/shrincs-bip#144 as it stands at `b53ebe2` (`369a02b9...`, `2a6b60b4...`), with or without SHRINCS/shrincs-bip#170, besides main as it is; main with #144 as at `1b72f16` is no longer accepted: it is no longer the head of the pull request, and its 3 WOTS-TW vectors were replaced as incorrect. With a second argument it writes the regenerated files of the state found.
* `conformance.yml`: the upstream cases are those of `b53ebe2`, 291 in all (15 valid, 275 invalid, 1 verify-only). Under the 64-bit index the same 4 valid signatures differ (leaf depths 39, 63, 65 and 255); shrincs-c skips the 15 with an empty key. The summary of each job starts with the repository and the commit that were checked.
* README: how to use the vectors in another implementation, the status of the implementations checked on 2026-12-18 with the FXMSS index of each, and the criterion for checking an implementation every day.
* Mutation testing of the new code (`ci/negative_check.py`, `impl/shrincs_diag.py`, `ci/upstream_fp.py`, `ci/rules.py`), each mutant run with the checks of `ci/check.sh self`, led to tests for the mutants that survived. `ci/negative_check_test.py` builds the vectors that the branch does not have (WOTS-TW chains one step further in each of the five layers, a WOTS+C counter or a key that reaches the root check, the indicator of the other path), checks every category on a base that no longer verifies, the layout of the signature, the value that each part feeds, the output and the summary, and takes the files of `1b72f16` too; `ci/shrincs_diag_test.py`, `ci/upstream_fp_test.py` and `ci/rules_test.py` (new) test the other three, with deterministic random inputs for the first two; `ci/check.sh self` runs them.
* `ci/rules.py` checks the model on every case, not only on those where the two rules agree: a wrong expectation in `CASES.tsv` that the driver output followed was named BIP-363, since it was taken for a case where the rules differ.
* `tools/mutate.py`: the `report` subcommand is removed. It wrote a report from a notes file that the repository does not have, and nothing called it; `MUTATIONS.md` is written by `tools/build_mutation_report.py`. The unused `import re` is removed too.

## Version 3.1 (2026-12-18)

The vector files are those of version 3, unchanged; version 3.1 changes the tools and the workflows. On the SHRINCS side, main at `e31cdfe` commits the same fingerprints as at `c0cccc6`, and the `negative-test-vectors` branch ([SHRINCS/shrincs-bip#144](https://github.com/SHRINCS/shrincs-bip/pull/144)) was rewritten on 2026-12-18 on the 32-bit main (`cd5a7f9`) and is at `1b72f16`; its earlier head `eec73d1` is no longer on any branch of the remote.

* `tools/reproduce_upstream_fp.py --branch` regenerates the branch at `1b72f16` byte for byte: `signatures_valid.csv` with 12 signatures (`89f3ba1f...`) and `signatures_invalid.csv` with 180 (`81862945...`), including the 21, in three categories, that the upstream generator signs with monkey-patched code. `--pr170` regenerates `signatures_verify_only.csv` of [SHRINCS/shrincs-bip#170](https://github.com/SHRINCS/shrincs-bip/pull/170) at `1ad8847` (`07d15cac...`), a stateful signature with the second WOTS+C counter that reaches the constant sum. `--rule64` checks every fingerprint committed under the 64-bit rule: main before SHRINCS/shrincs-bip#167 (`d63891b6...`) and `eec73d1` (`7bb32efe...`, which `--branch` checked until now, and `9340b708...`, its 140 invalid signatures, reproduced for the first time).
* `ci/upstream_fp.py` (the daily `upstream` job of `vectors.yml`) accepts exactly four states of SHRINCS main: the current one, main with SHRINCS/shrincs-bip#144 merged as it stands at `1b72f16` (`signatures_valid.csv.fp` `89f3ba1f...` and the new `signatures_invalid.csv.fp`), and each of them with SHRINCS/shrincs-bip#170 merged as it stands at `1ad8847` (the new `signatures_verify_only.csv.fp` `07d15cac...`). The files must be exactly those of one state, with exactly its values, and the fingerprints of that state must be regenerated here; anything else fails, as before.
* `conformance.yml`: every job also runs the 193 upstream cases (12 valid, 180 invalid, 1 verify-only), regenerated with matching fingerprints; `ximpl/flatten_verify.py` reads the upstream CSV files. Under the 64-bit index, which Hashcover still uses (shrincs-c changed to 32 bits on 2026-12-18, at `828a4dd`), exactly 4 of them differ, the valid signatures at leaf depths 39, 63, 65 and 255; `ci/rules.py` accepts that and nothing else, and names the set in the job summary.
* `conformance.yml`: the Go package [shrincs-go](https://github.com/phoebeorf/shrincs-go) (branch `main`, verification only, with the 32-bit index of BIP-363) runs every day on every verification case and the upstream cases, through `ximpl/go/main.go`, with the Go version of its `go.mod` installed by `actions/setup-go`.
* README: the conformance jobs follow the branch named in each `ref:` (`p2mr-checkshrincs`, `main`), not a fixed commit; the commits the README names are the heads seen on the dates given.
* `tools/upstream_emulation.py` and `MUTATIONS.md` point to `--rule64` for the `eec73d1` fingerprints and no longer say that the upstream invalid signatures cannot be reproduced; the emulation itself is unchanged. `MUTATIONS.md` still reports the mutation testing of version 2.

## Version 3 (2026-12-17)

Follows BIP-363 (SHRINCS, [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407) at `0e04c85`, [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) main at `c0cccc6`). On 2026-12-15, [SHRINCS/shrincs-bip#167](https://github.com/SHRINCS/shrincs-bip/pull/167) cut `FXMSS_INDEX_BITS` and `BXMSS_MAX_DEPTH` from 64 to 32. The leaf index of a stateful signature at a leaf deeper than 32 now takes 4 bytes instead of up to 8, `SHRINCS_SF_SIGNATURE_SIZE_MAX` is 4615 instead of 4619, and BXMSS trees deeper than 32 are invalid (with them goes the rule that, on a BXMSS tree of depth 64, every counter selects a leaf). The version header of the BIP is still 0.2.0.

743 cases (706 checks in the main set, 37 in the large set, which is unchanged).

| Kind of case | Version 2 | Version 3 |
|---|---|---|
| Key generation, valid structures | 18 | 19 |
| Key generation, invalid structures | 9 | 10 |
| Leaf selection | 42 | 51 |
| Stateful signatures | 63 | 68 |
| Stateless signatures | 35 | 35 |
| Stateless fallback (counter past the last leaf) | 7 | 8 |
| Signing errors | 13 | 13 |
| Verification failures | 381 | 412 |
| Verification successes outside signing cases (custom tree shapes) | 6 | 6 |
| Primitives | 10 | 10 |

Changed, as the specification requires (`tools/version_diff.py` checks that nothing else changed):

* The 9 stateful signatures with a leaf deeper than 32 (`sign-U64-ctr62`, `-ctr63`, `-ctr64`, `sign-U255-ctr62`, `-ctr63`, `-ctr64`, `-ctr128`, `-ctr254`, `-ctr255`), their `verify-ok-` cases, the `verify-bad-v2-U64-ctr63-` and `verify-bad-v2-U255-ctr254-` cases except the two `-sig-empty` ones (52 of 54), and `verify-ok-synthetic-4`: only the leaf index field, now 4 bytes.
* `verify-ok-synthetic-0` to `-3`: the leaf indices `2**32`, `2**64 - 1`, `2**63 + 1` and `2**64 - 1` can no longer be written; they are now `2**32 - 1`, `2**32 - 1`, `2**31 + 1` and `2**32 - 1`, at the same leaf heights.
* `verify-bad-synthetic-index-range-d63` (index `2**63`) is replaced by `verify-bad-synthetic-index-range-d31` (index `2**31`): depth 31 is now the deepest leaf with an index range check.
* The leaf selections on BXMSS depth 63 and 64, no longer valid structures, are replaced in place by BXMSS depth 31 and 32: `2**31 - 1` and `2**31` on depth 31, `0` and `2**32 - 1` on depth 32 (version 1 part); `2**32` on depth 32, which selects no leaf, and `2**30` on depth 31 (version 2 part).

Added:

* The key U33, and the key generation error for BXMSS depth 33.
* Leaf selection on UXMSS depth 32, 33 and 255 around the new width, and `2**31` on BXMSS depth 32.
* Stateful signatures at leaf depths 31, 32 and 33 (`sign-U255-ctr30`, `-ctr31`, `-ctr32`), at depth 33 on U33 (`sign-U33-ctr32`, `-ctr33`) and the stateless fallback of U33 (`sign-U33-ctr34`).
* 31 `verify-bad-v3-` cases: the stateful failure cases of version 2 on the leaves of depth 31 and 33, and 4 `index-width-64bit` cases, valid signatures at leaves of depth 33, 64 and 255 with the leaf index written in the width of the 64-bit rule (a verifier that still follows that rule accepts them; the generator checks this).

Tools:

* `ci/rules.py`: the conformance jobs name the FXMSS index rule each implementation follows. BIP-363 passes with every case matching; the 64-bit rule used before BIP-363 passes only if exactly the 21 cases where the two rules disagree differ. Anything else fails.
* `tools/reproduce_upstream_fp.py` checks the fingerprints of SHRINCS main at `c0cccc6`; `--rule64` and `--branch` regenerate, under the 64-bit rule, the fingerprints committed under that rule (main from `4a01ad5` to `e53fecc`, the last commit before SHRINCS/shrincs-bip#167 was merged, and the `negative-test-vectors` branch at `eec73d1`).
* `tools/version_diff.py` compares version 3 with version 2, and `ci/check.sh self` runs it, so the `self` job of `vectors.yml` fetches the whole history.
* `tools/upstream_emulation.py build` runs under the 64-bit rule, as the upstream branch it emulates still does. The comparison with it in `MUTATIONS.md` belongs to version 2.
* The `preview` job of `vectors.yml` runs only when started by hand, on a given pull request; SHRINCS/shrincs-bip#167 is merged.

`MUTATIONS.md` still reports the mutation testing of version 2.

## Changes between version 2 and version 3

The vector files are unchanged.

* `vectors.yml`: the vectors are checked on every push to `main` and every pull request; every day against the reference implementation of [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) and of [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407); and every week by a full regeneration ([`554a246`](https://github.com/devdavidejesus/shrincs-test-vectors/commit/554a246afc32616236dda55cce95e9dd341e4c48)).
* `conformance.yml`: the C++ verifier of [Hashcover](https://github.com/bitcoin-hashcover/bitcoin) (`src/crypto/shrincs.cpp`, branch `p2mr-checkshrincs`) runs every day on every verification case, with and without sanitizers ([`d38f7bb`](https://github.com/devdavidejesus/shrincs-test-vectors/commit/d38f7bb574aaebdbe2d29d0b696a8709c828e3df)), and with the checks of its own tests on each valid case.
* `conformance.yml`: the C implementation [shrincs-c](https://github.com/21Fruits/shrincs-c) (`src/shrincs.c`, branch `main`) runs every day on every verification case with a 48-byte key, with and without sanitizers, and with the checks of the C++ driver that its interface allows on each valid case.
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
