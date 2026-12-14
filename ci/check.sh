#!/usr/bin/env bash
# The checks run by .github/workflows/vectors.yml and conformance.yml. They can be run locally too.
#
#   bash ci/check.sh self           this repository is consistent (about a minute)
#   bash ci/check.sh full           regenerate every vector and run the large set (about half an hour)
#   bash ci/check.sh upstream DIR   DIR is a SHRINCS/shrincs-bip checkout: compare its committed
#                                   fingerprints and run its reference implementation on the vectors
#   bash ci/check.sh bips DIR       DIR is a bitcoin/bips checkout of the SHRINCS pull request: run
#                                   its reference implementation on the vectors
#   bash ci/check.sh cxx DIR        DIR is a checkout of bitcoin-hashcover/bitcoin (src/crypto and
#                                   src/compat are enough): build its C++ verifier with
#                                   ximpl/cxx/verify_tsv.cpp and run it on every verification case,
#                                   with the checks of its own tests on each valid one
#   bash ci/check.sh c DIR          DIR is a checkout of 21Fruits/shrincs-c (src is enough): build
#                                   its C verifier with ximpl/c/verify_tsv.c and run it on every
#                                   verification case with a 48-byte key (the others are skipped;
#                                   check.sh checks which), with the checks of the C++ driver
#                                   that its interface allows on each valid one
#   bash ci/check.sh rust DIR       DIR is a checkout of yuvadm/shrincs: build its Rust verifier
#                                   with ximpl/rust/main.rs, in debug (with overflow checks) and
#                                   release, and run it on every verification case, with the
#                                   checks of the C++ driver that its interface allows on each
#                                   valid one
#
# Every check runs even after a failure. Exit status: 0 if every check passed,
# 1 if any failed, 2 on a usage or setup error.
# Set PYTHON to choose the interpreter (default python3), CXX the C++ compiler for cxx
# (default clang++, else g++, else c++), CC the C compiler for c (default clang, else
# gcc, else cc) and CARGO the Cargo for rust (default cargo).

set -u
cd "$(dirname "$0")/.." || exit 2
PY=${PYTHON:-python3}
failed=()

run() {
  echo
  echo "+ $*"
  if "$@"; then
    echo "  -> ok"
  else
    echo "  -> FAILED (exit $?)"
    failed+=("$*")
  fi
}

reference() {
  # $1: the reference implementation, $2: where it comes from
  local impl=$1
  echo "reference implementation: $2"
  echo "  $impl"
  echo "  sha256 $("$PY" -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$impl")"
  run "$PY" -I tests.py "$impl" -q
  run "$PY" -I tests.py "$impl" --large --verify-only -q
}

# shellcheck disable=SC2329  # called through run
drive() {
  # drive BINARY CASES.tsv OUT [SKIPS]: one line per case, every case reported OK except
  # exactly SKIPS cases (default 0) reported SKIP.
  local want got_ok got_skip skips=${4:-0}
  want=$(wc -l < "$2" | tr -d ' ')
  "$1" < "$2" > "$3" || { grep -v '^OK' "$3" | grep -v '^SKIP' | head -n 20; return 1; }
  got_ok=$(grep -c '^OK' "$3")
  got_skip=$(grep -c '^SKIP' "$3")
  if [ "$skips" = 0 ]; then echo "  $got_ok/$want OK"; else echo "  $got_ok/$want OK, $got_skip skipped"; fi
  [ "$got_skip" = "$skips" ] && [ $((got_ok + got_skip)) = "$want" ] && [ "$(wc -l < "$3" | tr -d ' ')" = "$want" ]
}

# shellcheck disable=SC2329  # called through run
same_skips() {
  # same_skips OUT CASES.tsv: the skipped cases are exactly those whose key is not 48 bytes.
  [ "$(grep '^SKIP' "$1" | cut -f2)" = "$(awk -F'\t' 'length($2) != 96 { print $1 }' "$2")" ] \
    && echo "  the skipped cases are exactly those with a key of another length"
}

# shellcheck disable=SC2329  # called through run
drive_expect_one_mismatch() {
  # drive_expect_one_mismatch BINARY CASES.tsv OUT: the driver must fail with exactly one MISMATCH,
  # for the first case.
  local n
  if "$1" < "$2" > "$3"; then echo "  the driver accepted a wrong expectation"; return 1; fi
  n=$(grep -c '^MISMATCH' "$3")
  if [ "$n" = 1 ] && [ "$(grep '^MISMATCH' "$3" | cut -f2)" = "$(head -n 1 "$2" | cut -f1)" ]; then
    echo "  the flipped case was reported as the only MISMATCH"
  else
    echo "  expected one MISMATCH, for the flipped case; got $n"
    return 1
  fi
}

checkout_dir() {
  # Sets dir to the absolute path of the checkout given as $1, or exits.
  if [ -z "${1:-}" ] || [ ! -d "$1" ]; then
    echo "ci/check.sh: $mode needs a checkout directory" >&2
    exit 2
  fi
  dir=$(cd "$1" && pwd) || exit 2
  echo "checkout $dir at $(git -C "$dir" rev-parse HEAD 2>/dev/null || echo '(not a git repository)')"
}

mode=${1:-}
"$PY" -I -c 'import sys; print("Python", sys.version.split()[0])'

case "$mode" in
  self)
    run "$PY" -I ci/sha_table.py README.md
    run "$PY" -I tests.py impl/shrincs_indep.py -q
    run "$PY" -I tests.py impl/shrincs_indep.py --large --verify-only -q
    run "$PY" -I roundtrip.py impl/vectors.json
    tmp=$(mktemp -d) || exit 2
    run "$PY" -I convert.py impl/vectors.json "$tmp/vectors"
    run diff -r "$tmp/vectors" vectors
    rm -rf "$tmp"
    run "$PY" -I tools/isolation_check.py impl/shrincs_indep.py impl/vectors.json
    run "$PY" -I tools/reproduce_upstream_fp.py
    run "$PY" -I tools/reproduce_upstream_fp.py --branch
    tmp=$(mktemp -d) || exit 2
    run "$PY" -I ximpl/flatten_verify.py "$tmp/cases.tsv" vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json
    run "$PY" -I ximpl/flatten_verify.py --hashcover "$tmp/shrincs_vectors.json" vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json
    run "$PY" -I -c 'import json, sys
rows = [l.rstrip("\n").split("\t") for l in open(sys.argv[1])]
out = json.load(open(sys.argv[2]))
assert len(rows) == len(out) > 0
for r, o in zip(rows, out):
    assert list(o) == ["pubkey", "msg", "ctx", "sig", "valid", "comment"], o
    assert [o["pubkey"], o["msg"], o["ctx"], o["sig"]] == r[1:5] and o["valid"] is (r[5] == "1"), r[0]
    assert o["comment"] == r[0] or o["comment"].startswith(r[0] + ": "), r[0]
print(len(out), "cases in the Hashcover format match the TSV")' "$tmp/cases.tsv" "$tmp/shrincs_vectors.json"
    rm -rf "$tmp"
    ;;
  full)
    jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
    tmp=$(mktemp -d) || exit 2
    run "$PY" -I impl/gen_vectors.py "$tmp/vectors.json" --jobs "$jobs"
    run cmp "$tmp/vectors.json" impl/vectors.json
    rm -rf "$tmp"
    run "$PY" -I tests.py impl/shrincs_indep.py --large -q
    ;;
  upstream)
    checkout_dir "${2:-}"
    run "$PY" -I ci/upstream_fp.py "$dir"
    reference "$dir/impl/shrincs.py" "SHRINCS/shrincs-bip"
    ;;
  bips)
    checkout_dir "${2:-}"
    # The BIP number is not assigned yet (bip-XXXX), so look for the one implementation.
    impls=()
    while IFS= read -r f; do impls+=("$f"); done < <(find "$dir" -maxdepth 3 -path '*/impl/shrincs.py' | sort)
    if [ "${#impls[@]}" -ne 1 ]; then
      echo "ci/check.sh: expected one */impl/shrincs.py in $dir, found ${#impls[@]}: ${impls[*]:-none}" >&2
      exit 1
    fi
    reference "${impls[0]}" "bitcoin/bips"
    ;;
  cxx)
    checkout_dir "${2:-}"
    [ -f "$dir/src/crypto/shrincs.cpp" ] || { echo "ci/check.sh: no src/crypto/shrincs.cpp in $dir" >&2; exit 2; }
    CXX=${CXX:-$(command -v clang++ || command -v g++ || echo c++)}
    echo "compiler: $CXX ($("$CXX" --version 2>/dev/null | head -n 1))"
    echo "  src/crypto/shrincs.cpp sha256 $("$PY" -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$dir/src/crypto/shrincs.cpp")"
    tmp=$(mktemp -d) || exit 2
    run "$PY" -I ximpl/flatten_verify.py "$tmp/cases.tsv" vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json
    flags=(-std=c++20 -Wall -Wextra -UNDEBUG -DDISABLE_OPTIMIZED_SHA256 "-I$dir/src")
    srcs=(ximpl/cxx/verify_tsv.cpp "$dir/src/crypto/shrincs.cpp" "$dir/src/crypto/sha256.cpp")
    run "$CXX" "${flags[@]}" -O2 "${srcs[@]}" -o "$tmp/verify"
    run "$CXX" "${flags[@]}" -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
      -fno-sanitize-recover=all "${srcs[@]}" -o "$tmp/verify_san"
    for bin in verify verify_san; do
      run drive "$tmp/$bin" "$tmp/cases.tsv" "$tmp/$bin.out"
    done
    # The driver itself must report a wrong expectation: flip the first case.
    awk -F'\t' -v OFS='\t' 'NR == 1 { $6 = ($6 == "1") ? "0" : "1" } { print }' "$tmp/cases.tsv" > "$tmp/flipped.tsv"
    run drive_expect_one_mismatch "$tmp/verify" "$tmp/flipped.tsv" "$tmp/flipped.out"
    rm -rf "$tmp"
    ;;
  c)
    checkout_dir "${2:-}"
    [ -f "$dir/src/shrincs.c" ] || { echo "ci/check.sh: no src/shrincs.c in $dir" >&2; exit 2; }
    CC=${CC:-$(command -v clang || command -v gcc || echo cc)}
    echo "compiler: $CC ($("$CC" --version 2>/dev/null | head -n 1))"
    for f in src/shrincs.c src/shrincs.h src/sha256.c src/sha256.h; do
      echo "  $f sha256 $("$PY" -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$dir/$f")"
    done
    tmp=$(mktemp -d) || exit 2
    run "$PY" -I ximpl/flatten_verify.py "$tmp/cases.tsv" vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json
    # The interface takes 48-byte keys: the cases with a key of another length are skipped.
    skips=$(awk -F'\t' 'length($2) != 96' "$tmp/cases.tsv" | wc -l | tr -d ' ')
    flags=(-std=c99 -Wall -Wextra "-I$dir/src")
    srcs=(ximpl/c/verify_tsv.c "$dir/src/shrincs.c" "$dir/src/sha256.c")
    run "$CC" "${flags[@]}" -O2 "${srcs[@]}" -o "$tmp/verify"
    run "$CC" "${flags[@]}" -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
      -fno-sanitize-recover=all "${srcs[@]}" -o "$tmp/verify_san"
    for bin in verify verify_san; do
      run drive "$tmp/$bin" "$tmp/cases.tsv" "$tmp/$bin.out" "$skips"
      run same_skips "$tmp/$bin.out" "$tmp/cases.tsv"
    done
    awk -F'\t' -v OFS='\t' 'NR == 1 { $6 = ($6 == "1") ? "0" : "1" } { print }' "$tmp/cases.tsv" > "$tmp/flipped.tsv"
    run drive_expect_one_mismatch "$tmp/verify" "$tmp/flipped.tsv" "$tmp/flipped.out"
    rm -rf "$tmp"
    ;;
  rust)
    checkout_dir "${2:-}"
    grep -q '^name = "shrincs"$' "$dir/Cargo.toml" 2>/dev/null \
      || { echo "ci/check.sh: no Cargo.toml of the shrincs crate in $dir" >&2; exit 2; }
    case "$dir" in *"'"*) echo "ci/check.sh: the path $dir contains a quote" >&2; exit 2;; esac
    CARGO=${CARGO:-cargo}
    echo "cargo: $("$CARGO" --version 2>/dev/null); rustc: $(rustc --version 2>/dev/null)"
    echo "  shrincs crate $(grep -m 1 '^version = ' "$dir/Cargo.toml")"
    for f in src/verify.rs src/stateful.rs src/stateless.rs; do
      [ -f "$dir/$f" ] && echo "  $f sha256 $("$PY" -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$dir/$f")"
    done
    tmp=$(mktemp -d) || exit 2
    run "$PY" -I ximpl/flatten_verify.py "$tmp/cases.tsv" vectors/sign_verify_vectors.json vectors/large/sign_verify_vectors.json
    # A crate for the driver, with the dependency versions locked by the shrincs crate itself.
    mkdir -p "$tmp/crate/src" && cp ximpl/rust/main.rs "$tmp/crate/src/main.rs" || exit 2
    printf '%s\n' '[package]' 'name = "verify-tsv"' 'version = "0.0.0"' 'edition = "2021"' 'publish = false' \
      '' '[dependencies]' "shrincs = { path = '$dir' }" '' '[workspace]' > "$tmp/crate/Cargo.toml"
    [ -f "$dir/Cargo.lock" ] && cp "$dir/Cargo.lock" "$tmp/crate/Cargo.lock"
    run "$CARGO" build --manifest-path "$tmp/crate/Cargo.toml" --target-dir "$tmp/target"
    run "$CARGO" build --release --manifest-path "$tmp/crate/Cargo.toml" --target-dir "$tmp/target"
    for profile in debug release; do
      run drive "$tmp/target/$profile/verify-tsv" "$tmp/cases.tsv" "$tmp/$profile.out"
    done
    awk -F'\t' -v OFS='\t' 'NR == 1 { $6 = ($6 == "1") ? "0" : "1" } { print }' "$tmp/cases.tsv" > "$tmp/flipped.tsv"
    run drive_expect_one_mismatch "$tmp/target/release/verify-tsv" "$tmp/flipped.tsv" "$tmp/flipped.out"
    rm -rf "$tmp"
    ;;
  *)
    sed -n '2,29p' "$0" >&2
    exit 2
    ;;
esac

echo
if [ "${#failed[@]}" -eq 0 ]; then
  echo "RESULT: every check passed"
  exit 0
fi
echo "RESULT: ${#failed[@]} check(s) failed:"
printf '  %s\n' "${failed[@]}"
exit 1
