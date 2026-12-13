#!/usr/bin/env bash
# The checks run by .github/workflows/vectors.yml. They can be run locally too.
#
#   bash ci/check.sh self           this repository is consistent (about a minute)
#   bash ci/check.sh full           regenerate every vector and run the large set (about half an hour)
#   bash ci/check.sh upstream DIR   DIR is a SHRINCS/shrincs-bip checkout: compare its committed
#                                   fingerprints and run its reference implementation on the vectors
#   bash ci/check.sh bips DIR       DIR is a bitcoin/bips checkout of the SHRINCS pull request: run
#                                   its reference implementation on the vectors
#
# Every check runs even after a failure. Exit status: 0 if every check passed,
# 1 if any failed, 2 on a usage or setup error.
# Set PYTHON to choose the interpreter (default python3).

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
  *)
    sed -n '2,13p' "$0" >&2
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
