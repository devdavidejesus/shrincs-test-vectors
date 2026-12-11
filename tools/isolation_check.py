#!/usr/bin/env python3
"""Check that the isolating cases really are isolating.

Usage:
    python3 -I tools/isolation_check.py IMPL.py VECTORS.json

vectors.json lists, in meta.v2_isolation.isolating_cases, the failure cases
that only one check of shrincs_verify rejects (the generator found them with
its own lenient verifier). This script checks the same claim on the
implementation itself: for each check it takes the targeted mutant of
tools/mutate.py that removes that check (and nothing else), and requires that
the mutant ACCEPTS every isolating case of that check, while the unmodified
implementation rejects it. It also requires that each removed-check mutant
still accepts every valid case and rejects every other failure case
(so the mutant is a working verifier, not one that accepts everything): every
other failure case must still be rejected.
Exit status 0 only if every claim holds.
"""
import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

# targeted mutant (its description in mutate.MANUAL) for each stage
STAGE_MUTANT = {
    "wots-c-sum": "verify: WOTS+C constant-sum check removed (signing unchanged)",
    "ctx-length": "verify: context length check removed, length byte = len(ctx) mod 256 (both paths)",
    "pubkey-length": "verify: public key length check removed (keys of 48 bytes or more accepted)",
    "sl-length": "verify: stateless length check removed, signature read up to SPHX_SIGNATURE_SIZE",
    "sf-index-range": "verify: leaf index range check removed",
    "sf-length": "verify: exact FXMSS length check removed, FXMSS part read up to its expected length",
    "sf-root": "verify: final comparison with sf_root removed",
    "sl-root": "verify: final comparison with sl_root removed",
}


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    M = load(os.path.join(HERE, "mutate.py"), "mutate_tool")
    src = open(argv[1]).read()
    base = load(argv[1], "impl_base")
    with open(argv[2]) as f:
        V = json.load(f)
    iso = V["meta"]["v2_isolation"]["isolating_cases"]
    by_id = {v["id"]: v for v in V["verify"]}

    def args(v):
        return (bytes.fromhex(v["message"]), bytes.fromhex(v["signature"]), bytes.fromhex(v["ctx"]),
                bytes.fromhex(v["pubkey"]))

    def safe(mod, v):
        try:
            return mod.shrincs_verify(*args(v))
        except Exception as e:          # a removed check may let a later step fail
            return "raised %s" % type(e).__name__

    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        for stage, desc in STAGE_MUTANT.items():
            k = next(i for i, m in enumerate(M.MANUAL) if m[0] == desc)
            p = os.path.join(tmp, "m%d.py" % k)
            with open(p, "w") as f:
                f.write(M.build_manual(src, k))
            mut = load(p, "impl_mut_%d" % k)
            ids = iso.get(stage, [])
            acc = [i for i in ids if safe(mut, by_id[i]) is True and base.shrincs_verify(*args(by_id[i])) is False]
            others = [v for v in V["verify"] if not v["expected"] and v["id"] not in ids]
            still_rejects = sum(1 for v in others if safe(mut, v) is False)
            valid_ok = all(safe(mut, v) is True for v in V["verify"] if v["expected"])
            ok = ids and len(acc) == len(ids) and valid_ok and still_rejects == len(others)
            bad += not ok
            print("%-15s %3d isolating cases, %3d accepted by the mutant without this check; "
                  "valid cases still accepted: %s; other failure cases still rejected: %d/%d  %s"
                  % (stage, len(ids), len(acc), valid_ok, still_rejects, len(others), "OK" if ok else "FAIL"))
            for i in ids:
                if i not in acc:
                    print("    not accepted by the mutant: %s (%r)" % (i, safe(mut, by_id[i])))
    print("ISOLATION CHECK %s" % ("OK" if not bad else "FAIL"))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
