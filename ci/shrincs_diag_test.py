#!/usr/bin/env python3
"""Test of impl/shrincs_diag.py beyond its own test.

Usage:  python3 -I ci/shrincs_diag_test.py SIGN_VERIFY_VECTORS.json [...]

The files are those that ci/check.sh self gives to the test of impl/shrincs_diag.py
(vectors/sign_verify_vectors.json and its large set). The test checks:

  * the stages are those of impl/gen_vectors_v2.STAGES, and the events of every
    valid signature are the ones documented, in order (the ten FORS roots, the two
    values of each hypertree layer, the five of the stateful path), with the root
    of the public key last;
  * first_divergence() on events that differ by name, by value or by length;
  * with a fixed seed, inputs made from the verification cases by random changes
    (bits, lengths, indicator, leaf index, key and context lengths): diagnose()
    returns what shrincs_verify returns, the stage of gen_vectors_v2.reject_stage,
    reaches every stage, and leaves the module as it was, also when
    shrincs_verify raises;
  * diagnose() raises rather than name a stage when shrincs_verify fails where no
    check of the diagnosis explains it (functions of the module replaced);
  * its own test (main) fails when a case comment names another stage, when a
    case is listed with the other result, when a stage is never reached, and when
    diagnose() lies or leaves the module changed; it prints at most 20 problems,
    and exits 2 on a usage error, also when run as a script.

Exit status 0 if every check passes, 1 otherwise, 2 on a usage error.
"""
import contextlib, copy, io, json, os, random, re, subprocess, sys, tempfile, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "impl"))
import shrincs_diag as D       # noqa: E402
import gen_vectors_v2 as G     # noqa: E402
S = D.S
H = bytes.fromhex


def snapshot():
    return {n: getattr(S, n) for n in D.WRAPPED}


@contextlib.contextmanager
def replaced(obj, name, value):
    saved = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, saved)


def run_main(args):
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = D.main(["shrincs_diag.py"] + list(args))
    except Exception as e:      # a crash is a failed check
        rc = "%s: %s" % (type(e).__name__, e)
    return rc, out.getvalue()


def event_checks(cases):
    names_sl = ["sl.digest"] + ["sl.fors_root[%d]" % t for t in range(S.SPHX_FORS_COUNT)] + ["sl.fors_pk"]
    for L in range(S.SPHX_LAYER_COUNT):
        names_sl += ["sl.ht[%d].wots_pk" % L, "sl.ht[%d].root" % L]
    names_sf = ["sf.index_width", "sf.digest", "sf.wots_c_indexes", "sf.wots_c_pk", "sf.root"]
    wrong = []
    for cid, msg, sig, ctx, pk, valid, _ in cases:
        if not valid:
            continue
        d = D.diagnose(msg, sig, ctx, pk)
        names, value = [n for n, _ in d.events], dict(d.events)
        if sig[0] == S.FXMSS_HEIGHT:
            ok = names == names_sl and value["sl.ht[%d].root" % (S.SPHX_LAYER_COUNT - 1)] == pk[16:32] and \
                len(set(value["sl.fors_root[%d]" % t] for t in range(S.SPHX_FORS_COUNT))) == S.SPHX_FORS_COUNT
        else:
            depth = S.FXMSS_HEIGHT - sig[0]
            ok = names == names_sf and value["sf.root"] == pk[32:48] and \
                value["sf.index_width"] == (min(depth, S.FXMSS_INDEX_BITS) + 7) // 8 and \
                sum(value["sf.wots_c_indexes"]) == S.WOTS_C_CONSTANT_SUM
        if not (ok and d.result is True and d.stage == "ok"):
            wrong.append(cid)
    return [("the stages are those of gen_vectors_v2.STAGES",
             sorted(D.STAGES) == sorted(G.STAGES) and len(set(D.STAGES)) == len(D.STAGES)),
            ("the events of every valid signature, in order%s" % (": " + ", ".join(wrong[:3]) if wrong else ""),
             not wrong)]


def divergence_checks():
    def d(*ev):
        return D.Diagnosis(False, "x", list(ev))
    a = d(("a", 1), ("b", 2))
    fd = D.first_divergence
    return [("first_divergence", fd(a, a) is None and fd(a, d(("a", 1), ("b", 3))) == "b"
             and fd(a, d(("c", 1), ("b", 2))) == "a" and fd(a, d(("a", 1))) == "b" and fd(d(("a", 1)), a) == "b"
             and fd(d(), a) == "a" and fd(a, d(("a", 1), ("b", 2), ("c", 0))) == "c" and fd(d(), d()) is None)]


def mutate(rng, msg, sig, ctx, pk):
    for _ in range(rng.choice((1, 1, 2, 3))):
        op = rng.randrange(10)
        if op == 0 and sig:
            k = rng.randrange(8 * len(sig))
            sig = sig[:k // 8] + bytes([sig[k // 8] ^ (0x80 >> k % 8)]) + sig[k // 8 + 1:]
        elif op == 1 and msg:
            k = rng.randrange(len(msg))
            msg = msg[:k] + bytes([msg[k] ^ 1 << rng.randrange(8)]) + msg[k + 1:]
        elif op == 2:
            k = rng.randrange(len(pk)) if pk else 0
            pk = pk[:k] + bytes([(pk[k] if pk else 0) ^ 1]) + pk[k + 1:]
        elif op == 3:
            sig = sig[:rng.randrange(len(sig) + 1)]
        elif op == 4:
            sig = sig + bytes(rng.getrandbits(8) for _ in range(rng.choice((1, 2, 16, 32))))
        elif op == 5 and sig:
            sig = bytes([rng.choice((S.FXMSS_HEIGHT, S.FXMSS_HEIGHT - rng.randrange(1, 40), rng.randrange(256)))]) \
                + sig[1:]
        elif op == 6 and sig and sig[0] != S.FXMSS_HEIGHT:
            w = S._leaf_index_width(S.FXMSS_HEIGHT - sig[0])
            sig = sig[:17] + rng.getrandbits(8 * w).to_bytes(w, "big") + sig[17 + w:]
        elif op == 7:
            pk = pk[:rng.randrange(60)] if rng.random() < 0.5 else pk + b"\x00"
        elif op == 8:
            ctx = bytes(rng.choice((0, 1, 255, 256, 300)))
        elif op == 9 and sig and sig[0] != S.FXMSS_HEIGHT:
            w = S._leaf_index_width(S.FXMSS_HEIGHT - sig[0])
            c = (int.from_bytes(sig[17 + w:19 + w], "big") + rng.randrange(1, 2**16)) % 2**16
            sig = sig[:17 + w] + c.to_bytes(2, "big") + sig[19 + w:]
    return msg, sig, ctx, pk


def fuzz_checks(cases, n=800):
    rng = random.Random(363)
    originals = snapshot()
    pool = [c[1:5] for c in cases]
    seen, wrong = {}, []
    for k in range(n):
        msg, sig, ctx, pk = mutate(rng, *rng.choice(pool))
        d = D.diagnose(msg, sig, ctx, pk)
        plain = S.shrincs_verify(msg, sig, ctx, pk)
        ref = G.reject_stage(msg, sig, ctx, pk)
        seen[d.stage] = seen.get(d.stage, 0) + 1
        if d.result is not plain or d.stage != ref or (d.stage == "ok") is not plain or snapshot() != originals:
            wrong.append("input %d: diagnose %r at %s, shrincs_verify %r, reject_stage %s" % (k, d.result, d.stage,
                                                                                            plain, ref))
    missing = [s for s in D.STAGES + ("ok",) if not seen.get(s)]
    checks = [("%d random inputs: the result of shrincs_verify, the stage of reject_stage, the module unchanged%s"
               % (n, ": " + "; ".join(wrong[:2]) if wrong else ""), not wrong),
              ("the random inputs reach every stage%s" % (": not " + ", ".join(missing) if missing else ""),
               not missing)]
    # Inputs on which shrincs_verify raises, in the stateful and the stateless path and before
    # either: the same exception, the module restored, and the next diagnosis right.
    valid = [c for c in cases if c[5]]
    sf = next(c for c in valid if c[2][0] != S.FXMSS_HEIGHT)
    sl = next(c for c in valid if c[2][0] == S.FXMSS_HEIGHT)
    bad = []
    for name, args in (("stateful signature as a list", (sf[1], list(sf[2]), sf[3], sf[4])),
                       ("stateless signature as a list", (sl[1], list(sl[2]), sl[3], sl[4])),
                       ("stateful message None", (None, sf[2], sf[3], sf[4])),
                       ("context None", (sl[1], sl[2], None, sl[4]))):
        try:
            S.shrincs_verify(*args)
            want = None
        except Exception as e:
            want = type(e)
        try:
            D.diagnose(*args)
            got = None
        except Exception as e:
            got = type(e)
        again = D.diagnose(*sl[1:5])
        if want is None or got is not want or snapshot() != originals or again.stage != "ok" or \
                len(again.events) != 2 + S.SPHX_FORS_COUNT + 2 * S.SPHX_LAYER_COUNT:
            bad.append(name)
    checks.append(("when shrincs_verify raises, diagnose raises the same and restores the module%s"
                   % (": " + ", ".join(bad) if bad else ""), not bad))
    return checks


def guard_checks(cases):
    """shrincs_verify failing where the diagnosis has no check for it: diagnose must raise."""
    valid = [c for c in cases if c[5]]
    sf = next(c for c in valid if 1 < S.FXMSS_HEIGHT - c[2][0] < 32)[1:5]
    longest = next(c for c in valid if len(c[2]) == S.SHRINCS_SF_SIGNATURE_SIZE_MAX)[1:5]
    shortest = next(c for c in valid if len(c[2]) == S.SHRINCS_SF_SIGNATURE_SIZE_MIN)[1:5]
    sl = next(c for c in valid if c[2][0] == S.FXMSS_HEIGHT)[1:5]
    csum = next(c for c in cases if "rejected at wots-c-sum:" in c[6])[1:5]
    root = next(c for c in cases if "rejected at sf-root:" in c[6])[1:5]
    real_verify, real_wots_c, C = S.shrincs_verify, S.wots_c_pubkey_from_sig, S.WOTS_C_CHAINS_SIZE
    then_digest = lambda *a: real_verify(*a) or (S.H_msg_sf(bytes(16), bytes(16), bytes(16), 0, 0, b"") and False)
    originals = snapshot()
    scenarios = [
        ("fails before either path (stateful)", {"shrincs_verify": lambda *a: False}, sf),
        ("fails before either path (stateful, the longest signature)", {"shrincs_verify": lambda *a: False}, longest),
        ("fails before either path (stateful, the shortest signature)", {"shrincs_verify": lambda *a: False},
         shortest),
        ("fails before either path (stateless)", {"shrincs_verify": lambda *a: False}, sl),
        ("the stateless path fails before its digest", {"slh_dsa_verify": lambda *a: False}, sl),
        ("the stateless path computes a value but no digest, on a signature of another length",
         {"slh_dsa_verify": lambda *a: S.wots_c_map_digest(S._Hasher(bytes(16)), bytes(32), 0, 0, 0) and False},
         (sl[0], sl[1][:-1], sl[2], sl[3])),
        ("the hypertree stops after its first layer", {"hypertree_verify": lambda hs, m, sig, ti, li, r:
                                                       S.xmss_pubkey_from_sig(hs, li, sig[:S.SPHX_XMSS_SIGNATURE_SIZE],
                                                                              m, 0, ti) and False}, sl),
        ("fails after the stateless root matched", {"shrincs_verify": lambda *a: real_verify(*a) and False}, sl),
        ("fails after the stateful root matched", {"shrincs_verify": lambda *a: real_verify(*a) and False}, sf),
        ("the stateful path fails after the index width", {"shrincs_verify":
         lambda m, s, c, p: S._leaf_index_width(S.FXMSS_HEIGHT - s[0]) and False}, sf),
        ("a WOTS+C public key without an index set",
         {"wots_c_pubkey_from_sig": lambda *a: real_wots_c(*a) or bytes(16)}, csum),
        ("a WOTS+C public key without an index set, and no root",
         {"wots_c_pubkey_from_sig": lambda *a: real_wots_c(*a) or bytes(16),
          "fxmss_pubkey_from_sig": lambda hs, li, lh, sig, dg: S.wots_c_pubkey_from_sig(hs, sig[:2 + C], dg, lh, li)
          and None}, csum),
        ("a value computed after the WOTS+C index set was missing", {"shrincs_verify": then_digest}, csum),
        ("a value computed after the root did not match", {"shrincs_verify": then_digest}, root),
    ]
    bad = []
    for name, fakes, args in scenarios:
        with contextlib.ExitStack() as stack:
            for attr, fake in fakes.items():
                stack.enter_context(replaced(S, attr, fake))
            try:
                d = D.diagnose(*args)
                bad.append("%s: stage %s" % (name, d.stage))
            except AssertionError as e:      # raised by the diagnosis itself, not by the module
                where = traceback.extract_tb(e.__traceback__)[-1].filename
                if os.path.basename(where) != "shrincs_diag.py":
                    bad.append("%s: an assertion of %s" % (name, os.path.basename(where)))
        if snapshot() != originals:
            bad.append("%s: the module was left changed" % name)
    return [("diagnose raises when shrincs_verify fails where no check explains it%s"
             % (": " + "; ".join(bad) if bad else ""), not bad)]


def main_checks(paths, cases):
    checks = []
    n_named = sum(bool(re.search(r"rejected at ([a-z-]+):", c[6])) for c in cases)
    rc, out = run_main(paths)
    lines = out.splitlines()
    m = re.match(r"^(\d+) cases; stages: (.*)$", lines[0]) if lines else None
    counts = dict((x.split()[0], int(x.split()[1])) for x in m.group(2).split(", ")) if m else {}
    checks.append(("its test passes, counting every case and every comment that names a stage",
                   rc == 0 and m is not None and int(m.group(1)) == len(cases) == sum(counts.values())
                   and list(counts) == list(D.STAGES + ("ok",)) and "%d case comments name a stage" % n_named in lines
                   and lines[-1] == "diagnostic mode: OK"))
    for args in ([], ["-x", paths[0]], [paths[0], "-q"]):
        rc, out = run_main(args)
        checks.append(("usage error %s" % args, rc == 2 and out.strip() == D.__doc__.strip().split("\n\n")[1]))
    p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "..", "impl", "shrincs_diag.py")],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    checks.append(("run as a script, a usage error exits 2", p.returncode == 2 and
                   p.stderr.strip() == D.__doc__.strip().split("\n\n")[1]))

    with open(paths[0], encoding="utf-8") as f:
        data = json.load(f)
    with tempfile.TemporaryDirectory() as tmp:
        def run_with(d, more=()):
            path = os.path.join(tmp, "cases.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(d, f)
            return run_main([path] + [p for p in paths[1:] if p not in more])

        def first_fail(pred):
            for g in data["test_groups"]:
                for k, t in enumerate(g.get("verify_fail_tests", [])):
                    if pred(t):
                        return g["tg_id"], k
            raise AssertionError("no such case")

        def edit(where, f, kind="verify_fail_tests"):
            d = copy.deepcopy(data)
            g = next(g for g in d["test_groups"] if g["tg_id"] == where[0])
            f(d, g, g[kind][where[1]])
            return d

        named = first_fail(lambda t: "rejected at wots-c-sum:" in t.get("comment", ""))
        d = edit(named, lambda d, g, t: t.update(comment=t["comment"].replace("rejected at wots-c-sum:",
                                                                            "rejected at sf-root:")))
        rc, out = run_with(d)
        checks.append(("a comment that names another stage fails",
                       rc == 1 and "stage wots-c-sum, the comment names sf-root" in out))
        plain = first_fail(lambda t: "rejected at" not in t.get("comment", "") and t.get("signature"))

        def to_pass(d, g, t):
            g["verify_fail_tests"].remove(t)
            g.setdefault("verify_pass_tests", []).append(t)
        rc, out = run_with(edit(plain, to_pass))
        checks.append(("a failing case listed as passing fails",
                       rc == 1 and ", shrincs_verify False, expected True" in out))
        no_ok = copy.deepcopy(data)
        for g in no_ok["test_groups"]:
            g["valid_tests"], g["verify_pass_tests"] = [], []
        rc, out = run_with(no_ok, more=paths[1:])
        checks.append(("a set without a valid signature fails: stage ok never reached",
                       rc == 1 and "  PROBLEM: stages never reached: ok" in out.splitlines()))

        # diagnose() that lies on one case without a stage in its comment, or on all
        real = D.diagnose
        tg, k = plain
        target = next(g for g in data["test_groups"] if g["tg_id"] == tg)["verify_fail_tests"][k]
        target_sig = H(target["signature"])

        def liar(result=None, stage=None, change=False):
            def f(msg, sig, ctx, pk):
                d = real(msg, sig, ctx, pk)
                if sig == target_sig or result == "all":
                    d = D.Diagnosis(not d.result if result else d.result, stage or d.stage, d.events)
                    if change:        # the same function, in another object
                        S.H_msg_sf = (lambda h: lambda *a: h(*a))(S.H_msg_sf)
                return d
            return f
        saved_rs = G.reject_stage
        lies = [("diagnose with another result", liar(result=True), False, ": diagnose True, shrincs_verify False"),
                ("diagnose with stage ok and the result False", liar(stage="ok"), True,
                 ": stage ok with result False"),
                ("diagnose with the stage of another check", liar(stage="ctx-length"), False,
                 ": stage ctx-length, gen_vectors_v2.reject_stage "),
                ("diagnose that leaves the module changed", liar(change=True), False, ": the module was left changed")]
        for name, f, ok_stage, text in lies:
            originals = snapshot()
            try:
                D.diagnose = f
                if ok_stage:      # reject_stage agrees, so that only the check of the result flags it
                    G.reject_stage = lambda m, s, c, p: "ok" if s == target_sig else saved_rs(m, s, c, p)
                rc, out = run_main(paths)
            finally:
                D.diagnose, G.reject_stage = real, saved_rs
                for a, v in originals.items():
                    setattr(S, a, v)
            problems = [l for l in out.splitlines() if l.startswith("  PROBLEM: ")]
            changed = sum("the module was left changed" in l for l in problems)
            if "changed" in name:     # the test stops each file at the first such case
                ok = rc == 1 and changed == len(paths) and text in problems[0]
            else:
                ok = rc == 1 and len(problems) == 1 and text in problems[0] and \
                    out.splitlines()[-1] == "diagnostic mode: 1 problem(s)"
            checks.append(("its test fails on a %s" % name, ok))
        try:
            D.diagnose = liar(result="all")
            rc, out = run_main(paths)
        finally:
            D.diagnose = real
        problems = [l for l in out.splitlines() if l.startswith("  PROBLEM: ")]
        checks.append(("it prints the first 20 problems and counts them all",
                       rc == 1 and len(problems) == 20 and out.splitlines()[-1] == "diagnostic mode: %d problem(s)"
                       % len(cases)))
    return checks


def main(argv):
    if len(argv) < 2 or any(a.startswith("-") for a in argv[1:]):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    cases = [c for p in argv[1:] for c in D._cases(p)]
    checks = event_checks(cases) + divergence_checks() + fuzz_checks(cases) + guard_checks(cases) + \
        main_checks(argv[1:], cases)
    problems = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print("%-4s %s" % ("ok" if ok else "MISS", name))
    print("shrincs_diag test: %s" % ("OK (%d checks)" % len(checks) if not problems else
                                     "%d of %d checks failed" % (len(problems), len(checks))))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
