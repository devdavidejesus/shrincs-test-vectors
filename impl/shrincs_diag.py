#!/usr/bin/env python3
"""Diagnostic mode of impl/shrincs_indep.py: where a verification fails.

Usage:  python3 -I impl/shrincs_diag.py SIGN_VERIFY_VECTORS.json [...]   (its test)

diagnose(message, signature, ctx, pk) runs the unchanged shrincs_verify of
impl/shrincs_indep.py with some of its functions wrapped, for the duration of
the call only, so that the intermediate values it computes are recorded. It
returns a Diagnosis:

  result  what shrincs_verify returned
  stage   'ok', or the first check of shrincs_verify that rejects the input,
          with the names of impl/gen_vectors_v2.STAGES (ctx-length,
          pubkey-length, empty-signature, sl-length, sl-root,
          sf-length-bounds, sf-index-range, sf-length, wots-c-sum, sf-root)
  events  [(name, value)] in the order computed:
            stateless: sl.digest (FORS digest, tree index, leaf index),
            sl.fors_root[t] for t = 0..9, sl.fors_pk, then for each hypertree
            layer L: sl.ht[L].wots_pk and sl.ht[L].root;
            stateful: sf.index_width (the leaf index width), sf.digest,
            sf.wots_c_indexes (None if the counter does not reach the
            constant sum), then sf.wots_c_pk and sf.root

The stage is read from the events of that run; the checks before the first
hash (lengths, leaf index range) are named from the inputs, and the run must
agree (for example, no event at all for a length check). first_divergence()
compares the events of two runs, typically a valid signature and a mutation
of it, and names the first value that differs.

Nothing in impl/shrincs_indep.py changes: the wrapped functions are restored
when diagnose() returns, and the result is that of shrincs_verify itself.

The test (the command above, run by ci/check.sh self) runs diagnose() on every
verification case of the given files and requires that it returns what
shrincs_verify returns without it, that it leaves the module as it was, that
its stage is the one named in the case comment ("rejected at STAGE") and the
one of impl/gen_vectors_v2.reject_stage, and that every stage occurs.
Exit status 0 if every check passes, 1 otherwise, 2 on a usage error.
"""
import collections
import contextlib
import functools
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import shrincs_indep as S       # noqa: E402

Diagnosis = collections.namedtuple("Diagnosis", "result stage events")

PARSE_STAGES = ("ctx-length", "pubkey-length", "empty-signature", "sl-length", "sf-length-bounds",
                "sf-index-range", "sf-length")
STAGES = PARSE_STAGES + ("wots-c-sum", "sf-root", "sl-root")
WRAPPED = ("slh_dsa_verify", "slh_dsa_digest_message", "fors_pubkey_from_sig", "xmss_pubkey_from_sig",
           "wots_tw_pubkey_from_sig", "_climb", "_leaf_index_width", "H_msg_sf", "wots_c_map_digest",
           "wots_c_pubkey_from_sig", "fxmss_pubkey_from_sig")


@contextlib.contextmanager
def _recording(events):
    saved = {name: getattr(S, name) for name in WRAPPED}
    where = []          # the enclosing function of a _climb call, and its counter

    def wrap(name, record=None, scope=None):
        f = saved[name]

        @functools.wraps(f)
        def g(*a):
            if scope:
                where.append([scope(*a), 0])
            try:
                r = f(*a)
            finally:
                if scope:
                    where.pop()
            if record:
                events.append((record(*a), r))
            return r
        return g

    def climb(*a):
        r = saved["_climb"](*a)
        if where:
            kind, n = where[-1]
            if kind == "fors":
                events.append(("sl.fors_root[%d]" % n, r))
                where[-1][1] += 1
            else:
                events.append((kind, r))
        return r

    entered = []
    with contextlib.ExitStack() as stack:
        stack.callback(lambda: [setattr(S, n, f) for n, f in saved.items()])
        S.slh_dsa_verify = wrap("slh_dsa_verify", scope=lambda *a: entered.append("sl") or "sl")
        S.slh_dsa_digest_message = wrap("slh_dsa_digest_message", record=lambda *a: "sl.digest")
        S.fors_pubkey_from_sig = wrap("fors_pubkey_from_sig", record=lambda *a: "sl.fors_pk", scope=lambda *a: "fors")
        S.xmss_pubkey_from_sig = wrap("xmss_pubkey_from_sig", scope=lambda hs, kp, sig, m, layer, tree:
                                      "sl.ht[%d].root" % layer)
        S.wots_tw_pubkey_from_sig = wrap("wots_tw_pubkey_from_sig", record=lambda hs, sig, m, layer, tree, kp:
                                         "sl.ht[%d].wots_pk" % layer)
        S._climb = climb
        S._leaf_index_width = wrap("_leaf_index_width", record=lambda *a: entered.append("sf") or "sf.index_width")
        S.H_msg_sf = wrap("H_msg_sf", record=lambda *a: "sf.digest")
        S.wots_c_map_digest = wrap("wots_c_map_digest", record=lambda *a: "sf.wots_c_indexes")
        S.wots_c_pubkey_from_sig = wrap("wots_c_pubkey_from_sig", record=lambda *a: "sf.wots_c_pk")
        S.fxmss_pubkey_from_sig = wrap("fxmss_pubkey_from_sig", scope=lambda *a: "sf.root")
        yield entered


def diagnose(message, signature, ctx, pk):
    events = []
    with _recording(events) as entered:
        result = S.shrincs_verify(message, signature, ctx, pk)
    names = [n for n, _ in events]
    value = dict(events)
    if result is True:
        stage = "ok"
    elif not entered:
        assert not events, names
        if len(ctx) > 255:
            stage = "ctx-length"
        elif len(pk) != 48:
            stage = "pubkey-length"
        elif len(signature) == 0:
            stage = "empty-signature"
        else:
            assert signature[0] != S.FXMSS_HEIGHT
            assert not S.SHRINCS_SF_SIGNATURE_SIZE_MIN <= len(signature) <= S.SHRINCS_SF_SIGNATURE_SIZE_MAX
            stage = "sf-length-bounds"
    elif entered == ["sl"]:
        if "sl.digest" not in value:
            assert not events and len(signature) - 1 != S.SPHX_SIGNATURE_SIZE
            stage = "sl-length"
        else:
            assert names[-1] == "sl.ht[%d].root" % (S.SPHX_LAYER_COUNT - 1) and value[names[-1]] != pk[16:32]
            stage = "sl-root"
    else:
        assert entered == ["sf"], entered
        if "sf.digest" not in value:
            assert names == ["sf.index_width"], names
            depth, w = S.FXMSS_HEIGHT - signature[0], value["sf.index_width"]
            if depth < S.FXMSS_INDEX_BITS and S.from_bytes(signature[17:17 + w]) >= 2**depth:
                stage = "sf-index-range"
            else:
                assert len(signature) - 17 - w != 2 + S.WOTS_C_CHAINS_SIZE + 16 * depth
                stage = "sf-length"
        elif value["sf.wots_c_indexes"] is None:
            assert value["sf.wots_c_pk"] is None and names[-1] == "sf.wots_c_pk"
            stage = "wots-c-sum"
        else:
            assert names[-1] == "sf.root" and value["sf.root"] != pk[32:48]
            stage = "sf-root"
    return Diagnosis(result, stage, events)


def first_divergence(a, b):
    """The name of the first event where two runs differ (by value, or because one
    stops or computes something else), or None if their events are the same."""
    for (na, va), (nb, vb) in zip(a.events, b.events):
        if na != nb or va != vb:
            return na
    if len(a.events) != len(b.events):
        longer = a.events if len(a.events) > len(b.events) else b.events
        return longer[min(len(a.events), len(b.events))][0]
    return None


# ---------------------------------------------------------------------------
# Test
# ---------------------------------------------------------------------------

def _cases(path):
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    H = bytes.fromhex
    msgs, ctxs = d["msgs"], d["ctxs"]
    for g in d["test_groups"]:
        pks = g.get("pubkeys", [])
        for t in g.get("valid_tests", []):
            yield (g["tg_id"] + "/" + t["tc_name"], H(msgs[t["msg_index"]]), H(t["expected"]),
                   H(ctxs[t["ctx_index"]]), H(pks[t["pubkey_index"]]), True, t.get("comment", ""))
        for kind, valid in (("verify_pass_tests", True), ("verify_fail_tests", False)):
            for t in g.get(kind, []):
                yield (g["tg_id"] + "/" + t["tc_name"], H(msgs[t["msg_index"]]), H(t["signature"]),
                       H(ctxs[t["ctx_index"]]), H(pks[t["pubkey_index"]]), valid, t.get("comment", ""))


def main(argv):
    if len(argv) < 2 or any(a.startswith("-") for a in argv[1:]):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    import gen_vectors_v2 as G
    originals = {name: getattr(S, name) for name in WRAPPED}
    problems, seen, named = [], collections.Counter(), 0
    n = 0
    for path in argv[1:]:
        for cid, msg, sig, ctx, pk, valid, comment in _cases(path):
            n += 1
            d = diagnose(msg, sig, ctx, pk)
            plain = S.shrincs_verify(msg, sig, ctx, pk)
            if any(getattr(S, k) is not f for k, f in originals.items()):
                problems.append("%s: the module was left changed" % cid)
                break
            seen[d.stage] += 1
            if d.result is not plain or plain is not valid:
                problems.append("%s: diagnose %r, shrincs_verify %r, expected %r" % (cid, d.result, plain, valid))
            if (d.stage == "ok") is not plain:
                problems.append("%s: stage %s with result %r" % (cid, d.stage, plain))
            m = re.search(r"rejected at ([a-z-]+):", comment)
            if m:
                named += 1
                if m.group(1) != d.stage:
                    problems.append("%s: stage %s, the comment names %s" % (cid, d.stage, m.group(1)))
            ref = G.reject_stage(msg, sig, ctx, pk)
            if ref != d.stage:
                problems.append("%s: stage %s, gen_vectors_v2.reject_stage %s" % (cid, d.stage, ref))
    missing = [s for s in STAGES + ("ok",) if not seen[s]]
    if missing:
        problems.append("stages never reached: %s" % ", ".join(missing))
    print("%d cases; stages: %s" % (n, ", ".join("%s %d" % (s, seen[s]) for s in STAGES + ("ok",))))
    print("%d case comments name a stage" % named)
    for p in problems[:20]:
        print("  PROBLEM: " + p)
    print("diagnostic mode: %s" % ("OK" if not problems else "%d problem(s)" % len(problems)))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
