#!/usr/bin/env python3
"""Prove that the per-API vector files hold exactly the cases of vectors.json.

Usage:
    python3 -I roundtrip.py path/to/vectors.json [vectors_dir]
    python3 -I roundtrip.py --subset path/to/old/vectors.json [vectors_dir]
    python3 -I roundtrip.py --mutation-test path/to/vectors.json [vectors_dir]

vectors_dir defaults to the `vectors` directory next to this script; the large
set is read from vectors_dir/large.

The first form checks the layout of the six JSON files (four in vectors_dir,
two in vectors_dir/large: exact field sets, tc_id numbering, uppercase hex,
indices in range), rebuilds every case of vectors.json from them (resolving
message and context labels on the original side and pool indices on the new
side), and compares the two, case by case and field by field. It prints one
line per input section and exits with status 0 only if every case matches and
the files hold no other case; any difference makes it exit with status 1.

The --subset form does the same with an older vectors.json (version 1 within
version 2, version 3 within version 3.3, version 3.3 within version 3.4),
except that the files may hold more cases: it checks that every case of the old
file is present and identical (the `comment` too, where the old case had one).

Comparison rules:
  * Byte strings are compared as lowercase hex, so the uppercase hex of the new
    files must spell exactly the original bytes.
  * In `sign`, the original `message`/`ctx` labels and `ctx_hex` are resolved to
    bytes through meta.messages / meta.contexts before the comparison.
  * The positive verification of each valid signature lives in the valid_tests
    entry of that signature. Its id is rebuilt as "verify-ok-" + the signing
    id without "sign-", and its comment as "output of " + the signing id.
  * `kind`, `key` and `signature_len` of a signing case are rebuilt from the
    group and the signature; they must equal the originals.
  * A `comment` is compared when the original case has one. Cases that had no
    comment got one in the new files; those comments are documentation only.

The second form copies vectors_dir to a temporary directory, corrupts one
field at a time (several mutations per file), runs the first form on each
corrupted copy in a subprocess, and checks that every run exits with a
non-zero status while the untouched copy passes.
"""

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

FILES = ["keygen_vectors.json", "leaf_select_vectors.json",
         "sign_verify_vectors.json", "primitives_vectors.json"]
LARGE_FILES = ["keygen_vectors.json", "sign_verify_vectors.json"]
ALL_FILES = FILES + ["large/" + n for n in LARGE_FILES]

KEYLESS_GROUPS = ("synthetic", "chosen-roots")     # groups with public keys only

HEX_RE = re.compile(r"(?:[0-9A-F]{2})*")


class Mismatch(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Mismatch(msg)


def lo(h, where):
    need(isinstance(h, str) and HEX_RE.fullmatch(h) is not None,
         "%s: not uppercase hex: %r" % (where, h if not isinstance(h, str) else h[:40]))
    return h.lower()


def lo_or_none(h, where):
    return None if h is None else lo(h, where)


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def keys_exactly(obj, keys, where):
    need(isinstance(obj, dict), "%s: not an object" % where)
    need(list(obj) == list(keys), "%s: fields %s, expected %s" % (where, list(obj), list(keys)))


def check_tc_ids(case_lists, where):
    n = 0
    for cases in case_lists:
        need(isinstance(cases, list), "%s: case array is not a list" % where)
        for c in cases:
            n += 1
            need(isinstance(c, dict) and c.get("tc_id") == n,
                 "%s: tc_id %r where %d was expected" % (where, c.get("tc_id") if isinstance(c, dict) else c, n))
            need(isinstance(c.get("comment"), str) and c["comment"],
                 "%s tc %d: missing comment" % (where, n))
    return n


def index(lst, i, where):
    need(is_int(i) and 0 <= i < len(lst), "%s: index %r out of range" % (where, i))
    return lst[i]


# --------------------------------------------------------------------------
# Rebuild the original cases from the new files
# --------------------------------------------------------------------------

def rebuild_keygen(K, where="keygen"):
    keys_exactly(K, ["valid_tests", "error_tests"], where)
    check_tc_ids([K["valid_tests"], K["error_tests"]], where)
    out = []
    for c in K["valid_tests"]:
        w = "keygen tc %d" % c["tc_id"]
        keys_exactly(c, ["tc_id", "tc_name", "comment", "seed_label", "seed", "sf_structure", "expected"], w)
        need(isinstance(c["expected"], list) and len(c["expected"]) == 2, w + ": expected pair")
        out.append({"id": c["tc_name"], "seed_label": c["seed_label"], "seed": lo(c["seed"], w),
                    "sf_structure": lo(c["sf_structure"], w), "seckey": lo(c["expected"][0], w),
                    "pubkey": lo(c["expected"][1], w), "comment": c["comment"]})
    for c in K["error_tests"]:
        w = "keygen tc %d" % c["tc_id"]
        keys_exactly(c, ["tc_id", "tc_name", "comment", "seed_label", "seed", "sf_structure", "error"], w)
        keys_exactly(c["error"], ["type"], w + " error")
        out.append({"id": c["tc_name"], "seed_label": c["seed_label"], "seed": lo(c["seed"], w),
                    "sf_structure": lo(c["sf_structure"], w), "result": {"error": c["error"]["type"]},
                    "comment": c["comment"]})
    return out


def rebuild_leaf_select(L):
    keys_exactly(L, ["test_groups"], "leaf_select")
    for g in L["test_groups"]:
        keys_exactly(g, ["tg_id", "sf_structure", "valid_tests"], "leaf_select group")
    check_tc_ids([g["valid_tests"] for g in L["test_groups"]], "leaf_select")
    out = []
    for g in L["test_groups"]:
        sf = lo(g["sf_structure"], "leaf_select group %s" % g["tg_id"])
        for c in g["valid_tests"]:
            w = "leaf_select tc %d" % c["tc_id"]
            keys_exactly(c, ["tc_id", "comment", "state_ctr", "expected"], w)
            out.append({"sf_structure": sf, "state_ctr": c["state_ctr"], "result": c["expected"],
                        "comment": c["comment"]})
    return out


PRIMITIVE_ARGS = {
    "wots_tw_message_to_indexes": ["message"],
    "F": ["pk_seed", "adrs", "input"],
    "PRF": ["pk_seed", "sk_seed", "adrs"],
    "H_grind": ["pk_seed", "adrs", "digest", "counter"],
    "PRF_msg_sf": ["sk_prf", "pk_seed", "leaf_height", "leaf_index", "M"],
    "PRF_msg_sl": ["sk_prf", "opt_rand", "M"],
    "H_msg_sf": ["R", "pk_seed", "sf_root", "leaf_height", "leaf_index", "M"],
    "H_msg_sl": ["R", "pk_seed", "sl_root", "M"],
}
INT_ARGS = {"counter", "leaf_height", "leaf_index"}


def rebuild_primitives(P):
    keys_exactly(P, ["test_groups"], "primitives")
    for g in P["test_groups"]:
        keys_exactly(g, ["tg_id", "valid_tests"], "primitives group")
        need(g["tg_id"] in PRIMITIVE_ARGS, "primitives: unknown function %r" % g["tg_id"])
    check_tc_ids([g["valid_tests"] for g in P["test_groups"]], "primitives")
    out = []
    for g in P["test_groups"]:
        fn = g["tg_id"]
        for c in g["valid_tests"]:
            w = "primitives tc %d" % c["tc_id"]
            keys_exactly(c, ["tc_id", "comment"] + PRIMITIVE_ARGS[fn] + ["expected"], w)
            case = {"fn": fn, "comment": c["comment"]}
            for a in PRIMITIVE_ARGS[fn]:
                case[a] = c[a] if a in INT_ARGS else lo(c[a], w)
            e = c["expected"]
            case["result"] = lo(e, w) if isinstance(e, str) else e
            out.append(case)
    return out


def rebuild_sign_verify(S):
    need(isinstance(S, dict), "sign_verify: not an object")
    keys_exactly(S, ["msgs", "ctxs", "test_groups"], "sign_verify")
    msgs = [lo(x, "msgs") for x in S["msgs"]]
    ctxs = [lo(x, "ctxs") for x in S["ctxs"]]
    arrays = ["valid_tests", "sign_error_tests", "verify_pass_tests", "verify_fail_tests"]
    for g in S["test_groups"]:
        if g.get("tg_id") in KEYLESS_GROUPS:
            keys_exactly(g, ["tg_id", "pubkeys", "verify_pass_tests", "verify_fail_tests"], "group %r" % g.get("tg_id"))
        else:
            # verify_pass_tests only in a key group that holds some (version 3.3)
            keys_exactly(g, ["tg_id", "sf_structure", "seckeys", "pubkeys", "valid_tests", "sign_error_tests"]
                         + (["verify_pass_tests"] if "verify_pass_tests" in g else []) + ["verify_fail_tests"],
                         "group %r" % g.get("tg_id"))
            need(g.get("verify_pass_tests", [None]) != [], "group %r: empty verify_pass_tests" % g.get("tg_id"))
    check_tc_ids([g[a] for g in S["test_groups"] for a in arrays if a in g], "sign_verify")
    tg_ids = [g["tg_id"] for g in S["test_groups"]]
    need(len(set(tg_ids)) == len(tg_ids), "sign_verify: duplicate tg_id")

    sign, verify = [], []
    for g in S["test_groups"]:
        gw = "group %s" % g["tg_id"]
        pubkeys = [lo(x, gw + " pubkeys") for x in g["pubkeys"]]
        seckeys = [lo(x, gw + " seckeys") for x in g.get("seckeys", [])]
        if g["tg_id"] not in KEYLESS_GROUPS:
            lo(g["sf_structure"], gw)
            need(g["sf_structure"].lower() == seckeys[0][128:132], gw + ": sf_structure differs from seckeys[0]")
        for c in g.get("valid_tests", []):
            w = "sign_verify tc %d" % c["tc_id"]
            keys_exactly(c, ["tc_id", "tc_name", "comment", "seckey_index", "pubkey_index", "msg_index",
                             "ctx_index", "state_ctr", "opt_rand", "opt_rand_label", "expected", "leaf",
                             "intermediates"], w)
            need(c["tc_name"].startswith("sign-"), w + ": tc_name")
            need(c["seckey_index"] == 0 and c["pubkey_index"] == 0, w + ": valid cases use entry 0")
            sig = lo(c["expected"], w)
            msg = index(msgs, c["msg_index"], w)
            ctx = index(ctxs, c["ctx_index"], w)
            kind = ("stateless" if c["state_ctr"] is None
                    else "stateless-fallback" if c["leaf"] is None else "stateful")
            im = c["intermediates"]
            if c["leaf"] is not None:
                keys_exactly(im, ["R", "message_digest", "wots_c_counter", "wots_c_indexes"], w + " intermediates")
                inter = {"R": lo(im["R"], w), "message_digest": lo(im["message_digest"], w),
                         "wots_c_counter": im["wots_c_counter"], "wots_c_indexes": im["wots_c_indexes"]}
            else:
                keys_exactly(im, ["R", "fors_digest", "tree_index", "leaf_index"], w + " intermediates")
                inter = {"R": lo(im["R"], w), "fors_digest": lo(im["fors_digest"], w),
                         "tree_index": im["tree_index"], "leaf_index": im["leaf_index"]}
            s = {"id": c["tc_name"], "kind": kind, "key": "keygen-" + g["tg_id"],
                 "seckey": index(seckeys, c["seckey_index"], w), "message": msg, "ctx": ctx,
                 "state_ctr": c["state_ctr"], "opt_rand": lo_or_none(c["opt_rand"], w)}
            if c["state_ctr"] is None or c["opt_rand"] is not None:
                s["opt_rand_label"] = c["opt_rand_label"]
            else:
                need(c["opt_rand_label"] is None, w + ": opt_rand_label on a case with a counter and no opt_rand")
            s.update({"leaf": c["leaf"], "signature_len": len(sig) // 2, "signature": sig,
                      "intermediates": inter, "comment": c["comment"]})
            sign.append(s)
            verify.append({"id": "verify-ok-" + c["tc_name"][len("sign-"):],
                           "comment": "output of " + c["tc_name"],
                           "pubkey": index(pubkeys, c["pubkey_index"], w), "message": msg, "ctx": ctx,
                           "signature": sig, "expected": True})
        for c in g.get("sign_error_tests", []):
            w = "sign_verify tc %d" % c["tc_id"]
            keys_exactly(c, ["tc_id", "tc_name", "comment", "seckey_index", "msg_index", "ctx_index",
                             "state_ctr", "opt_rand", "error"], w)
            keys_exactly(c["error"], ["type"], w + " error")
            sign.append({"id": c["tc_name"], "seckey": index(seckeys, c["seckey_index"], w),
                         "message": index(msgs, c["msg_index"], w), "ctx": index(ctxs, c["ctx_index"], w),
                         "state_ctr": c["state_ctr"], "opt_rand": lo_or_none(c["opt_rand"], w),
                         "result": {"error": c["error"]["type"]}, "comment": c["comment"]})
        for arr, expected in (("verify_pass_tests", True), ("verify_fail_tests", False)):
            for c in g.get(arr, []):
                w = "sign_verify tc %d" % c["tc_id"]
                keys_exactly(c, ["tc_id", "tc_name", "comment", "pubkey_index", "msg_index", "ctx_index",
                                 "signature"], w)
                verify.append({"id": c["tc_name"], "comment": c["comment"],
                               "pubkey": index(pubkeys, c["pubkey_index"], w),
                               "message": index(msgs, c["msg_index"], w),
                               "ctx": index(ctxs, c["ctx_index"], w),
                               "signature": lo(c["signature"], w), "expected": expected})
    return sign, verify, msgs, ctxs


# --------------------------------------------------------------------------
# Original side
# --------------------------------------------------------------------------

def canonical_sign(c, meta):
    c = dict(c)
    c["message"] = meta["messages"][c["message"]]["hex"]
    if "ctx_hex" in c:
        c["ctx"] = c.pop("ctx_hex")
    else:
        c["ctx"] = meta["contexts"][c["ctx"]]["hex"]
    return c


def describe_difference(a, b):
    """Short description of how a and b differ; for strings, around the first
    differing character, so that a difference near the end stays visible."""
    if isinstance(a, str) and isinstance(b, str):
        i = next((k for k in range(min(len(a), len(b))) if a[k] != b[k]), min(len(a), len(b)))
        lo = max(0, i - 8)
        return ("first difference at character %d (lengths %d and %d): ...%s... != ...%s..."
                % (i, len(a), len(b), a[lo:i + 24], b[lo:i + 24]))
    return "%s != %s" % (repr(a)[:60], repr(b)[:60])


def compare(orig, new, where):
    """Compare one original case with its rebuilt form. Returns a list of problems."""
    new = dict(new)
    comment = new.pop("comment", None)
    problems = []
    if "comment" in orig:
        if orig["comment"] != comment:
            problems.append("comment: %r != %r" % (orig["comment"], comment))
    o = {k: v for k, v in orig.items() if k != "comment"}
    for k in sorted(set(o) | set(new)):
        if k not in o:
            problems.append("extra field %s" % k)
        elif k not in new:
            problems.append("missing field %s" % k)
        elif o[k] != new[k] or type(o[k]) is not type(new[k]):
            problems.append("%s: %s" % (k, describe_difference(o[k], new[k])))
    return ["%s: %s" % (where, p) for p in problems]


def match_by_key(section, origs, news, problems, keyfn, subset=False):
    """Match cases by keyfn(case) (unique on both sides)."""
    by_key = {}
    for n in news:
        k = keyfn(n)
        if k in by_key:
            problems.append("%s: duplicate case %r in the new files" % (section, k))
        by_key[k] = n
    ok = 0
    seen = set()
    for o in origs:
        k = keyfn(o)
        n = by_key.get(k)
        if n is None:
            problems.append("%s: %r missing from the new files" % (section, k))
            continue
        if k in seen:
            problems.append("%s: duplicate case %r in vectors.json" % (section, k))
        seen.add(k)
        p = compare(o, n, "%s %r" % (section, k))
        problems.extend(p)
        ok += not p
    if not subset:
        for k in by_key:
            if k not in seen:
                problems.append("%s: %r is not in vectors.json" % (section, k))
    return ok


def match_by_id(section, origs, news, problems, subset=False):
    return match_by_key(section, origs, news, problems, lambda c: c["id"], subset)


def match_by_position(section, origs, news, problems, subset=False):
    if subset and len(news) >= len(origs):
        news = news[:len(origs)]
    if len(origs) != len(news):
        problems.append("%s: %d cases in vectors.json, %d in the new files" % (section, len(origs), len(news)))
    ok = 0
    for i, (o, n) in enumerate(zip(origs, news)):
        p = compare(o, n, "%s #%d" % (section, i))
        problems.extend(p)
        ok += not p
    return ok


def run(vectors_json, vectors_dir, subset=False):
    with open(vectors_json, "rb") as f:
        raw = f.read()
    V = json.loads(raw)
    print("vectors.json sha256 %s%s" % (hashlib.sha256(raw).hexdigest(),
                                        "  (subset check: every case of this file must be in the new files)"
                                        if subset else ""))
    new = {}
    for name in ALL_FILES:
        with open(os.path.join(vectors_dir, *name.split("/")), "rb") as f:
            new[name] = json.loads(f.read())

    problems = []
    results = []
    try:
        kg = rebuild_keygen(new["keygen_vectors.json"])
        kgl = rebuild_keygen(new["large/keygen_vectors.json"], "large/keygen")
        need(not new["large/keygen_vectors.json"]["error_tests"], "large/keygen: error_tests must be empty")
        ls = rebuild_leaf_select(new["leaf_select_vectors.json"])
        pr = rebuild_primitives(new["primitives_vectors.json"])
        sg, vf, msgs, ctxs = rebuild_sign_verify(new["sign_verify_vectors.json"])
        sgl, vfl, msgsl, ctxsl = rebuild_sign_verify(new["large/sign_verify_vectors.json"])
    except (Mismatch, KeyError, TypeError, IndexError, AttributeError) as e:
        print("FAIL layout: %s: %s" % (type(e).__name__, e))
        return 1

    meta = V["meta"]
    orig_sign = [canonical_sign(c, meta) for c in V["sign"]]
    results.append(("keygen", len(V["keygen"]), match_by_id("keygen", V["keygen"], kg + kgl, problems, subset)))
    results.append(("leaf_select", len(V["leaf_select"]),
                    match_by_key("leaf_select", V["leaf_select"], ls, problems,
                                 lambda c: (c["sf_structure"], c["state_ctr"]), subset)))
    results.append(("primitives", len(V["primitives"]),
                    match_by_position("primitives", V["primitives"], pr, problems, subset)))
    results.append(("sign", len(V["sign"]), match_by_id("sign", orig_sign, sg + sgl, problems, subset)))
    results.append(("verify", len(V["verify"]), match_by_id("verify", V["verify"], vf + vfl, problems, subset)))

    # every named message and context of meta is in the pools
    for table, pool in (("messages", msgs + msgsl), ("contexts", ctxs + ctxsl)):
        for k, v in sorted(meta[table].items()):
            if v["hex"] not in pool:
                problems.append("meta.%s.%s is not in the new pools" % (table, k))
    # nothing unused in the pools of each file
    for tag, s_, v_, m_, c_ in (("main", sg, vf, msgs, ctxs), ("large", sgl, vfl, msgsl, ctxsl)):
        used_m = {c["message"] for c in s_} | {c["message"] for c in v_}
        used_c = {c["ctx"] for c in s_} | {c["ctx"] for c in v_}
        if set(m_) != used_m or len(set(m_)) != len(m_):
            problems.append("%s: msgs pool has unused or repeated entries" % tag)
        if set(c_) != used_c or len(set(c_)) != len(c_):
            problems.append("%s: ctxs pool has unused or repeated entries" % tag)
    # the large keys, and only they, live in large/
    large = set(meta.get("large_keys", []))
    if not subset:
        for c in kg:
            if c["id"][len("keygen-"):] in large:
                problems.append("large key %s in the main keygen file" % c["id"])
        for c in kgl:
            if c["id"][len("keygen-"):] not in large:
                problems.append("%s in large/ but not a large key" % c["id"])
        for c in sgl:
            if c["key"][len("keygen-"):] not in large:
                problems.append("%s in large/ but not on a large key" % c["id"])

    total = sum(r[1] for r in results)
    good = sum(r[2] for r in results)
    for name, n, ok in results:
        print("%-12s %3d/%-3d %s" % (name, ok, n, "OK" if ok == n else "DIFFERENT"))
    for p in problems:
        print("  " + p)
    n_new = len(kg) + len(kgl) + len(ls) + len(pr) + len(sg) + len(sgl) + len(vf) + len(vfl)
    status = "OK" if (good == total and not problems) else "FAIL"
    print("TOTAL %d/%d %s%s" % (good, total, status,
                                "  (the new files hold %d cases)" % n_new if subset else ""))
    return 0 if status == "OK" else 1


# --------------------------------------------------------------------------
# Mutation test
# --------------------------------------------------------------------------

def flip_hex(h):
    c = h[-1]
    return h[:-1] + ("1" if c != "1" else "2")


def set_path(obj, path, fn):
    for p in path[:-1]:
        obj = obj[p]
    obj[path[-1]] = fn(obj[path[-1]])


def svg(group, arr, i):
    return ["test_groups", group, arr, i]


def drop_and_renumber(d):
    """Remove the last valid case of the first group and renumber tc_id, so the
    file stays well-formed and only the case-by-case comparison can notice."""
    d["test_groups"][0]["valid_tests"].pop()
    n = 0
    for g in d["test_groups"]:
        for a in ("valid_tests", "sign_error_tests", "verify_pass_tests", "verify_fail_tests"):
            for c in g.get(a, []):
                n += 1
                c["tc_id"] = n


def mutations(new):
    """(file, description, path or callable, fn) for one corruption each."""
    sv = new["sign_verify_vectors.json"]
    gidx = {g["tg_id"]: i for i, g in enumerate(sv["test_groups"])}
    u255, u8, syn = gidx["U255"], gidx["U8"], gidx["synthetic"]
    m = [
        ("keygen_vectors.json", "pubkey of a valid case, last nibble",
         ["valid_tests", 0, "expected", 1], flip_hex),
        ("keygen_vectors.json", "seed of an error case, last nibble", ["error_tests", 2, "seed"], flip_hex),
        ("keygen_vectors.json", "error type", ["error_tests", 0, "error", "type"], lambda v: "ContextTooLong"),
        ("keygen_vectors.json", "seed_label", ["valid_tests", 5, "seed_label"], lambda v: v + "x"),
        ("keygen_vectors.json", "hex turned lowercase", ["valid_tests", 3, "seed"], lambda v: v.lower()),
        ("keygen_vectors.json", "tc_id renumbered", ["error_tests", 1, "tc_id"], lambda v: v + 1),
        ("leaf_select_vectors.json", "expected leaf height", ["test_groups", 1, "valid_tests", 1, "expected", 1],
         lambda v: v + 1),
        ("leaf_select_vectors.json", "group sf_structure", ["test_groups", 2, "sf_structure"], lambda v: "0009"),
        ("leaf_select_vectors.json", "state_ctr set to null", ["test_groups", 0, "valid_tests", 0, "state_ctr"],
         lambda v: None),
        ("leaf_select_vectors.json", "largest 32-bit expected index", ["test_groups", 7, "valid_tests", 1, "expected", 0],
         lambda v: v - 1),
        ("sign_verify_vectors.json", "valid signature, last nibble", svg(0, "valid_tests", 0) + ["expected"],
         flip_hex),
        ("sign_verify_vectors.json", "valid msg_index", svg(0, "valid_tests", 1) + ["msg_index"], lambda v: v + 1),
        ("sign_verify_vectors.json", "intermediates wots_c_counter",
         svg(0, "valid_tests", 0) + ["intermediates", "wots_c_counter"], lambda v: v + 1),
        ("sign_verify_vectors.json", "intermediates fors_digest",
         svg(0, "valid_tests", 2) + ["intermediates", "fors_digest"], flip_hex),
        ("sign_verify_vectors.json", "leaf of a valid case", svg(0, "valid_tests", 0) + ["leaf"], lambda v: [0, 254]),
        ("sign_verify_vectors.json", "opt_rand of a hedged case",
         ["test_groups", gidx["B8"], "valid_tests", 4, "opt_rand"], flip_hex),
        ("sign_verify_vectors.json", "msgs pool entry 3 (1000-byte message)", ["msgs", 3], flip_hex),
        ("sign_verify_vectors.json", "ctxs pool entry 2 (255-byte context)", ["ctxs", 2], flip_hex),
        ("sign_verify_vectors.json", "group seckeys[0]", ["test_groups", 0, "seckeys", 0], flip_hex),
        ("sign_verify_vectors.json", "appended bad seckey", ["test_groups", u8, "seckeys", 3], flip_hex),
        ("sign_verify_vectors.json", "sign error seckey_index", svg(u8, "sign_error_tests", 4) + ["seckey_index"],
         lambda v: v + 1),
        ("sign_verify_vectors.json", "sign error state_ctr", svg(u8, "sign_error_tests", 0) + ["state_ctr"],
         lambda v: None),
        ("sign_verify_vectors.json", "verify fail pubkey_index", svg(u255, "verify_fail_tests", 8) + ["pubkey_index"],
         lambda v: 0),
        ("sign_verify_vectors.json", "verify fail signature", svg(u255, "verify_fail_tests", 0) + ["signature"],
         flip_hex),
        ("sign_verify_vectors.json", "verify fail comment", svg(u255, "verify_fail_tests", 0) + ["comment"],
         lambda v: v + "!"),
        ("sign_verify_vectors.json", "synthetic pubkey", ["test_groups", syn, "pubkeys", 2], flip_hex),
        ("sign_verify_vectors.json", "synthetic case moved to verify_fail_tests",
         lambda d: d["test_groups"][syn]["verify_fail_tests"].insert(
             0, d["test_groups"][syn]["verify_pass_tests"].pop()), None),
        ("sign_verify_vectors.json", "one verify fail case dropped",
         lambda d: d["test_groups"][u255]["verify_fail_tests"].pop(), None),
        ("sign_verify_vectors.json", "one valid case dropped and tc_ids renumbered", drop_and_renumber, None),
        ("primitives_vectors.json", "F expected, last nibble", ["test_groups", 1, "valid_tests", 0, "expected"],
         flip_hex),
        ("primitives_vectors.json", "H_grind counter", ["test_groups", 3, "valid_tests", 0, "counter"],
         lambda v: v + 1),
        ("primitives_vectors.json", "wots_tw expected index", ["test_groups", 0, "valid_tests", 1, "expected", 34],
         lambda v: v ^ 1),
        ("primitives_vectors.json", "original comment of the worked example",
         ["test_groups", 0, "valid_tests", 0, "comment"], lambda v: v.upper()),
        ("primitives_vectors.json", "group renamed", ["test_groups", 6, "tg_id"], lambda v: "H_msg_sl"),
        ("large/keygen_vectors.json", "pubkey of the depth-20 key, last nibble", ["valid_tests", 1, "expected", 1],
         flip_hex),
        ("large/sign_verify_vectors.json", "depth-20 valid signature, last nibble",
         ["test_groups", 1, "valid_tests", 2, "expected"], flip_hex),
        ("large/sign_verify_vectors.json", "depth-16 verify fail signature",
         ["test_groups", 0, "verify_fail_tests", 0, "signature"], flip_hex),
        ("large/sign_verify_vectors.json", "large state_ctr", ["test_groups", 1, "valid_tests", 1, "state_ctr"],
         lambda v: v + 1),
    ]
    return m


def mutation_test(vectors_json, vectors_dir):
    me = os.path.abspath(__file__)
    new = {}
    for name in ALL_FILES:
        with open(os.path.join(vectors_dir, *name.split("/")), "rb") as f:
            new[name] = json.loads(f.read())

    def run_copy(tmp):
        r = subprocess.run([sys.executable, "-I", me, vectors_json, tmp],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return r.returncode, r.stdout

    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, "large"))
        for name in ALL_FILES:
            shutil.copy(os.path.join(vectors_dir, *name.split("/")), os.path.join(tmp, *name.split("/")))
        code, out = run_copy(tmp)
        print("baseline (untouched copy): exit %d %s" % (code, "OK" if code == 0 else "UNEXPECTED"))
        if code != 0:
            print(out)
            return 1
        per_file = {}
        for fname, desc, path, fn in mutations(new):
            data = copy.deepcopy(new[fname])
            if callable(path):
                path(data)
            else:
                before = copy.deepcopy(data)
                set_path(data, path, fn)
                if data == before:
                    print("  mutation did not change anything: %s" % desc)
                    bad += 1
                    continue
            with open(os.path.join(tmp, *fname.split("/")), "w") as f:
                f.write(json.dumps(data, indent=4))
            code, out = run_copy(tmp)
            shutil.copy(os.path.join(vectors_dir, *fname.split("/")), os.path.join(tmp, *fname.split("/")))
            reason = next((ln.strip() for ln in out.splitlines()
                           if ln.startswith("  ") or ln.startswith("FAIL layout")), "")
            caught = code != 0
            bad += not caught
            per_file.setdefault(fname, [0, 0])
            per_file[fname][0] += caught
            per_file[fname][1] += 1
            print("%-26s %-44s exit %d %s" % (fname, desc, code, "DETECTED" if caught else "MISSED"))
            if reason:
                print("    %s" % reason[:150])
        # one corruption on the other side: a copy of vectors.json itself
        with open(vectors_json, "rb") as f:
            orig = json.loads(f.read())
        orig["verify"][50]["signature"] = flip_hex(orig["verify"][50]["signature"])
        bad_input = os.path.join(tmp, "vectors-corrupted.json")
        with open(bad_input, "w") as f:
            f.write(json.dumps(orig))
        r = subprocess.run([sys.executable, "-I", me, bad_input, vectors_dir],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        caught = r.returncode != 0
        bad += not caught
        print("%-26s %-44s exit %d %s" % ("(input) vectors.json", "signature of verify[50], last nibble",
                                           r.returncode, "DETECTED" if caught else "MISSED"))
        for fname in ALL_FILES:
            c, n = per_file.get(fname, [0, 0])
            print("%-26s %d/%d mutations detected" % (fname, c, n))
    print("MUTATION TEST %s" % ("OK" if bad == 0 else "FAIL (%d missed)" % bad))
    return 0 if bad == 0 else 1


def main(argv):
    args = argv[1:]
    mode = run
    if args and args[0] == "--mutation-test":
        mode = mutation_test
        args = args[1:]
    elif args and args[0] == "--subset":
        def mode(a, b):
            return run(a, b, subset=True)
        args = args[1:]
    if len(args) not in (1, 2):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    vectors_dir = args[1] if len(args) == 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")
    return mode(args[0], vectors_dir)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
