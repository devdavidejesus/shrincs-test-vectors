#!/usr/bin/env python3
"""Check that version 3 changes the cases of version 2 only where BIP-363 changed them,
and that versions 3.3 and 3.4 only append cases to the version before them.

Usage:  python3 -I tools/version_diff.py OLD_VECTORS_JSON NEW_VECTORS_JSON
        python3 -I tools/version_diff.py --appended OLD_VECTORS_JSON NEW_VECTORS_JSON

In the first form, OLD is impl/vectors.json of version 2 (git show
df802df:impl/vectors.json), NEW the one of version 3 (git show
bc36456:impl/vectors.json). On 2026-12-15 BIP-363 cut FXMSS_INDEX_BITS and
BXMSS_MAX_DEPTH from 64 to 32 (SHRINCS/shrincs-bip#167). The checks:

  * keygen and primitives: every version 2 case is unchanged;
  * sign: a case changes if and only if its leaf is deeper than 32, and then
    only by its leaf index field, written in 4 bytes instead of
    ceildiv(min(depth, 64), 8); the cases added are exactly ADDED_SIGN_V3;
  * verify:
    - verify-ok-<id> changes exactly as its signing case;
    - a verify-bad-v2-<base>-... case with a non-empty signature changes if
      and only if <base> has a leaf deeper than 32, and then only by the same
      re-encoding of its signature;
    - the six synthetic positive cases change as listed below;
    - every other case is unchanged;
  * removed: the leaf selections on BXMSS depth 63 and 64 (no longer valid
    structures) and verify-bad-synthetic-index-range-d63 (index 2**63 can no
    longer be written); every added case is listed or belongs to version 3;
  * the version 2 cases keep their order.

In the second form, OLD and NEW are impl/vectors.json of versions 3 and 3.3, or of
versions 3.3 (git show 2430ef3:impl/vectors.json) and 3.4. Every section of OLD must
be the beginning of the same section of NEW, byte for byte once parsed (every case
unchanged and in its place: the cases are compared as json.dumps writes them, so a
JSON type or the order of the keys of a case counts too), the cases after it must be
exactly those listed in APPENDED by id, and meta must be unchanged except its version (the
integer 3, then the strings "3.3" and "3.4") and the isolating cases that the added
cases bring, also listed there, each at the end of its list.

Exit status 0 if every check passes, 1 otherwise, 2 on a usage error.
"""
import json
import sys

DEEP = 32                       # leaves deeper than this changed their index width

REMOVED_LEAF_SELECT = {("013f", 2**63 - 1), ("013f", 2**63), ("0140", 0), ("0140", 2**64 - 1),
                       ("0140", 2**63), ("013f", 2**62)}
ADDED_LEAF_SELECT_V2 = [("011f", 2**31 - 1), ("011f", 2**31), ("0120", 0), ("0120", 2**32 - 1),
                        ("0120", 2**32), ("011f", 2**30)]
ADDED_SIGN_V3 = ["sign-U255-ctr30", "sign-U255-ctr31", "sign-U255-ctr32",
                 "sign-U33-ctr32", "sign-U33-ctr33", "sign-U33-ctr34"]
REMOVED_VERIFY = {"verify-bad-synthetic-index-range-d63"}
ADDED_VERIFY_V2 = ["verify-bad-synthetic-index-range-d31"]
# (version of OLD, of NEW): the cases appended to each section, in order, and the ones of them
# listed in meta.v2_isolation.isolating_cases, by stage
ADDED_V3_3 = {
    "keygen": [], "leaf_select": [], "primitives": [],
    "sign": ["sign-U255-ctr16", "sign-U255-ctr23", "sign-U255-ctr24", "sign-U3-ctr1-optrand",
             "sign-B5-ctr4294967313", "sign-U3-ctr18446744073709551615"],
    "verify": ["verify-ok-U255-ctr16", "verify-ok-U255-ctr23", "verify-ok-U255-ctr24", "verify-ok-U3-ctr1-optrand",
               "verify-ok-B5-ctr4294967313", "verify-ok-U3-ctr18446744073709551615",
               "verify-ok-v3.3-B3-ctr5-next-counter"],
}
ADDED_V3_4 = {
    "keygen": [], "leaf_select": [], "primitives": [], "sign": [],
    "verify": ["verify-ok-v3.4-sf-root-zeros-stateless", "verify-ok-v3.4-sl-root-zeros-stateful",
               "verify-bad-v3.4-sf-root-first-bit", "verify-bad-v3.4-sl-root-first-bit",
               "verify-bad-v3.4-sf-root-last-bit", "verify-bad-v3.4-sl-root-last-bit",
               "verify-bad-v3.4-sf-root-zero-byte", "verify-bad-v3.4-sl-root-zero-byte",
               "verify-bad-v3.4-sf-root-xor-halves", "verify-bad-v3.4-sl-root-xor-halves",
               "verify-bad-v3.4-sf-root-in-sl-root", "verify-bad-v3.4-sl-root-in-sf-root",
               "verify-bad-v3.4-zeros-wots-c-sum", "verify-bad-v3.4-zeros-index-range",
               "verify-bad-v3.4-zeros-length", "verify-bad-v3.4-zeros-stateless-length",
               "verify-bad-v3.4-indicator-255-depth-0"],
}
ISOLATING_V3_4 = {
    stage: ["verify-bad-v3.4-%s-%s" % (stage, x) for x in ("first-bit", "last-bit", "zero-byte", "xor-halves")]
           + ["verify-bad-v3.4-%s-in-%s" % (stage, other)]
    for stage, other in (("sf-root", "sl-root"), ("sl-root", "sf-root"))
}
APPENDED = {("3", '"3.3"'): (ADDED_V3_3, {}), ('"3.3"', '"3.4"'): (ADDED_V3_4, ISOLATING_V3_4)}
SECTIONS = ["keygen", "leaf_select", "sign", "verify", "primitives"]
# synthetic positives: [leaf_index, leaf_height] in version 2 -> version 3
SYNTHETIC = {0: ((2**32, 222), (2**32 - 1, 222)), 1: ((2**64 - 1, 191), (2**32 - 1, 191)),
             2: ((2**63 + 1, 185), (2**31 + 1, 185)), 3: ((2**64 - 1, 0), (2**32 - 1, 0)),
             4: ((0, 0), (0, 0)), 5: ((5, 252), (5, 252))}


def width(depth, bits):
    return (min(depth, bits) + 7) // 8


def position(sig_hex, bits):
    sig = bytes.fromhex(sig_hex)
    depth = 255 - sig[0]
    w = width(depth, bits)
    return int.from_bytes(sig[17:17 + w], "big"), sig[0]


def reencode(sig_hex, depth):
    """The version 2 signature with its leaf index written in the version 3 width."""
    sig = bytes.fromhex(sig_hex)
    w2, w3 = width(depth, 64), width(depth, 32)
    li = int.from_bytes(sig[17:17 + w2], "big")
    assert li < 2**32
    return (sig[:17] + li.to_bytes(w3, "big") + sig[17 + w2:]).hex()


def canon(x):
    """x as JSON text: unlike ==, it tells true from 1, 5 from 5.0 and one order of keys from another."""
    return json.dumps(x)


def appended(old, new):
    """The second form: NEW appends the cases of APPENDED to OLD and changes nothing else."""
    problems = []

    def need(cond, msg):
        if not cond:
            problems.append(msg)

    pair = (canon(old["meta"].get("version")), canon(new["meta"].get("version")))
    need(pair in APPENDED, "versions %s and %s are not one of the pairs %s"
         % (pair + (", ".join("%s and %s" % p for p in APPENDED),)))
    # an unknown pair is reported; the rest is compared with the pair of the version of NEW
    known = pair if pair in APPENDED else next((p for p in APPENDED if p[1] == pair[1]), next(iter(APPENDED)))
    listed, isolating = APPENDED[known]
    names = tuple(v.strip('"') for v in known)
    expected = json.loads(json.dumps({k: v for k, v in old["meta"].items() if k != "version"}))
    for stage, ids in isolating.items():
        expected["v2_isolation"]["isolating_cases"][stage] += ids
    need(canon(expected) == canon({k: v for k, v in new["meta"].items() if k != "version"}),
         "meta: changed beyond its version and the isolating cases listed")
    need(sorted(old) == sorted(new) == sorted(SECTIONS + ["meta"]), "sections: %r, %r" % (sorted(old), sorted(new)))
    for sec in SECTIONS:
        o, n = old.get(sec, []), new.get(sec, [])
        need(canon(n[:len(o)]) == canon(o), "%s: a version %s case changed or moved" % (sec, names[0]))
        added = [c.get("id", c.get("fn")) for c in n[len(o):]]
        need(added == listed[sec], "%s: additions %r, expected %r" % (sec, added, listed[sec]))
        print("  %-11s %3d version %s cases unchanged and in place, %d added"
              % (sec, min(len(o), len(n)), names[0], len(n) - len(o)))
    for p in problems:
        print("PROBLEM:", p)
    print("version diff %s -> %s: %s" % (names + ("only appended, as specified" if not problems
                                                  else "%d problem(s)" % len(problems),)))
    return 0 if not problems else 1


def main(argv):
    if len(argv) == 4 and argv[1] == "--appended":
        old, new = (json.load(open(p)) for p in argv[2:])
        return appended(old, new)
    if len(argv) != 3 or argv[1].startswith("-"):
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    old, new = (json.load(open(p)) for p in argv[1:])
    problems = []

    def need(cond, msg):
        if not cond:
            problems.append(msg)

    need(old["meta"]["version"] == 2 and new["meta"]["version"] == 3, "versions are not 2 and 3")

    # keygen and primitives
    for sec in ("keygen", "primitives"):
        need(new[sec][:len(old[sec])] == old[sec], "%s: a version 2 case changed or moved" % sec)
    added_kg = [c["id"] for c in new["keygen"][len(old["keygen"]):]]
    need(added_kg == ["keygen-U33", "keygen-err-B33"], "keygen: unexpected additions %r" % added_kg)
    need(len(new["primitives"]) == len(old["primitives"]), "primitives: cases added")

    # leaf_select: the removed cases are replaced in place, in order
    lk = lambda c: (c["sf_structure"], c["state_ctr"])
    o_ls, n_ls = [lk(c) for c in old["leaf_select"]], [lk(c) for c in new["leaf_select"]]
    need(set(o_ls) >= REMOVED_LEAF_SELECT, "leaf_select: a removed case was not in version 2")
    repl = iter(ADDED_LEAF_SELECT_V2)
    expect_v2_part = [next(repl) if k in REMOVED_LEAF_SELECT else k for k in o_ls]
    need(n_ls[:len(o_ls)] == expect_v2_part, "leaf_select: version 2 part not replaced in place as listed")
    olsd = {lk(c): c for c in old["leaf_select"]}
    for c in new["leaf_select"][:len(o_ls)]:
        if lk(c) in olsd:
            need(c == olsd[lk(c)], "leaf_select: case changed %r" % (lk(c),))
    need(all(s[:2] in ("00", "01") for s, _ in n_ls[len(o_ls):]), "leaf_select: odd version 3 case")

    # sign
    old_sign = {c["id"]: c for c in old["sign"]}
    new_ids = [c["id"] for c in new["sign"]]
    need(new_ids[:len(old["sign"])] == [c["id"] for c in old["sign"]], "sign: version 2 order changed")
    deep_bases = set()
    n_sign_changed = 0
    for c in new["sign"][:len(old["sign"])]:
        o = old_sign.get(c["id"])
        if o is None:
            continue          # reported above (order)
        leaf = o.get("leaf")
        deep = leaf is not None and 255 - leaf[1] > DEEP
        if deep:
            deep_bases.add(c["id"])
            depth = 255 - leaf[1]
            exp = dict(o, signature=reencode(o["signature"], depth),
                       signature_len=o["signature_len"] - width(depth, 64) + width(depth, 32))
            need(c == exp, "sign: %s is not version 2 with its index re-encoded" % c["id"])
            n_sign_changed += c != o
        else:
            need(c == o, "sign: %s changed although its leaf is not deeper than %d" % (c["id"], DEEP))
    need(n_sign_changed == len(deep_bases), "sign: a deep case did not change")
    added_sign = new_ids[len(old["sign"]):]
    need(added_sign == ADDED_SIGN_V3, "sign: unexpected additions %r" % added_sign)

    # verify
    old_v = {c["id"]: c for c in old["verify"]}
    new_v = {c["id"]: c for c in new["verify"]}
    need(set(old_v) - set(new_v) == REMOVED_VERIFY, "verify: removed %r" % sorted(set(old_v) - set(new_v)))
    order_old = [i for i in (c["id"] for c in old["verify"]) if i not in REMOVED_VERIFY]
    order_new = [c["id"] for c in new["verify"] if c["id"] in old_v]
    need(order_old == order_new, "verify: version 2 order changed")
    new_sign = {c["id"]: c for c in new["sign"]}
    counts = {"unchanged": 0, "ok": 0, "derived": 0, "synthetic": 0}
    for vid, o in old_v.items():
        if vid in REMOVED_VERIFY:
            continue
        c = new_v.get(vid)
        if c is None:
            continue          # reported above as removed
        sid = "sign-" + vid[len("verify-ok-"):] if vid.startswith("verify-ok-") else None
        if sid in deep_bases:
            need(c == dict(o, signature=new_sign[sid]["signature"]), "verify: %s" % vid)
            counts["ok"] += 1
        elif vid.startswith("verify-ok-synthetic-"):
            i = int(vid.rsplit("-", 1)[1])
            (p2, p3) = SYNTHETIC[i]
            need(position(o["signature"], 64) == p2 and position(c["signature"], 32) == p3,
                 "verify: %s positions" % vid)
            need(c["message"] == o["message"] and c["ctx"] == o["ctx"] and c["expected"] is True,
                 "verify: %s fields" % vid)
            if p2 == p3:
                need(c == dict(o, signature=reencode(o["signature"], 255 - p3[1])), "verify: %s" % vid)
            counts["synthetic"] += c != o
        else:
            base = next((b for b in deep_bases if vid.startswith("verify-bad-v2-" + b[len("sign-"):] + "-")), None)
            if base is not None and o["signature"]:
                depth = 255 - old_sign[base]["leaf"][1]
                need(c == dict(o, signature=reencode(o["signature"], depth)),
                     "verify: %s is not version 2 with the index of its base re-encoded" % vid)
                counts["derived"] += 1
            elif c != o:
                need(False, "verify: %s changed and comes from no deep signature" % vid)
            else:
                counts["unchanged"] += 1
    added = [c["id"] for c in new["verify"] if c["id"] not in old_v]
    v2_added = [i for i in added if not (i.startswith("verify-bad-v3-") or
                                         ("sign-" + i[len("verify-ok-"):]) in new_sign
                                         and "sign-" + i[len("verify-ok-"):] not in old_sign)]
    need(v2_added == ADDED_VERIFY_V2, "verify: unexpected additions %r" % v2_added)

    print("version 2 -> 3")
    print("  sign: %d cases re-encoded (leaf deeper than %d), %d unchanged, %d added"
          % (n_sign_changed, DEEP, len(old["sign"]) - n_sign_changed, len(new["sign"]) - len(old["sign"])))
    print("  verify: %d unchanged, %d verify-ok re-encoded, %d derived from deep signatures, "
          "%d synthetic changed, removed %s, %d added"
          % (counts["unchanged"], counts["ok"], counts["derived"], counts["synthetic"],
             ", ".join(sorted(REMOVED_VERIFY)), len(added)))
    print("  leaf_select: %d replaced in place, %d added; keygen: 2 added; primitives unchanged"
          % (len(REMOVED_LEAF_SELECT), len(n_ls) - len(o_ls)))
    for p in problems:
        print("PROBLEM:", p)
    print("version diff: %s" % ("as specified" if not problems else "%d problem(s)" % len(problems)))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
