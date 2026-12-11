#!/usr/bin/env python3
"""Mutation testing of a SHRINCS implementation against the test vectors.

Usage:
    python3 -I tools/mutate.py list   IMPL.py
    python3 -I tools/mutate.py show   IMPL.py ID [ID ...]
    python3 -I tools/mutate.py run    IMPL.py VECTORS_DIR OUT.json [--jobs N] [--timeout S] [--ids A-B,C,...]
                                      [--no-import-check] [--runner RUNNER.py]
    python3 -I tools/mutate.py report OUT.json NOTES.json REPORT.md

Mutants are made from the syntax tree of IMPL.py (module `ast`), one change
per mutant, by these operators:

    AOR  arithmetic/bitwise operator replaced (+ -, * //, % //, ** *, << >>, & |, ^ |)
    ROR  comparison replaced: the boundary (< <=, > >=) and the negation
         (< >=, == !=, is / is not, in / not in)
    CRP  integer constant c replaced by c+1 and by c-1; True/False swapped
    SLC  slice changed: lower or upper bound removed, x[:b] -> x[b:], x[a:] -> x[:a]
    CDL  call removed: a call statement replaced by `pass`, a call replaced by
         its first argument
    CND  condition removed: `if`/`while`/conditional-expression test replaced by
         True and by False, one operand of and/or dropped, `not x` -> `x`
    ARG  two adjacent positional arguments of a call swapped
    MAN  targeted mutants (MANUAL below): one verification check removed at a
         time, in the lenient form a real implementation could have, while
         signing stays unchanged

Not mutated (and counted apart): docstrings, `assert` statements (internal
sanity checks: a mutated assert can only raise), the SHA-256 compression
accounting (STATS, _nblocks, reset_stats: not part of any result), and the
helpers that no SHRINCS function calls (they serve the vector generator only):
see EXCLUDED_FUNCTIONS.

`run` writes each mutant to a temporary file and runs
`tests.py MUTANT VECTORS_DIR --fail-fast -q` on it in a subprocess, N at a
time, with a timeout and a 3 GiB address-space limit (RLIMIT_AS; where the
system does not enforce it, as is usual on macOS, the limit is silently
skipped and only the timeout applies). Exit status 1 means the
vectors killed the mutant, 0 that it survived, 3 that it failed to load (for
example a failing import-time check of a derived constant); a timeout is
recorded as such. The source of each mutant is regenerated from the tree, so
the run starts with the unmutated tree regenerated the same way, which must
pass.

--no-import-check neutralizes the import-time self-check of the derived
constants (the comparison with the transcribed table and the two module-level
asserts after it) in every mutant and in the baseline, so a mutant that would
otherwise fail to load is judged by the vectors alone. --runner replaces
tests.py by another script with the same command line and exit statuses.
"""

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.join(os.path.dirname(HERE), "tests.py")

EXCLUDED_FUNCTIONS = {
    # accounting only
    "reset_stats", "_nblocks",
    # helpers used by the vector generator, not by any SHRINCS algorithm
    "wots_tw_message_to_indexes_digits", "checksum_indexes_from_message_indexes",
    "fxmss_node_generic", "synthetic_stateful", "shrincs_seckey_matches_seed",
    # error-object conveniences
    "__repr__",
}

AOR = {ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.FloorDiv, ast.FloorDiv: ast.Mult,
       ast.Mod: ast.FloorDiv, ast.Pow: ast.Mult, ast.LShift: ast.RShift, ast.RShift: ast.LShift,
       ast.BitAnd: ast.BitOr, ast.BitOr: ast.BitAnd, ast.BitXor: ast.BitOr}
ROR_BOUNDARY = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt}
ROR_NEGATE = {ast.Lt: ast.GtE, ast.LtE: ast.Gt, ast.Gt: ast.LtE, ast.GtE: ast.Lt, ast.Eq: ast.NotEq,
              ast.NotEq: ast.Eq, ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.In: ast.NotIn, ast.NotIn: ast.In}
SYM = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.FloorDiv: "//", ast.Mod: "%", ast.Pow: "**",
       ast.LShift: "<<", ast.RShift: ">>", ast.BitAnd: "&", ast.BitOr: "|", ast.BitXor: "^",
       ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=", ast.Eq: "==", ast.NotEq: "!=",
       ast.Is: "is", ast.IsNot: "is not", ast.In: "in", ast.NotIn: "not in"}


# Targeted mutants: (description, function, old text, new text). The old text
# must occur exactly once inside the function.
MANUAL = [
    ("verify: WOTS+C constant-sum check removed (signing unchanged)", "wots_c_pubkey_from_sig",
     "idx = wots_c_map_digest(hs, digest, nh, ni, from_bytes(sig[:2]))\n    if idx is None:\n        return None",
     "idx = base_2b(hs.H_grind(adrs(nh, ni, SF_WOTS_C_GRIND), digest, from_bytes(sig[:2])), "
     "WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT)"),
    ("verify: context length check removed, length byte = len(ctx) mod 256 (both paths)", "shrincs_verify",
     "if len(ctx) > 255 or len(pk) != 48", "if len(pk) != 48"),
    ("verify: public key length check removed (keys of 48 bytes or more accepted)", "shrincs_verify",
     "len(pk) != 48", "len(pk) < 48"),
    ("verify: stateless length check removed, signature read up to SPHX_SIGNATURE_SIZE", "slh_dsa_verify",
     "if len(sig) != SPHX_SIGNATURE_SIZE:", "sig = sig[:SPHX_SIGNATURE_SIZE]\n    if len(sig) != SPHX_SIGNATURE_SIZE:"),
    ("verify: leaf index range check removed", "shrincs_verify",
     "if leaf_depth < FXMSS_INDEX_BITS and leaf_index >= (1 << leaf_depth):", "if False:"),
    ("verify: exact FXMSS length check removed, FXMSS part read up to its expected length", "shrincs_verify",
     "fsig = signature[17 + width:]", "fsig = signature[17 + width:][:2 + WOTS_C_CHAINS_SIZE + 16 * leaf_depth]"),
    ("verify: stateful length bounds check removed", "shrincs_verify",
     "if not (SHRINCS_SF_SIGNATURE_SIZE_MIN <= len(signature) <= SHRINCS_SF_SIGNATURE_SIZE_MAX):", "if False:"),
    ("verify: final comparison with sf_root removed", "shrincs_verify",
     "return root is not None and root == sf_root", "return root is not None"),
    ("verify: final comparison with sl_root removed", "hypertree_verify",
     "return message == sl_root", "return True"),
    ("verify: empty signature check removed", "shrincs_verify",
     " or len(signature) == 0:", ":"),
]
# The context mutant also needs the length byte taken modulo 256 where the
# verifier builds its messages (the prefix function asserts len(ctx) <= 255).
MANUAL_EXTRA = {
    1: [("shrincs_verify", "bound = _ctx_prefix(ctx) + sl_root + message",
         "bound = b'\\x00' + bytes([len(ctx) & 255]) + ctx + sl_root + message"),
        ("slh_dsa_verify", "m2 = _ctx_prefix(ctx) + message",
         "m2 = b'\\x00' + bytes([len(ctx) & 255]) + ctx + message")],
}


def _func_span(src, name):
    a = src.index("\ndef %s(" % name) + 1
    b = src.find("\ndef ", a + 1)
    return a, (len(src) if b < 0 else b)


def _replace_in(src, func, old, new):
    a, b = _func_span(src, func)
    body = src[a:b]
    if body.count(old) != 1:
        raise ValueError("manual mutant: %r occurs %d times in %s" % (old, body.count(old), func))
    return src[:a] + body.replace(old, new) + src[b:]


def build_manual(src, k):
    desc, func, old, new = MANUAL[k]
    out = _replace_in(src, func, old, new)
    for f2, o2, n2 in MANUAL_EXTRA.get(k, []):
        out = _replace_in(out, f2, o2, n2)
    return out


# --------------------------------------------------------------------------
# Site enumeration
# --------------------------------------------------------------------------

def _is_docstring(node, parent):
    return (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str))


def _is_stats(node):
    """Statements that only update the compression counters."""
    if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Subscript):
        return isinstance(node.target.value, ast.Name) and node.target.value.id == "STATS"
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        return isinstance(node.targets[0], ast.Name) and node.targets[0].id == "STATS"
    return False


def walk_sites(tree):
    """Yield (node, function name, parent field info) in a fixed source order,
    skipping excluded regions. Returns the number of skipped statements too."""
    out = []
    skipped = {"assert": 0, "stats": 0, "docstring": 0, "excluded function": 0}

    def visit(node, func):
        for field, value in ast.iter_fields(node):
            items = value if isinstance(value, list) else [value]
            for child in items:
                if not isinstance(child, ast.AST):
                    continue
                if isinstance(child, ast.Assert):
                    skipped["assert"] += 1
                    continue
                if _is_stats(child):
                    skipped["stats"] += 1
                    continue
                if _is_docstring(child, node):
                    skipped["docstring"] += 1
                    continue
                f = func
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if child.name in EXCLUDED_FUNCTIONS:
                        skipped["excluded function"] += 1
                        continue
                    f = child.name
                out.append((child, f, node, field))
                visit(child, f)

    visit(tree, "<module>")
    return out, skipped


def mutations_for(node, parent, field):
    """List of (operator, description, apply) for one node; apply(node) mutates
    the node in place, or returns a replacement node."""
    res = []
    if isinstance(node, ast.BinOp) and type(node.op) in AOR:
        new = AOR[type(node.op)]
        res.append(("AOR", "%s -> %s" % (SYM[type(node.op)], SYM[new]), lambda n, new=new: setattr(n, "op", new())))
    if isinstance(node, ast.AugAssign) and type(node.op) in AOR:
        new = AOR[type(node.op)]
        res.append(("AOR", "%s= -> %s=" % (SYM[type(node.op)], SYM[new]), lambda n, new=new: setattr(n, "op", new())))
    if isinstance(node, ast.Compare):
        for k, op in enumerate(node.ops):
            for table, kind in ((ROR_BOUNDARY, "boundary"), (ROR_NEGATE, "negation")):
                if type(op) in table:
                    new = table[type(op)]

                    def ap(n, k=k, new=new):
                        n.ops[k] = new()
                    res.append(("ROR", "%s -> %s (%s)" % (SYM[type(op)], SYM[new], kind), ap))
    if isinstance(node, ast.Constant) and type(node.value) is int:
        for d in (1, -1):
            res.append(("CRP", "%d -> %d" % (node.value, node.value + d),
                        lambda n, d=d: setattr(n, "value", n.value + d)))
    if isinstance(node, ast.Constant) and type(node.value) is bool:
        res.append(("CRP", "%s -> %s" % (node.value, not node.value), lambda n: setattr(n, "value", not n.value)))
    if isinstance(node, ast.Slice) and node.step is None:
        lo, hi = node.lower, node.upper
        if lo is not None:
            res.append(("SLC", "lower bound removed", lambda n: setattr(n, "lower", None)))
        if hi is not None:
            res.append(("SLC", "upper bound removed", lambda n: setattr(n, "upper", None)))
        if lo is None and hi is not None:
            res.append(("SLC", "x[:b] -> x[b:]", lambda n: (setattr(n, "lower", n.upper), setattr(n, "upper", None))))
        if hi is None and lo is not None:
            res.append(("SLC", "x[a:] -> x[:a]", lambda n: (setattr(n, "upper", n.lower), setattr(n, "lower", None))))
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
        res.append(("CDL", "call statement removed", lambda n: ast.Pass()))
    if isinstance(node, ast.Call) and node.args and not isinstance(node.args[0], ast.Starred) \
            and not (isinstance(parent, ast.Expr)):
        res.append(("CDL", "call replaced by its first argument", lambda n: n.args[0]))
    if isinstance(node, (ast.If, ast.While, ast.IfExp)):
        for val in (True, False):
            res.append(("CND", "condition -> %s" % val,
                        lambda n, val=val: setattr(n, "test", ast.Constant(value=val))))
    if isinstance(node, ast.BoolOp):
        for k in range(len(node.values)):
            def ap(n, k=k):
                vals = n.values[:k] + n.values[k + 1:]
                return vals[0] if len(vals) == 1 else ast.BoolOp(op=n.op, values=vals)
            res.append(("CND", "%s operand %d dropped" % ("and" if isinstance(node.op, ast.And) else "or", k), ap))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        res.append(("CND", "not removed", lambda n: n.operand))
    if isinstance(node, ast.Call):
        pos = node.args
        for k in range(len(pos) - 1):
            if isinstance(pos[k], ast.Starred) or isinstance(pos[k + 1], ast.Starred):
                continue
            if ast.dump(pos[k]) == ast.dump(pos[k + 1]):
                continue

            def ap(n, k=k):
                n.args[k], n.args[k + 1] = n.args[k + 1], n.args[k]
            res.append(("ARG", "arguments %d and %d swapped" % (k, k + 1), ap))
    return res


def enumerate_mutants(src):
    tree = ast.parse(src)
    sites, skipped = walk_sites(tree)
    muts = []
    for si, (node, func, parent, field) in enumerate(sites):
        for mi, (op, desc, _) in enumerate(mutations_for(node, parent, field)):
            seg = ast.get_source_segment(src, node) or ast.unparse(node)
            muts.append({"site": si, "k": mi, "op": op, "desc": desc, "func": func,
                         "line": getattr(node, "lineno", 0), "orig": " ".join(seg.split())[:90]})
    for k, (desc, func, old, new) in enumerate(MANUAL):
        line = src.count("\n", 0, _func_span(src, func)[0] + src[_func_span(src, func)[0]:].index(old)) + 1
        muts.append({"site": None, "k": k, "op": "MAN", "desc": desc, "func": func, "line": line,
                     "orig": " ".join(old.split())[:90]})
    for i, m in enumerate(muts):
        m["id"] = i + 1
    return muts, skipped


def build_mutant(src, m):
    if m["op"] == "MAN":
        desc, func, old, new = MANUAL[m["k"]]
        return build_manual(src, m["k"]), " ".join(new.split())[:90]
    tree = ast.parse(src)
    sites, _ = walk_sites(tree)
    node, func, parent, field = sites[m["site"]]
    op, desc, apply = mutations_for(node, parent, field)[m["k"]]
    assert (op, desc) == (m["op"], m["desc"])
    new = apply(node)
    replacement = node
    if isinstance(new, ast.AST) and new is not node:
        replacement = new
        value = getattr(parent, field)
        if isinstance(value, list):
            value[value.index(node)] = new
        else:
            setattr(parent, field, new)
    ast.fix_missing_locations(tree)
    return ast.unparse(tree), " ".join(ast.unparse(replacement).split())[:90]


# --------------------------------------------------------------------------
# Running
# --------------------------------------------------------------------------

def _limit():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
    except Exception:
        pass


def neutralize_import_check(code):
    lines = code.split("\n")
    out = []
    for ln in lines:
        if ln == "if _mismatch:":
            ln = "if False:"
        elif ln.startswith("assert (DERIVED['WOTS_TW_CHECKSUM_MAX']") or \
                ln.startswith("assert DERIVED['SHRINCS_SF_SIGNATURE_SIZE_MAX']"):
            ln = "pass"
        out.append(ln)
    return "\n".join(out)


RUNNER = [TESTS]


def run_one(path, vectors_dir, timeout):
    t = time.perf_counter()
    try:
        r = subprocess.run([sys.executable, "-I", RUNNER[0], path, vectors_dir, "--fail-fast", "-q"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           timeout=timeout, preexec_fn=_limit)
    except subprocess.TimeoutExpired:
        return "timeout", None, time.perf_counter() - t
    dt = time.perf_counter() - t
    out = r.stdout
    if r.returncode == 0:
        return "survived", None, dt
    if r.returncode == 3:
        line = next((ln for ln in out.splitlines() if ln.startswith("LOAD ERROR")), out.strip()[-200:])
        return "load-error", line[:200], dt
    if r.returncode == 1:
        lab = next((ln.strip()[6:] for ln in out.splitlines() if ln.startswith("  FAIL")), "")
        return "killed", lab[:120], dt
    return "killed", "exit status %d (crash)" % r.returncode, dt


def parse_ids(spec, n):
    if not spec:
        return list(range(1, n + 1))
    out = []
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-")
            out.extend(range(int(a), int(b) + 1))
        else:
            out.append(int(part))
    return out


def cmd_run(impl, vectors_dir, out_path, jobs, timeout, ids, no_check=False):
    fix = neutralize_import_check if no_check else (lambda c: c)
    src = open(impl).read()
    muts, skipped = enumerate_mutants(src)
    chosen = [muts[i - 1] for i in parse_ids(ids, len(muts))]
    results = {}
    if os.path.exists(out_path):
        with open(out_path) as f:
            prev = json.load(f)
        results = {r["id"]: r for r in prev.get("results", [])}
    with tempfile.TemporaryDirectory() as tmp:
        base = os.path.join(tmp, "baseline.py")
        with open(base, "w") as f:
            f.write(fix(ast.unparse(ast.parse(src))))
        status, info, dt = run_one(base, vectors_dir, None)
        print("baseline (unmutated, regenerated source): %s in %.1fs" % (status, dt), flush=True)
        if status != "survived":
            print("the baseline must pass:", info)
            return 1
        if timeout is None:
            timeout = max(3 * dt, dt + 120)
        print("timeout per mutant %.0fs, %d mutants, %d jobs" % (timeout, len(chosen), jobs), flush=True)

        def work(m):
            code, repl = build_mutant(src, m)
            p = os.path.join(tmp, "m%04d.py" % m["id"])
            with open(p, "w") as f:
                f.write(fix(code))
            st, why, d = run_one(p, vectors_dir, timeout)
            os.remove(p)
            return dict(m, repl=repl, status=st, detail=why, seconds=round(d, 2))

        t0 = time.perf_counter()
        done = 0
        with ThreadPoolExecutor(max_workers=jobs) as ex:
            for r in ex.map(work, chosen):
                results[r["id"]] = r
                done += 1
                if r["status"] != "killed" or done % 50 == 0:
                    print("[%4d/%d %6.0fs] #%d %s:%d %s %s | %s -> %s | %s" % (
                        done, len(chosen), time.perf_counter() - t0, r["id"], r["func"], r["line"], r["op"],
                        r["status"], r["orig"][:50], r["repl"][:50], r["detail"] or ""), flush=True)
                if done % 25 == 0:
                    _save(out_path, results, skipped, len(muts), timeout, dt, vectors_dir)
        _save(out_path, results, skipped, len(muts), timeout, dt, vectors_dir)
    counts = {}
    for r in results.values():
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("counts:", counts)
    return 0


def _save(path, results, skipped, total, timeout, base_dt, vectors_dir):
    with open(path, "w") as f:
        json.dump({"total_mutants": total, "skipped_regions": skipped, "timeout": timeout,
                   "baseline_seconds": round(base_dt, 1), "vectors_dir": vectors_dir,
                   "results": [results[k] for k in sorted(results)]}, f, indent=1)


def cmd_list(impl):
    muts, skipped = enumerate_mutants(open(impl).read())
    by_op = {}
    for m in muts:
        by_op[m["op"]] = by_op.get(m["op"], 0) + 1
    print("mutants: %d  by operator: %s" % (len(muts), dict(sorted(by_op.items()))))
    print("not mutated:", skipped)
    return 0


def cmd_show(impl, ids):
    src = open(impl).read()
    muts, _ = enumerate_mutants(src)
    for i in ids:
        m = muts[int(i) - 1]
        _, repl = build_mutant(src, m)
        print("#%d %s line %d %s %s: %s  ->  %s" % (m["id"], m["func"], m["line"], m["op"], m["desc"],
                                                    m["orig"], repl))
    return 0


# --------------------------------------------------------------------------
# Report (Markdown)
# --------------------------------------------------------------------------

def md_escape(s):
    return (s or "").replace("|", "\\|").replace("`", "'")


def cmd_report(out_path, notes_path, report_path):
    """REPORT.md from a results file (as written by `run`, possibly merged from
    several runs) and a notes file: {"header", "intro": [...], "sections":
    [{"title", "body": [...]}], "equivalent": {id: why}, "timeout": {id: [kind, why]}}.
    A result may carry "noimport_status"/"noimport_detail": its outcome with
    --no-import-check."""
    with open(out_path) as f:
        R = json.load(f)
    notes = {}
    if os.path.exists(notes_path):
        with open(notes_path) as f:
            notes = json.load(f)
    eq = notes.get("equivalent", {})
    to = notes.get("timeout", {})
    res = R["results"]

    def final(r):
        st = r["status"]
        if st == "survived":
            return "equivalent" if str(r["id"]) in eq else "survived"
        if st == "timeout":
            return "timeout-equivalent" if to.get(str(r["id"]), [""])[0] == "equivalent" else "timeout-detected"
        return st
    counts, by_op = {}, {}
    for r in res:
        st = final(r)
        counts[st] = counts.get(st, 0) + 1
        by_op.setdefault(r["op"], {}).setdefault(st, 0)
        by_op[r["op"]][st] += 1
    lines = []
    w = lines.append
    w(notes.get("header", "# Mutation testing"))
    w("")
    for para in notes.get("intro", []):
        w(para)
        w("")
    w("## Números")
    w("")
    w("| Resultado | Mutantes |")
    w("|---|---|")
    names = [("killed", "mortos pelos vetores"),
             ("timeout-detected", "timeout, detectado (o mutante trava num caso que espera erro)"),
             ("timeout-equivalent", "timeout, equivalente (mesma saída, só mais lento)"),
             ("load-error", "erro de carga (não importa; reavaliados abaixo)"),
             ("equivalent", "sobreviventes equivalentes"),
             ("survived", "sobreviventes não equivalentes (lacunas abertas)")]
    for k, label in names:
        w("| %s | %d |" % (label, counts.get(k, 0)))
    w("| **total** | **%d** |" % len(res))
    w("")
    ni = [r for r in res if r["status"] == "load-error"]
    nic = {}
    for r in ni:
        k = r.get("noimport_status", "não reavaliado")
        if k == "survived":
            k = "equivalent" if str(r["id"]) in eq else "survived"
        nic[k] = nic.get(k, 0) + 1
    if ni:
        w("Os %d erros de carga foram executados de novo com a autoverificação das constantes neutralizada"
          " (`--no-import-check`), para julgar o defeito só pelos vetores: %s." % (
              len(ni), ", ".join("%s %d" % ({"killed": "mortos", "load-error": "ainda não carregam",
                                             "equivalent": "equivalentes", "survived": "SOBREVIVENTES",
                                             "timeout": "timeout"}.get(k, k), v) for k, v in sorted(nic.items()))))
        w("")
    w("Regiões não mutadas (nós/instruções pulados): %s." % ", ".join(
        "%s %d" % (k, v) for k, v in R["skipped_regions"].items()))
    w("")
    w("| Operador | mortos | timeout detectado | timeout equivalente | erro de carga | equivalentes | lacunas |")
    w("|---|---|---|---|---|---|---|")
    for op in sorted(by_op):
        d = by_op[op]
        w("| %s | %d | %d | %d | %d | %d | %d |" % (op, d.get("killed", 0), d.get("timeout-detected", 0),
                                                    d.get("timeout-equivalent", 0), d.get("load-error", 0),
                                                    d.get("equivalent", 0), d.get("survived", 0)))
    w("")
    for sec in notes.get("sections", []):
        w("## " + sec["title"])
        w("")
        for para in sec["body"]:
            w(para)
            w("")
    w("## Sobreviventes equivalentes")
    w("")
    w("| # | Função:linha | Operador | Mudança | Por que é equivalente |")
    w("|---|---|---|---|---|")
    for r in res:
        if str(r["id"]) in eq and (r["status"] == "survived" or r.get("noimport_status") == "survived"):
            w("| %d | `%s`:%d | %s | `%s` -> `%s` | %s |" % (r["id"], r["func"], r["line"], r["op"],
                                                           md_escape(r["orig"]), md_escape(r["repl"]),
                                                           md_escape(eq[str(r["id"])])))
    w("")
    if to:
        w("## Timeouts")
        w("")
        w("| # | Função:linha | Mudança | Classificação | Motivo |")
        w("|---|---|---|---|---|")
        for r in res:
            if r["status"] == "timeout":
                kind, why = to.get(str(r["id"]), ["?", ""])
                w("| %d | `%s`:%d | `%s` -> `%s` | %s | %s |" % (r["id"], r["func"], r["line"], md_escape(r["orig"]),
                                                              md_escape(r["repl"]), kind, md_escape(why)))
        w("")
    w("## Tabela completa")
    w("")
    w("| # | Função:linha | Operador | Mudança | Resultado | Detalhe | s |")
    w("|---|---|---|---|---|---|---|")
    label = {"killed": "morto", "survived": "SOBREVIVENTE", "equivalent": "equivalente", "load-error": "erro de carga",
             "timeout-detected": "timeout (detectado)", "timeout-equivalent": "timeout (equivalente)"}
    for r in res:
        st = label[final(r)]
        det = r.get("detail") or ""
        if r["status"] == "load-error" and "noimport_status" in r:
            nst = r["noimport_status"]
            if nst == "survived":
                nst = "equivalente" if str(r["id"]) in eq else "SOBREVIVENTE"
            st += "; sem a autoverificação: " + {"killed": "morto"}.get(nst, nst)
            det = (r.get("noimport_detail") or "") if nst == "morto" or r["noimport_status"] == "killed" else det[:80]
        w("| %d | `%s`:%d | %s %s | `%s` -> `%s` | %s | %s | %.1f |" % (
            r["id"], r["func"], r["line"], r["op"], md_escape(r["desc"]), md_escape(r["orig"]),
            md_escape(r["repl"]), st, md_escape(det[:120]), r["seconds"]))
    w("")
    with open(report_path, "w") as f:
        f.write("\n".join(lines))
    print("wrote", report_path, counts, "load errors re-run:", nic)
    return 0


def main(argv):
    if len(argv) < 3:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    cmd = argv[1]
    if cmd == "list":
        return cmd_list(argv[2])
    if cmd == "show":
        return cmd_show(argv[2], argv[3:])
    if cmd == "report":
        return cmd_report(argv[2], argv[3], argv[4])
    if cmd == "run":
        impl, vdir, out = argv[2], argv[3], argv[4]
        rest = argv[5:]
        jobs, timeout, ids, no_check = 2, None, None, False
        i = 0
        while i < len(rest):
            if rest[i] == "--no-import-check":
                no_check = True
                i += 1
                continue
            if rest[i] == "--runner":
                RUNNER[0] = os.path.abspath(rest[i + 1])
            elif rest[i] == "--jobs":
                jobs = int(rest[i + 1])
            elif rest[i] == "--timeout":
                timeout = float(rest[i + 1])
            elif rest[i] == "--ids":
                ids = rest[i + 1]
            else:
                raise SystemExit("unknown option " + rest[i])
            i += 2
        return cmd_run(impl, vdir, out, jobs, timeout, ids, no_check)
    print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
