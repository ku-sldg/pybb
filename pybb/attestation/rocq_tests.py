"""
The Rocq example's `tests` class: deterministic rendering of the BLESSED
statements file (Props.v) into a Rust test module, and the regeneration
rung that re-renders it from the blessing when the live rendering drifts.

The rendering is the fourth derived artifact of the example (after the
contract slices, the audit file and the isolation variants): a function
of blessed bytes, byte-anchored to its golden, measured before it is
used (`cargo test` runs only after the hash), never trusted on its own
word. Its source of authority is the model class's SIGNED readfile
golden — not the live Props.v, which may have drifted.

What the renderer accepts is exactly what `bless_lint` admits plus a
grammar restriction (statements over Z, nullary inductives, Z-field
records, Prop definitions built from comparisons, /\\, \\/, ~, -> and
applications): anything else raises RenderRefusal, so a blessing the
renderer cannot express is refused at blessing time rather than
silently under-tested.

Grid tests, no randomness: attestation evidence must be reproducible,
and the per-goal checklist's cells must mean the same thing on every
run. Temperatures sweep the integer literals of the blessed validity
predicate ± a margin plus the i64 extremes; record fields sweep a
step-5 lattice straddling the valid band (so malformed set points are
exercised); inductives enumerate every constructor.

Both directions of generation are configurable (docs/rocq_tests_plan.md):
`deterministic` (this module, the default), `llm`, `pause`. Only the
deterministic renderer has landed; the strategy axis is validated here
so the CLI and config carry it from day one.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from pybb.knowledge_source import KnowledgeSource

RENDER_STRATEGIES = ("deterministic", "llm", "pause")
DERIVE_STRATEGIES = ("deterministic", "llm", "pause")

HEADER = (
    "// RENDERED from the blessed Props.v by pybb.attestation.rocq_tests "
    "— do not edit.\n"
    "// Byte-anchored to its golden: the hash is measured before `cargo "
    "test` runs,\n"
    "// and a drifted rendering is regenerated from the BLESSED bytes "
    "(TestsRegenerateKS).\n"
    "// Rocq identifiers are kept verbatim; record projections are "
    "functions so that\n"
    "// application (`low sp` -> `low(sp)`) renders uniformly here and in "
    "build.rs.\n")


class RenderRefusal(ValueError):
    """The blessed statements use a construct the deterministic renderer
    does not express; the blessing is refused with the reason."""


# ── Rocq surface syntax: comments, sentences, tokens ──────────────────────────

def strip_comments(text: str) -> str:
    out, depth, i = [], 0, 0
    while i < len(text):
        if text.startswith("(*", i):
            depth += 1
            i += 2
        elif depth and text.startswith("*)", i):
            depth -= 1
            i += 2
        else:
            if depth == 0:
                out.append(text[i])
            elif text[i] == "\n":
                out.append("\n")
            i += 1
    return "".join(out)


def sentences(text: str) -> List[str]:
    """Split on a `.` followed by whitespace/EOF (never `Z.ltb`)."""
    out, start = [], 0
    for i, ch in enumerate(text):
        if ch == "." and (i + 1 == len(text) or text[i + 1].isspace()):
            s = text[start:i].strip()
            if s:
                out.append(s)
            start = i + 1
    return out


_TOKEN = re.compile(
    r"\s*(?:(->|/\\|\\/|<=|>=|<>|<|>|=|~|\(|\)|,|:=|:|\||\{|\}|;)"
    r"|([A-Za-z_][\w']*)|(\d+))")


def tokenize(s: str) -> List[Tuple[str, str]]:
    toks, pos = [], 0
    s = s.strip()
    while pos < len(s):
        m = _TOKEN.match(s, pos)
        if not m or m.end() == pos:
            raise RenderRefusal(f"cannot tokenize {s[pos:pos + 20]!r}")
        pos = m.end()
        if m.group(1):
            toks.append(("op", m.group(1)))
        elif m.group(2):
            toks.append(("id", m.group(2)))
        else:
            toks.append(("int", m.group(3)))
    return toks


# ── Prop / term expressions: a small Pratt parser over Rocq precedences ──────

_BIN = {"->": (1, "right", "imp"), "\\/": (2, "right", "or"),
        "/\\": (3, "right", "and"),
        "=": (4, "none", "cmp"), "<>": (4, "none", "cmp"), "<": (4, "none", "cmp"),
        "<=": (4, "none", "cmp"), ">": (4, "none", "cmp"), ">=": (4, "none", "cmp")}
_CMP_RUST = {"=": "==", "<>": "!=", "<": "<", "<=": "<=", ">": ">", ">=": ">="}
_KEYWORDS = {"forall", "exists", "fun", "if", "then", "else", "match", "with", "end", "let", "in"}


class _Parser:
    def __init__(self, toks):
        self.toks, self.i = toks, 0

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else (None, None)

    def take(self):
        t = self.peek()
        self.i += 1
        return t

    def expr(self, min_prec: int = 0):
        lhs = self.unary()
        while True:
            kind, val = self.peek()
            if kind != "op" or val not in _BIN:
                break
            prec, assoc, node = _BIN[val]
            if prec < min_prec:
                break
            self.take()
            rhs = self.expr(prec if assoc == "right" else prec + 1)
            lhs = (node, val, lhs, rhs)
        return lhs

    def unary(self):
        kind, val = self.peek()
        if kind == "op" and val == "~":
            self.take()
            return ("not", self.expr(_BIN["/\\"][0] + 1))
        return self.application()

    def application(self):
        head = self.atom()
        args = []
        while True:
            kind, val = self.peek()
            if (kind == "id" and val not in _KEYWORDS) or kind == "int" \
                    or (kind == "op" and val == "("):
                args.append(self.atom())
            else:
                break
        return ("app", head, args) if args else head

    def atom(self):
        kind, val = self.take()
        if kind == "id":
            if val in _KEYWORDS:
                raise RenderRefusal(f"unsupported construct `{val}` in a blessed statement")
            return ("var", val)
        if kind == "int":
            return ("int", val)
        if kind == "op" and val == "(":
            e = self.expr(0)
            k2, v2 = self.take()
            if (k2, v2) != ("op", ")"):
                raise RenderRefusal("unbalanced parenthesis in a blessed statement")
            return ("paren", e)
        raise RenderRefusal(f"unexpected token {val!r} in a blessed statement")


def parse_expr(s: str):
    p = _Parser(tokenize(s))
    ast = p.expr(0)
    if p.i != len(p.toks):
        raise RenderRefusal(f"trailing tokens in `{s.strip()[:40]}`")
    return ast


def parse_binders(s: str) -> List[Tuple[str, str]]:
    """`(a b : T) (c : U)` -> [(a, T), (b, T), (c, U)]."""
    out = []
    for m in re.finditer(r"\(\s*([\w'\s]+?)\s*:\s*([\w.]+)\s*\)", s):
        for n in m.group(1).split():
            out.append((n, m.group(2)))
    if not out and s.strip():
        raise RenderRefusal(f"unsupported binder form `{s.strip()}`")
    return out


def _literals(ast, acc: List[int]) -> None:
    if not isinstance(ast, tuple):
        return
    if ast[0] == "int":
        acc.append(int(ast[1]))
        return
    for part in ast[1:]:
        if isinstance(part, list):
            for x in part:
                _literals(x, acc)
        else:
            _literals(part, acc)


# ── the renderer ─────────────────────────────────────────────────────────────

def rust_type(t: str) -> str:
    return "i64" if t == "Z" else t


class _Rendering:
    def __init__(self, impl_name: str, spec_name: str):
        self.impl_name, self.spec_name = impl_name, spec_name
        self.items: List[str] = []
        self.inductives: Dict[str, List[str]] = {}
        self.records: Dict[str, Tuple[str, List[Tuple[str, str]]]] = {}
        self.props: Dict[str, List[Tuple[str, str]]] = {}   # name -> signature
        self.literals: List[int] = []
        self.step_types: Dict[str, Tuple[List[str], str]] = {}

    # -- expression rendering, with prop-application completion ---------------
    def rust(self, ast, sig: List[Tuple[str, str]]) -> str:
        node = ast[0]
        if node == "int":
            return ast[1]
        if node == "var":
            name = ast[1]
            if name in self.props:  # a Prop applied to nothing: complete it
                return self.rust(("app", ("var", name), []), sig)
            return name
        if node == "paren":
            return f"({self.rust(ast[1], sig)})"
        if node == "not":
            return f"!({self.rust(ast[1], sig)})"
        if node == "app":
            head, args = ast[1], ast[2]
            if head[0] != "var":
                raise RenderRefusal("application of a non-identifier")
            fname = head[1]
            rendered = [self.rust(a, sig) for a in args]
            if fname in self.props:
                full = self.props[fname]
                if len(rendered) > len(full):
                    raise RenderRefusal(f"`{fname}` applied to too many arguments")
                # complete the quantified binders positionally; the enclosing
                # definition's signature grows to carry them
                for name, ty in full[len(rendered):]:
                    if name not in [n for n, _t in sig]:
                        sig.append((name, ty))
                    rendered.append(name)
            return f"{fname}({', '.join(rendered)})"
        if node == "cmp":
            return f"({self.rust(ast[2], sig)} {_CMP_RUST[ast[1]]} {self.rust(ast[3], sig)})"
        if node == "and":
            return f"({self.rust(ast[2], sig)} && {self.rust(ast[3], sig)})"
        if node == "or":
            return f"({self.rust(ast[2], sig)} || {self.rust(ast[3], sig)})"
        if node == "imp":
            return f"(!({self.rust(ast[2], sig)}) || {self.rust(ast[3], sig)})"
        raise RenderRefusal(f"unsupported node {node}")

    # -- declarations ---------------------------------------------------------
    def inductive(self, rest: str) -> None:
        head, sep, body = rest.partition(":=")
        if not sep:
            raise RenderRefusal("Inductive without constructors")
        name = head.split(":")[0].strip()
        ctors = [c.strip() for c in body.split("|") if c.strip()]
        for c in ctors:
            if not re.fullmatch(r"[A-Za-z_][\w']*", c):
                raise RenderRefusal(f"non-nullary constructor `{c}` in `{name}`")
        self.inductives[name] = ctors
        self.items.append(
            "#[derive(Copy, Clone, Debug, PartialEq, Eq)]\n"
            f"pub enum {name} {{ {', '.join(ctors)} }}\n"
            f"pub use {name}::*;\n"
            f"pub const {name}_ALL: [{name}; {len(ctors)}] = "
            f"[{', '.join(f'{name}::{c}' for c in ctors)}];\n")

    def record(self, rest: str) -> None:
        head, sep, body = rest.partition(":=")
        if not sep:
            raise RenderRefusal("Record without fields")
        name = head.split(":")[0].strip()
        m = re.fullmatch(r"\s*([\w']+)\s*\{(.*)\}\s*", body, re.S)
        if not m:
            raise RenderRefusal(f"unsupported Record form for `{name}`")
        ctor = m.group(1)
        fields = []
        for f in m.group(2).split(";"):
            if not f.strip():
                continue
            fn, _, ft = f.partition(":")
            fn, ft = fn.strip(), ft.strip()
            if ft != "Z":
                raise RenderRefusal(f"record field `{fn} : {ft}` — only Z fields are rendered")
            fields.append((fn, ft))
        self.records[name] = (ctor, fields)
        decl = ", ".join(f"pub {fn}: {rust_type(ft)}" for fn, ft in fields)
        params = ", ".join(f"{fn}: {rust_type(ft)}" for fn, ft in fields)
        self.items.append(
            "#[derive(Copy, Clone, Debug, PartialEq, Eq)]\n"
            f"pub struct {name} {{ {decl} }}\n"
            f"pub const fn {ctor}({params}) -> {name} {{ {name} {{ "
            f"{', '.join(fn for fn, _ in fields)} }} }}\n"
            + "".join(f"pub fn {fn}(x: {name}) -> {rust_type(ft)} {{ x.{fn} }}\n"
                      for fn, ft in fields))

    def definition(self, rest: str) -> None:
        head, sep, body = rest.partition(":=")
        if not sep:
            raise RenderRefusal("Definition without a body in the blessed statements")
        name = head.split()[0]
        bstart = head.find("(")
        tail = head[bstart:] if bstart >= 0 else head[len(name):]
        bind_text, colon, ret = tail.rpartition(":")
        if not colon:
            raise RenderRefusal(f"`{name}`: no result type")
        ret = ret.strip()
        outer = parse_binders(bind_text) if bstart >= 0 else []
        body = body.strip()
        if ret == "Type":
            parts = [p.strip() for p in body.split("->")]
            if len(parts) < 2 or not all(re.fullmatch(r"[\w.]+", p) for p in parts):
                raise RenderRefusal(f"`{name}`: only arrow types are rendered")
            self.step_types[name] = (parts[:-1], parts[-1])
            self.items.append(
                f"pub type {name} = fn({', '.join(rust_type(p) for p in parts[:-1])})"
                f" -> {rust_type(parts[-1])};\n")
            return
        if ret != "Prop":
            raise RenderRefusal(
                f"`{name} : {ret}` — the blessed statements render only Prop, "
                "Type, Inductive and Record declarations")
        sig = list(outer)
        if body.startswith("forall"):
            m = re.match(r"forall\s+((?:\([^)]*\)\s*)+),\s*(.*)", body, re.S)
            if not m:
                raise RenderRefusal(f"`{name}`: unsupported forall form")
            sig += parse_binders(m.group(1))
            body = m.group(2)
        ast = parse_expr(body)
        _literals(ast, self.literals)
        expr = self.rust(ast, sig)   # may extend sig (prop-application completion)
        self.props[name] = sig
        params = ", ".join(f"{n}: {rust_type(t)}" for n, t in sig)
        self.items.append(f"pub fn {name}({params}) -> bool {{\n    {expr}\n}}\n")

    # -- grids and tests -------------------------------------------------------
    def domain(self, ty: str) -> str:
        if ty == "Z":
            return "i64_grid()"
        if ty in self.inductives:
            return f"{ty}_ALL.to_vec()"
        if ty in self.records:
            return f"{ty}_grid()"
        raise RenderRefusal(f"no test domain for binder type `{ty}`")

    def grids(self) -> str:
        lo = min(self.literals) if self.literals else 0
        hi = max(self.literals) if self.literals else 100
        out = [
            "/// Temperatures: the blessed validity literals ± 20, plus the i64 "
            "extremes.\n"
            "pub fn i64_grid() -> Vec<i64> {\n"
            f"    let mut v: Vec<i64> = ({lo - 20}..={hi + 20}).collect();\n"
            "    v.extend([i64::MIN, -1, 0, i64::MAX]);\n    v\n}\n"]
        for name, (ctor, fields) in self.records.items():
            loops = ""
            for fn, _ in fields:
                loops += f"for {fn} in ({lo - 10}..={hi + 10}).step_by(5) {{ "
            out.append(
                f"/// Every {name}: each Z field on a step-5 lattice straddling the "
                "valid band (malformed ones included).\n"
                f"pub fn {name}_grid() -> Vec<{name}> {{\n    let mut v = Vec::new();\n"
                f"    {loops}v.push({ctor}({', '.join(fn for fn, _ in fields)})); "
                + "}" * len(fields) + "\n    v\n}\n")
        return "".join(out)

    def tests(self, conjuncts: List[str]) -> str:
        out = []
        for prop in [*conjuncts, self.spec_name]:
            sig = self.props.get(prop)
            if sig is None:
                raise RenderRefusal(f"`{prop}` is not a rendered Prop")
            if not sig or sig[0][1] not in self.step_types:
                raise RenderRefusal(f"`{prop}` does not quantify over a Step")
            quant = sig[1:]
            loops = "".join(f"for {n} in {self.domain(t)} {{ " for n, t in quant)
            args = ", ".join([self.impl_name, *(n for n, _ in quant)])
            fmt = ", ".join(f"{n}={{{n}:?}}" for n, _ in quant)
            out.append(
                f"#[cfg(test)]\n#[test]\nfn test_{prop}() {{\n"
                "    let mut refuted: Vec<String> = Vec::new();\n"
                f"    {loops}if !{prop}({args}) && refuted.len() < 3 "
                f"{{ refuted.push(format!(\"{fmt}\")); }} " + "}" * len(quant) + "\n"
                f"    assert!(refuted.is_empty(), \"{prop} refuted of {self.impl_name} "
                "at {}\", refuted.join(\" | \"));\n}\n")
        return "".join(out)


def spec_conjuncts(blessed_text: str, spec_name: str = "Spec") -> List[str]:
    """Head identifiers of the blessed Spec's /\\-conjuncts, in order."""
    for s in sentences(strip_comments(blessed_text)):
        if s.startswith("Definition ") and s.split()[1] == spec_name:
            _, _, body = s.partition(":=")
            heads = []
            for part in body.split("/\\"):
                m = re.match(r"\s*\(?\s*([A-Za-z_][\w']*)", part)
                if m:
                    heads.append(m.group(1))
            return heads
    return []


def test_names(blessed_text: str, spec_name: str = "Spec") -> List[str]:
    """The appraiser's `tests` contract: one test per Spec conjunct plus
    the Spec itself, in blessed order."""
    return [f"test_{p}" for p in [*spec_conjuncts(blessed_text, spec_name), spec_name]]


rocq_test_names = test_names  # package-level name (test_names reads like a pytest)


def render_spec_tests(blessed_text: str, impl_name: str,
                      spec_name: str = "Spec") -> str:
    """Props.v (blessed bytes) -> the Rust spec module. Deterministic: the
    same bytes always render the same file. Raises RenderRefusal on any
    construct outside the grammar."""
    r = _Rendering(impl_name, spec_name)
    for s in sentences(strip_comments(blessed_text)):
        kw = s.split()[0]
        rest = s[len(kw):].strip()
        if kw in ("From", "Require", "Open", "Close", "Set", "Unset", "Import", "Export"):
            continue
        if kw == "Inductive":
            r.inductive(rest)
        elif kw == "Record":
            r.record(rest)
        elif kw == "Definition":
            r.definition(rest)
        else:
            raise RenderRefusal(f"`{kw}` is not a statement declaration")
    conjuncts = spec_conjuncts(blessed_text, spec_name)
    if not conjuncts:
        raise RenderRefusal(f"no `{spec_name}` conjunction in the blessed statements")
    return (HEADER + "\n" + "\n".join(r.items) + "\n// ── test domains ──\n"
            + r.grids() + "\n// ── one grid test per blessed goal, and the Spec ──\n"
            + r.tests(conjuncts))


# ── the regeneration rung ────────────────────────────────────────────────────

class TestsRegenerateKS(KnowledgeSource):
    """
    Regeneration from the BLESSING: the spec test module is a rendering of
    the model class's signed readfile golden (`blessed_text`), so when the
    `:tests` entry fails and the live rendering differs from the canonical
    one, the honest repair is to re-render it and request a fresh episode
    (the restart-episode primitive, within `restart_budget`): the repair
    is judged by fresh measurement, never by its own claim. Declines when
    the rendering is already canonical — then the failure is behavioral
    (the implementation refutes a blessed goal), no restart is spent, and
    the chain hands off to escalation with the failing test named.
    """

    name: str = "repair:tests-regenerate"
    partition: List[str] = []
    max_attempts: int = 1
    crate_root: str
    spec_rel: str = "src/spec.rs"
    impl_name: str
    blessed_text: str
    spec_name: str = "Spec"
    restart_budget: int = 1

    def execute(self, blackboard, keys) -> None:
        if not keys:  # exhausted on every key: the controller is advancing them
            return
        path = Path(self.crate_root) / self.spec_rel
        canonical = render_spec_tests(self.blessed_text, self.impl_name, self.spec_name)
        live = path.read_text() if path.is_file() else None
        if live == canonical:
            print(f"  {self.name}: {self.spec_rel} already matches the blessed "
                  "rendering — behavioral failure, nothing to regenerate")
            return
        path.write_text(canonical)
        print(f"  {self.name}: regenerated {self.spec_rel} from the blessed "
              f"statements ({len(spec_conjuncts(self.blessed_text, self.spec_name))} "
              "goal tests + Spec)")
        for key in keys:
            if blackboard.restarts.get(key, 0) >= self.restart_budget:
                continue
            blackboard.request_restart(key, "re-attest after regenerating the rendering")
