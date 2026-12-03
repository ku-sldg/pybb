//! Transliterate the LIVE Impl.v into Rust at build time.
//!
//! Grammar accepted (the mutable implementation file of the Rocq example):
//! every `Definition name (binders) : Ret := body.` whose body is nested
//! `if C then A else B` over boolean comparisons (`<? <=? >? >=? =?`,
//! `&&`, `||`, `negb`), applications (`low sp` -> `low(sp)`: record
//! projections are rendered as functions by spec.rs, so application is
//! uniform), identifiers and integer literals. `Z` is `i64`; every other
//! type name is kept (spec.rs defines it). `Require`/`Open Scope` sentences
//! are skipped. A definition with no renderable body (an admitted stub, a
//! `Proof.` block) renders as `compile_error!`, so the measurement fails
//! with the reason on stderr rather than testing nothing.
use std::env;
use std::fs;
use std::path::PathBuf;

fn strip_comments(src: &str) -> String {
    let b = src.as_bytes();
    let (mut out, mut depth, mut i) = (String::new(), 0usize, 0usize);
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'(' && b[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if depth > 0 && i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b')' {
            depth -= 1;
            i += 2;
        } else {
            if depth == 0 {
                out.push(b[i] as char);
            } else if b[i] == b'\n' {
                out.push('\n');
            }
            i += 1;
        }
    }
    out
}

/// Sentences: split on a `.` followed by whitespace or end of input
/// (`Z.ltb`-style qualified names are not sentence ends).
fn sentences(src: &str) -> Vec<String> {
    let b = src.as_bytes();
    let (mut out, mut start) = (Vec::new(), 0usize);
    for i in 0..b.len() {
        if b[i] == b'.' && (i + 1 == b.len() || b[i + 1].is_ascii_whitespace()) {
            let s = src[start..i].trim();
            if !s.is_empty() {
                out.push(s.to_string());
            }
            start = i + 1;
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
enum Tok { Id(String), Int(String), Op(String), LParen, RParen }

fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let b: Vec<char> = s.chars().collect();
    let (mut i, mut out) = (0usize, Vec::new());
    while i < b.len() {
        let c = b[i];
        if c.is_whitespace() { i += 1; continue; }
        if c == '(' { out.push(Tok::LParen); i += 1; continue; }
        if c == ')' { out.push(Tok::RParen); i += 1; continue; }
        if c.is_ascii_digit() {
            let st = i; while i < b.len() && b[i].is_ascii_digit() { i += 1; }
            out.push(Tok::Int(b[st..i].iter().collect())); continue;
        }
        if c.is_alphabetic() || c == '_' {
            let st = i;
            while i < b.len() && (b[i].is_alphanumeric() || b[i] == '_' || b[i] == '\'') { i += 1; }
            out.push(Tok::Id(b[st..i].iter().collect())); continue;
        }
        // operators, longest first
        let rest: String = b[i..].iter().collect();
        if let Some(op) = ["<=?", ">=?", "<?", ">?", "=?", "&&", "||"].iter().find(|op| rest.starts_with(**op)) {
            out.push(Tok::Op(op.to_string()));
            i += op.len();
            continue;
        }
        return Err(format!("unexpected character {c:?} in `{s}`"));
    }
    Ok(out)
}

struct P { toks: Vec<Tok>, i: usize }

impl P {
    fn peek(&self) -> Option<&Tok> { self.toks.get(self.i) }
    fn next(&mut self) -> Option<Tok> { let t = self.toks.get(self.i).cloned(); self.i += 1; t }
    fn expect_id(&mut self, kw: &str) -> Result<(), String> {
        match self.next() { Some(Tok::Id(s)) if s == kw => Ok(()), t => Err(format!("expected `{kw}`, found {t:?}")) }
    }
    /// term := `if` bool `then` term `else` term | bool
    fn term(&mut self) -> Result<String, String> {
        if self.peek() == Some(&Tok::Id("if".into())) {
            self.next();
            let c = self.bool_or()?;
            self.expect_id("then")?;
            let a = self.term()?;
            self.expect_id("else")?;
            let b = self.term()?;
            return Ok(format!("if {c} {{ {a} }} else {{ {b} }}"));
        }
        self.bool_or()
    }
    fn bool_or(&mut self) -> Result<String, String> {
        let mut l = self.bool_and()?;
        while self.peek() == Some(&Tok::Op("||".into())) { self.next(); let r = self.bool_and()?; l = format!("({l} || {r})"); }
        Ok(l)
    }
    fn bool_and(&mut self) -> Result<String, String> {
        let mut l = self.cmp()?;
        while self.peek() == Some(&Tok::Op("&&".into())) { self.next(); let r = self.cmp()?; l = format!("({l} && {r})"); }
        Ok(l)
    }
    fn cmp(&mut self) -> Result<String, String> {
        let l = self.app()?;
        if let Some(Tok::Op(op)) = self.peek().cloned() {
            let rust = match op.as_str() { "<?" => "<", "<=?" => "<=", ">?" => ">", ">=?" => ">=", "=?" => "==", _ => return Ok(l) };
            self.next();
            let r = self.app()?;
            return Ok(format!("({l} {rust} {r})"));
        }
        Ok(l)
    }
    /// application by juxtaposition: `g a b` -> `g(a, b)`; `negb x` -> `!(x)`
    fn app(&mut self) -> Result<String, String> {
        let head = self.atom()?;
        let mut args = Vec::new();
        while matches!(self.peek(), Some(Tok::Id(s)) if !["then", "else", "if"].contains(&s.as_str()))
            || matches!(self.peek(), Some(Tok::Int(_)) | Some(Tok::LParen)) {
            args.push(self.atom()?);
        }
        if args.is_empty() { return Ok(head); }
        if head == "negb" && args.len() == 1 { return Ok(format!("!({})", args[0])); }
        Ok(format!("{head}({})", args.join(", ")))
    }
    fn atom(&mut self) -> Result<String, String> {
        match self.next() {
            Some(Tok::Id(s)) => Ok(s),
            Some(Tok::Int(n)) => Ok(n),
            Some(Tok::LParen) => { let e = self.term()?; match self.next() { Some(Tok::RParen) => Ok(format!("({e})")), t => Err(format!("expected `)`, found {t:?}")) } }
            t => Err(format!("unexpected token {t:?}")),
        }
    }
}

fn rust_type(t: &str) -> String { if t == "Z" { "i64".into() } else { t.to_string() } }

/// `(a b : T) (c : U)` -> [("a","T"),("b","T"),("c","U")]
fn binders(s: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for group in s.split('(').skip(1) {
        let inner = group.split(')').next().ok_or("unbalanced binder")?;
        let (names, ty) = inner.split_once(':').ok_or_else(|| format!("binder without type: {inner}"))?;
        for n in names.split_whitespace() { out.push((n.to_string(), ty.trim().to_string())); }
    }
    Ok(out)
}

fn render_definition(sentence: &str) -> Result<Option<String>, String> {
    let rest = match sentence.strip_prefix("Definition ") { Some(r) => r, None => return Ok(None) };
    let (head, body) = match rest.split_once(":=") {
        Some(x) => x,
        None => {
            let name = rest.split_whitespace().next().unwrap_or("?");
            return Ok(Some(format!(
                "compile_error!(\"Impl.v: `{name}` has no renderable body (admitted or opaque implementation)\");\n")));
        }
    };
    let name = head.split_whitespace().next().ok_or("nameless Definition")?.to_string();
    let bstart = head.find('(').unwrap_or(head.len());
    let (bind_text, ret) = head[bstart..].rsplit_once(':').ok_or_else(|| format!("`{name}`: no return type"))?;
    let bs = binders(bind_text)?;
    let toks = lex(body)?;
    let mut p = P { toks, i: 0 };
    let expr = p.term()?;
    if p.i != p.toks.len() { return Err(format!("`{name}`: trailing tokens after body")); }
    let params = bs.iter().map(|(n, t)| format!("{n}: {}", rust_type(t))).collect::<Vec<_>>().join(", ");
    Ok(Some(format!("pub fn {name}({params}) -> {} {{\n    {expr}\n}}\n", rust_type(ret.trim()))))
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let impl_path = env::var("ROCQ_IMPL_V").map(PathBuf::from)
        .unwrap_or_else(|_| manifest.join("../temp-control-rocq/TempControl/Impl.v"));
    println!("cargo:rerun-if-changed={}", impl_path.display());
    println!("cargo:rerun-if-env-changed=ROCQ_IMPL_V");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("impl.rs");
    let mut rendered = String::from("// transliterated from the LIVE Impl.v by build.rs — do not edit\n");
    match fs::read_to_string(&impl_path) {
        Err(e) => rendered.push_str(&format!("compile_error!(\"Impl.v unreadable at {}: {e}\");\n", impl_path.display())),
        Ok(src) => {
            let mut n = 0;
            for s in sentences(&strip_comments(&src)) {
                match render_definition(&s) {
                    Ok(Some(code)) => { rendered.push_str(&code); n += 1; }
                    Ok(None) => {}
                    Err(e) => rendered.push_str(&format!("compile_error!(\"Impl.v: {}\");\n", e.replace('"', "'"))),
                }
            }
            if n == 0 { rendered.push_str("compile_error!(\"Impl.v: no Definition found to transliterate\");\n"); }
        }
    }
    fs::write(&out, rendered).unwrap();
}
