//! Engine: chunked reading with read-ahead, scanning every layer, resolving findings, detect and mask.
//! Mirrors nonnymizer/engine.py so both implementations produce the same findings and output.

use crate::catalog::Catalog;
use crate::layers::{build, encode_piece, sql_skeleton, Codec, Dialect, EncodeError, Tree};
use crate::yaml;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::Ipv4Addr;

#[derive(Clone)]
pub struct Config {
    pub chunk_size: usize,
    pub back_context: usize,
    pub max_region: usize,
    pub max_depth: usize,
    pub max_decoded_factor: usize,
    pub max_document: usize,
    pub placeholder: bool,
    pub locale: String,
    pub partial: bool,
    pub sql_dialect: Option<Dialect>,
    pub mask_keys: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            chunk_size: 12288,
            back_context: 1024,
            max_region: 1 << 20,
            max_depth: 4,
            max_decoded_factor: 8,
            max_document: 256 << 20,
            placeholder: false,
            locale: "en".into(),
            partial: false,
            sql_dialect: None,
            mask_keys: false,
        }
    }
}

pub fn format_codec(fmt: &str) -> Option<Codec> {
    Some(match fmt {
        "text" => Codec::Text,
        "jsonl" => Codec::Jsonl,
        "sql" => Codec::Sql,
        "json" => Codec::Json,
        "yaml" => Codec::Yaml,
        _ => return None,
    })
}

fn streaming(fmt: Codec) -> bool {
    matches!(fmt, Codec::Text | Codec::Jsonl | Codec::Sql)
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub category: usize, // index into catalog categories
    pub pattern: usize,
    pub node: usize,
    pub start: usize,
    pub end: usize,
    pub src: (usize, usize),
    pub straddle: bool,
}

#[derive(Clone, Debug)]
pub struct Unresolved {
    pub reason: String,
    pub src: (usize, usize),
    pub category: Option<usize>,
    pub node: Option<usize>,
}

pub fn placeholder(category: &str) -> String {
    format!("[PII_{}]", category.to_uppercase())
}

// --- synthetic replacement ---

struct Locale {
    firsts: &'static [&'static str],
    lasts: &'static [&'static str],
    addr_fmt: &'static str,
    streets: &'static [&'static str],
    cities: &'static [&'static str],
}

fn locale(name: &str) -> Option<Locale> {
    Some(match name {
        "en" => Locale {
            firsts: &["James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda"],
            lasts: &["Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis"],
            addr_fmt: "{n} {street}, {city}",
            streets: &["Maple Street", "Oak Avenue", "Pine Road", "Cedar Lane"],
            cities: &["Springfield", "Riverton", "Fairview", "Lakeside"],
        },
        "fr" => Locale {
            firsts: &["Camille", "Louis", "Chloé", "Hugo", "Léa", "Jules", "Manon", "Arthur"],
            lasts: &["Martin", "Bernard", "Dubois", "Thomas", "Robert", "Richard", "Petit", "Durand"],
            addr_fmt: "{n} {street}, {city}",
            streets: &["rue des Lilas", "avenue Victor Hugo", "boulevard Voltaire", "rue de la Gare"],
            cities: &["75011 Paris", "69003 Lyon", "13001 Marseille", "31000 Toulouse"],
        },
        "de" => Locale {
            firsts: &["Lukas", "Anna", "Leon", "Mia", "Felix", "Emma", "Paul", "Lena"],
            lasts: &["Müller", "Schmidt", "Schneider", "Fischer", "Weber", "Meyer", "Wagner", "Becker"],
            addr_fmt: "{street} {n}, {city}",
            streets: &["Hauptstraße", "Bahnhofstraße", "Gartenweg", "Lindenallee"],
            cities: &["10115 Berlin", "80331 München", "20095 Hamburg", "50667 Köln"],
        },
        _ => return None,
    })
}

const TEST_NETS: [&str; 3] = ["192.0.2", "198.51.100", "203.0.113"];

/// Consistent synthetic values per (category, exact value) within one run. Same sequence as the Python Replacer.
pub struct Replacer {
    pub warnings: Vec<String>,
    loc: Locale,
    mapping: HashMap<(String, String), String>,
    used: HashSet<String>,
    pub avoid: HashSet<String>,
    counts: HashMap<(String, bool), usize>,
}

impl Replacer {
    pub fn new(name: &str) -> Replacer {
        let mut warnings = vec![];
        let loc = locale(name).unwrap_or_else(|| {
            warnings.push(format!("locale '{name}' not supported; names and addresses use 'en' (supported: en, fr, de)"));
            locale("en").unwrap()
        });
        Replacer { warnings, loc, mapping: HashMap::new(), used: HashSet::new(), avoid: HashSet::new(), counts: HashMap::new() }
    }

    pub fn get(&mut self, category: &str, value: &str) -> Result<String, String> {
        let key = (category.to_string(), value.to_string());
        if let Some(v) = self.mapping.get(&key) {
            return Ok(v.clone());
        }
        let pool = (category.to_string(), category == "person_name" && value.split_whitespace().count() == 1);
        for _ in 0..10_000 {
            let c = self.counts.entry(pool.clone()).or_insert(0);
            let i = *c;
            *c += 1;
            let new = self.make(category, i, value)?;
            if !self.used.contains(&new) && !self.avoid.contains(&new) {
                self.used.insert(new.clone());
                self.mapping.insert(key, new.clone());
                return Ok(new);
            }
        }
        Err(format!("synthetic {category} pool exhausted"))
    }

    fn make(&self, category: &str, i: usize, value: &str) -> Result<String, String> {
        let l = &self.loc;
        Ok(match category {
            "email" => format!("user{}@example.com", i + 1),
            "ipv4" => {
                if i < 254 * 3 {
                    format!("{}.{}", TEST_NETS[i / 254], i % 254 + 1)
                } else {
                    let mut j = i - 254 * 3;
                    let pools = [(u32::from(Ipv4Addr::new(198, 18, 0, 1)), (1usize << 17) - 2), (u32::from(Ipv4Addr::new(240, 0, 0, 1)), (1usize << 28) - 2)];
                    let mut out = None;
                    for (base, size) in pools {
                        if j < size {
                            out = Some(Ipv4Addr::from(base + j as u32).to_string());
                            break;
                        }
                        j -= size;
                    }
                    out.ok_or("synthetic ipv4 pool exhausted")?
                }
            }
            "ipv6" => format!("2001:db8::{:x}", i + 1),
            "person_name" => {
                let (nf, nl) = (l.firsts.len(), l.lasts.len());
                let (first, last) = (l.firsts[i % nf], l.lasts[(i / nf) % nl]);
                if value.split_whitespace().count() == 1 {
                    if i < nf {
                        first.to_string()
                    } else if i < nf * nf {
                        format!("{first}-{}", l.firsts[(i / nf) % nf])
                    } else {
                        format!("{first}{i}")
                    }
                } else if i < nf * nl {
                    format!("{first} {last}")
                } else if i < nf * nl * 26 {
                    format!("{first} {}. {last}", (b'A' + ((i / (nf * nl)) % 26) as u8) as char)
                } else {
                    format!("{first} {last} {i}")
                }
            }
            "postal_address" => {
                let n = l.streets.len() * l.cities.len();
                l.addr_fmt
                    .replace("{n}", &(i / n + 1).to_string())
                    .replace("{street}", l.streets[i % l.streets.len()])
                    .replace("{city}", l.cities[(i / l.streets.len()) % l.cities.len()])
            }
            other => placeholder(other),
        })
    }
}

// --- helpers ---

fn apply(text: &str, mut pieces: Vec<(usize, usize, String)>) -> String {
    pieces.sort_by_key(|p| p.0);
    let mut out = String::with_capacity(text.len() + 64);
    let mut pos = 0;
    for (s, e, t) in pieces {
        out.push_str(&text[pos..s]);
        out.push_str(&t);
        pos = e;
    }
    out.push_str(&text[pos..]);
    out
}

fn is_b64_line(s: &str) -> bool {
    let s = s.strip_suffix('\r').unwrap_or(s);
    let t = s.trim_matches([' ', '\t']);
    let body = t.trim_end_matches('=');
    t.len() - body.len() <= 2 && body.len() >= 4 && body.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'_' | b'-'))
}

fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// Move a cut point forward so it never splits a token or a multi-line base64 block.
fn safe_cut(text: &str, mut i: usize) -> usize {
    let n = text.len();
    while i < n {
        let c = text[i..].chars().next().unwrap();
        if py_isspace(c) {
            break;
        }
        i += c.len_utf8();
    }
    while i < n && matches!(text.as_bytes()[i], b'\r' | b'\n') {
        let ls = text[..i].rfind('\n').map_or(0, |k| k + 1);
        let Some(ns) = text[i..].find('\n').map(|k| i + k + 1) else { break };
        let ne = text[ns..].find('\n').map_or(n, |k| ns + k);
        if is_b64_line(&text[ls..i]) && is_b64_line(&text[ns..ne]) {
            i = ne;
        } else {
            break;
        }
    }
    i
}

#[derive(PartialEq, Debug)]
enum JShape {
    Str,
    Other(&'static str),
    Map(BTreeMap<String, JShape>),
    Values(Vec<JShape>),
    List(Vec<JShape>),
    Invalid(String),
}

fn jshape(v: &Value, keys: bool) -> JShape {
    match v {
        Value::String(_) => JShape::Str,
        Value::Null => JShape::Other("null"),
        Value::Bool(_) => JShape::Other("bool"),
        Value::Number(n) => JShape::Other(if n.is_f64() { "float" } else { "int" }),
        Value::Array(a) => JShape::List(a.iter().map(|x| jshape(x, keys)).collect()),
        Value::Object(o) if keys => JShape::Map(o.iter().map(|(k, x)| (k.clone(), jshape(x, keys))).collect()),
        Value::Object(o) => JShape::Values(o.values().map(|x| jshape(x, keys)).collect()),
    }
}

/// What masking must not change (see engine.py _structure).
fn structure(text: &str, fmt: Codec, cfg: &Config) -> Result<String, String> {
    let keys = !cfg.mask_keys;
    Ok(match fmt {
        Codec::Json => format!("{:?}", jshape(&serde_json::from_str::<Value>(text).map_err(|e| e.to_string())?, keys)),
        Codec::Yaml => format!("{:?}", yaml::shape(text, keys)?),
        Codec::Jsonl => {
            let lines: Vec<JShape> = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| match serde_json::from_str::<Value>(l) {
                    Ok(v) => jshape(&v, keys),
                    Err(_) => JShape::Invalid(l.to_string()),
                })
                .collect();
            format!("{lines:?}")
        }
        _ => sql_skeleton(text, cfg.sql_dialect.unwrap_or_default()),
    })
}

pub struct Iter {
    pub tree: Tree,
    pub lb: usize,
    pub end: usize,
    pub base_bytes: usize,
    pub findings: Vec<Finding>,
    pub unresolved: Vec<Unresolved>,
}

impl Iter {
    fn bytes_at(&self, i: usize) -> usize {
        self.base_bytes + i - self.lb
    }
}

struct Reader<R: Read> {
    inner: R,
    pending: Vec<u8>,
    eof: bool,
}

impl<R: Read> Reader<R> {
    fn read(&mut self, n: usize) -> Result<String, String> {
        loop {
            let mut buf = vec![0u8; n];
            let mut got = 0;
            while got < n {
                let k = self.inner.read(&mut buf[got..]).map_err(|e| e.to_string())?;
                if k == 0 {
                    break;
                }
                got += k;
            }
            buf.truncate(got);
            self.pending.extend_from_slice(&buf);
            if got == 0 {
                self.eof = true;
                let rest = std::mem::take(&mut self.pending);
                return String::from_utf8(rest).map_err(|e| format!("'utf-8' codec can't decode input: {e}"));
            }
            let valid = match std::str::from_utf8(&self.pending) {
                Ok(_) => self.pending.len(),
                Err(e) if e.error_len().is_none() => e.valid_up_to(),
                Err(e) => return Err(format!("'utf-8' codec can't decode input: {e}")),
            };
            if valid > 0 {
                let rest = self.pending.split_off(valid);
                let text = String::from_utf8(std::mem::replace(&mut self.pending, rest)).unwrap();
                return Ok(text);
            }
        }
    }
}

pub struct Engine {
    pub catalog: Catalog,
    pub config: Config,
    pub replacer: Replacer,
}

impl Engine {
    pub fn new(catalog: Catalog, config: Config) -> Engine {
        let replacer = Replacer::new(&config.locale);
        Engine { catalog, config, replacer }
    }

    /// Build the encoding tree and resolve catalog findings.
    pub fn scan(&self, text: String, fmt: Codec) -> Result<(Tree, Vec<Finding>, Vec<Unresolved>), String> {
        let cfg = &self.config;
        let budget = cfg.max_decoded_factor * text.chars().count().max(cfg.chunk_size);
        let (tree, notes) = build(text, fmt, cfg.max_depth, budget, cfg.sql_dialect.unwrap_or_default())?;
        let cat_index: HashMap<&str, usize> = self.catalog.categories.iter().enumerate().map(|(i, c)| (c.as_str(), i)).collect();
        let mut cands: Vec<Finding> = vec![];
        let mut spans = vec![];
        for n in tree.walk() {
            let text = &tree.nodes[n].text;
            let before = cands.len();
            for (pi, p) in self.catalog.patterns.iter().enumerate() {
                spans.clear();
                p.find_iter(text, &mut spans);
                for &(s, e) in &spans {
                    cands.push(Finding { category: cat_index[p.category.as_str()], pattern: pi, node: n, start: s, end: e, src: (0, 0), straddle: false });
                }
            }
            if cands.len() > before {
                let allowed = self.catalog.allowed_spans(text);
                let mut k = before;
                while k < cands.len() {
                    if self.catalog.is_allowed(&allowed, text, cands[k].start, cands[k].end) {
                        cands.remove(k);
                    } else {
                        k += 1;
                    }
                }
            }
        }
        for f in cands.iter_mut() {
            push_down(&tree, f);
        }
        let char_len = |f: &Finding| tree.nodes[f.node].text[f.start..f.end].chars().count();
        let mut order: Vec<usize> = (0..cands.len()).collect();
        order.sort_by_key(|&i| (std::cmp::Reverse(char_len(&cands[i])), cands[i].pattern, cands[i].start));
        let mut groups: Vec<(usize, Vec<usize>)> = vec![];
        let mut gidx: HashMap<usize, usize> = HashMap::new();
        for i in order {
            let f = &cands[i];
            let g = *gidx.entry(f.node).or_insert_with(|| {
                groups.push((f.node, vec![]));
                groups.len() - 1
            });
            if !groups[g].1.iter().any(|&k| cands[k].start < f.end && f.start < cands[k].end) {
                groups[g].1.push(i);
            }
        }
        let mut findings: Vec<Finding> = groups.into_iter().flat_map(|(_, v)| v).map(|i| cands[i].clone()).collect();
        for f in findings.iter_mut() {
            f.src = tree.src(f.node, f.start, f.end);
        }
        let inner: Vec<(usize, usize)> = findings.iter().filter(|f| !f.straddle).map(|f| f.src).collect();
        findings.retain(|f| !(f.straddle && inner.iter().any(|&(a, b)| a < f.src.1 && f.src.0 < b)));
        findings.sort_by_key(|f| f.src);
        let unresolved = notes
            .into_iter()
            .map(|(n, reason)| Unresolved { reason, src: tree.src(n, 0, tree.nodes[n].text.len()), category: None, node: Some(n) })
            .collect();
        Ok((tree, findings, unresolved))
    }

    pub fn blocked(&self, tree: &Tree, f: &Finding) -> Option<&'static str> {
        if f.straddle {
            return Some("overlaps the boundary of an encoded region");
        }
        let mut n = Some(f.node);
        while let Some(i) = n {
            let node = &tree.nodes[i];
            if node.key && !self.config.mask_keys {
                return Some("inside a mapping key; keys are not replaced");
            }
            if node.style.scan_only {
                return Some("inside a region that cannot be re-encoded (for example a folded YAML scalar)");
            }
            n = node.parent;
        }
        if tree.nodes[f.node].parent.is_none() && tree.nodes[f.node].codec != Codec::Text {
            return Some("outside a string value (for example in a comment)");
        }
        None
    }

    fn cut(tree: &Tree, fmt: Codec, i: usize) -> usize {
        let text = &tree.nodes[0].text;
        match fmt {
            Codec::Text => safe_cut(text, i),
            Codec::Jsonl => {
                if i == 0 || text.as_bytes().get(i - 1) == Some(&b'\n') {
                    i
                } else {
                    text[i..].find('\n').map_or(text.len(), |k| i + k + 1)
                }
            }
            Codec::Sql => tree.nodes[0].safe.iter().copied().find(|&p| p >= i).unwrap_or(text.len()),
            _ => text.len(),
        }
    }

    fn emit_end(tree: &Tree, fmt: Codec, findings: &[Finding], lb: usize, limit: usize, eof: bool) -> (usize, bool) {
        let len = tree.nodes[0].text.len();
        let mut end = limit;
        loop {
            let mut new = Self::cut(tree, fmt, end);
            for &c in &tree.nodes[0].children {
                let ch = &tree.nodes[c];
                if lb <= ch.start && ch.start < new && new < ch.end {
                    new = ch.end;
                }
            }
            for f in findings {
                if lb <= f.src.0 && f.src.0 < new && new < f.src.1 {
                    new = f.src.1;
                }
            }
            if new == end {
                break;
            }
            end = new;
        }
        let end = end.min(len);
        (end, end >= len && !eof)
    }

    /// Process the stream slice by slice; `visit` gets each emitted slice.
    pub fn iterate<R: Read>(&mut self, input: R, fmt: Codec, mut visit: impl FnMut(&mut Self, Iter) -> Result<bool, String>) -> Result<(), String> {
        let cfg = self.config.clone();
        if fmt == Codec::Sql && cfg.sql_dialect.is_none() {
            return Err("--format sql needs --sql-dialect (ansi, postgres, mysql, sqlite)".into());
        }
        let mut reader = Reader { inner: input, pending: vec![], eof: false };
        let mut buf = String::new();
        let mut ends: Vec<usize> = vec![];
        let pull = |reader: &mut Reader<R>, buf: &mut String, ends: &mut Vec<usize>, n: usize| -> Result<(), String> {
            let piece = reader.read(n)?;
            if !piece.is_empty() {
                buf.push_str(&piece);
                ends.push(buf.len());
            }
            Ok(())
        };
        if streaming(fmt) {
            pull(&mut reader, &mut buf, &mut ends, cfg.chunk_size)?;
            pull(&mut reader, &mut buf, &mut ends, cfg.chunk_size)?;
        } else {
            let mut data = vec![];
            reader.inner.by_ref().take(cfg.max_document as u64 + 1).read_to_end(&mut data).map_err(|e| e.to_string())?;
            if data.len() > cfg.max_document {
                return Err(format!("{} input exceeds --max-document ({} bytes)", fmt.name(), cfg.max_document));
            }
            buf = String::from_utf8(data).map_err(|e| format!("'utf-8' codec can't decode input: {e}"))?;
            reader.eof = true;
            ends = vec![buf.len()];
        }
        let mut back = String::new();
        let mut base_bytes = 0;
        while !buf.is_empty() {
            let limit = ends[0];
            while !reader.eof && *ends.last().unwrap() <= limit {
                pull(&mut reader, &mut buf, &mut ends, cfg.chunk_size)?;
            }
            let mut extra = 0;
            let (tree, findings, unresolved, lb, end, touches) = loop {
                let lb = back.len();
                let (tree, findings, unresolved) = self.scan(format!("{back}{buf}"), fmt)?;
                let (end, touches) = Self::emit_end(&tree, fmt, &findings, lb, lb + limit, reader.eof);
                if touches && extra < cfg.max_region {
                    let step = cfg.chunk_size.max(extra);
                    pull(&mut reader, &mut buf, &mut ends, step)?;
                    extra += step;
                    continue;
                }
                break (tree, findings, unresolved, lb, end, touches);
            };
            let keep = |src: (usize, usize), node: Option<usize>| lb <= src.0 && src.0 < end && node.is_none_or(|n| tree.nodes[tree.top(n)].start >= lb || tree.top(n) == 0);
            let findings: Vec<Finding> = findings.into_iter().filter(|f| keep(f.src, Some(f.node))).collect();
            let mut unresolved: Vec<Unresolved> = unresolved.into_iter().filter(|u| keep(u.src, u.node)).collect();
            if touches {
                unresolved.push(Unresolved { reason: "possible_truncation: a match or encoded region reaches the read limit".into(), src: (end, end), category: None, node: None });
            }
            let n = end - lb;
            let go_on = visit(self, Iter { tree, lb, end, base_bytes, findings, unresolved })?;
            if !go_on {
                return Ok(());
            }
            base_bytes += n;
            if fmt == Codec::Text {
                back.push_str(&buf[..n]);
                let k = back.char_indices().rev().nth(cfg.back_context.saturating_sub(1)).map_or(0, |(i, _)| i);
                back = back[k..].to_string();
            }
            buf = buf[n..].to_string();
            ends = ends.into_iter().filter(|&e| e > n).map(|e| e - n).collect();
        }
        Ok(())
    }

    // --- rendering ---

    fn repl(&mut self, tree: &Tree, f: &Finding) -> Result<String, String> {
        let cat = self.catalog.categories[f.category].clone();
        if self.config.placeholder {
            return Ok(placeholder(&cat));
        }
        self.replacer.get(&cat, &tree.nodes[f.node].text[f.start..f.end])
    }

    fn check_encodable(tree: &Tree, f: &Finding, t: String) -> Result<(), EncodeError> {
        let (mut t, mut n) = (t, f.node);
        while let (Some(p), true) = (tree.nodes[n].parent, tree.nodes[n].map.is_some()) {
            let node = &tree.nodes[n];
            if node.codec == Codec::YamlScalar && node.style.ystyle == 'p' {
                break;
            }
            t = encode_piece(tree, n, &t)?;
            n = p;
        }
        Ok(())
    }

    /// node.text[lo..hi] with the findings replaced and every edited layer re-encoded.
    pub fn render(tree: &Tree, node: usize, lo: usize, hi: usize, findings: &[(Finding, String)]) -> Result<String, EncodeError> {
        let mut by_node: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut kids: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut dirty: HashSet<usize> = HashSet::new();
        for (k, (f, _)) in findings.iter().enumerate() {
            by_node.entry(f.node).or_default().push(k);
            let mut n = Some(f.node);
            while let Some(i) = n {
                if !dirty.insert(i) {
                    break;
                }
                if let Some(p) = tree.nodes[i].parent {
                    kids.entry(p).or_default().push(i);
                }
                n = tree.nodes[i].parent;
            }
        }
        fn pieces(tree: &Tree, n: usize, lo: usize, hi: usize, findings: &[(Finding, String)], by_node: &HashMap<usize, Vec<usize>>, kids: &HashMap<usize, Vec<usize>>) -> Result<Vec<(usize, usize, String)>, EncodeError> {
            let mut ps: Vec<(usize, usize, String)> = by_node.get(&n).into_iter().flatten().map(|&k| &findings[k]).filter(|(f, _)| lo <= f.start && f.end <= hi).map(|(f, t)| (f.start, f.end, t.clone())).collect();
            for &c in kids.get(&n).into_iter().flatten() {
                let ch = &tree.nodes[c];
                if ch.start < lo || ch.end > hi {
                    continue;
                }
                let inner = pieces(tree, c, 0, ch.text.len(), findings, by_node, kids)?;
                if ch.map.is_none() {
                    ps.push((ch.start, ch.end, crate::layers::b64_encode(&apply(&ch.text, inner), &ch.style)));
                } else if ch.codec == Codec::YamlScalar && ch.style.ystyle == 'p' {
                    ps.push((ch.start, ch.end, yaml::encode_plain(&ch.style, &apply(&ch.text, inner))));
                } else {
                    for (s, e, t) in inner {
                        let (a, b) = ch.enc_span(s, e);
                        ps.push((ch.start + a, ch.start + b, encode_piece(tree, c, &t)?));
                    }
                }
            }
            Ok(ps)
        }
        let ps = pieces(tree, node, lo, hi, findings, &by_node, &kids)?;
        Ok(apply(&tree.nodes[node].text[lo..hi], ps.into_iter().map(|(s, e, t)| (s - lo, e - lo, t)).collect()))
    }

    // --- reports ---

    pub fn finding_json(&self, it: &Iter, f: &Finding) -> Value {
        let tree = &it.tree;
        let mut chain = vec![];
        let mut n = f.node;
        while let Some(p) = tree.nodes[n].parent {
            chain.push(n);
            n = p;
        }
        let path: Vec<Value> = chain
            .iter()
            .rev()
            .map(|&n| {
                let node = &tree.nodes[n];
                let p = node.parent.unwrap();
                let rng = if tree.nodes[p].parent.is_none() { json!([it.bytes_at(node.start), it.bytes_at(node.end)]) } else { json!([node.start, node.end]) };
                let mut m = Map::new();
                m.insert("codec".into(), json!(node.codec.name()));
                m.insert("range".into(), rng);
                if let Some(at) = &node.at {
                    m.insert("at".into(), json!(at));
                }
                Value::Object(m)
            })
            .collect();
        let pattern = self.catalog.patterns[f.pattern].id.clone();
        let (s, e) = if tree.nodes[f.node].parent.is_none() { (it.bytes_at(f.start), it.bytes_at(f.end)) } else { (f.start, f.end) };
        json!({"type": "finding", "category": self.catalog.categories[f.category], "pattern": pattern, "level": tree.nodes[f.node].level,
               "source": [it.bytes_at(f.src.0), it.bytes_at(f.src.1)], "path": path, "span": [s, e]})
    }

    pub fn unresolved_json(&self, it: &Iter, u: &Unresolved) -> Value {
        let mut m = Map::new();
        m.insert("type".into(), json!("unresolved"));
        m.insert("reason".into(), json!(u.reason));
        m.insert("source".into(), json!([it.bytes_at(u.src.0), it.bytes_at(u.src.1)]));
        if let Some(c) = u.category {
            m.insert("category".into(), json!(self.catalog.categories[c]));
        }
        Value::Object(m)
    }

    // --- modes ---

    pub fn detect<R: Read>(&mut self, input: R, fmt: Codec, mut emit: impl FnMut(Value) -> Result<(), String>) -> Result<Value, String> {
        let (mut nf, mut nu) = (0, 0);
        self.iterate(input, fmt, |eng, it| {
            for f in &it.findings {
                nf += 1;
                emit(eng.finding_json(&it, f))?;
            }
            for u in &it.unresolved {
                nu += 1;
                emit(eng.unresolved_json(&it, u))?;
            }
            Ok(true)
        })?;
        let summary = json!({"type": "summary", "status": if nu > 0 { "incomplete" } else { "complete" }, "findings": nf, "unresolved": nu,
                             "warnings": ["the Rust implementation has no S1 backend: only catalog patterns were applied"]});
        emit(summary.clone())?;
        Ok(summary)
    }

    /// Mask `input` into `out`. Finding records are built only when `records_wanted` (unresolved ones always).
    pub fn mask<R: Read, W: Write>(&mut self, input: R, out: &mut W, fmt: Codec, records_wanted: bool) -> Result<(Value, Vec<Value>), String> {
        let mut records = vec![];
        let (mut nf, mut nu, mut stopped) = (0, 0, false);
        self.iterate(input, fmt, |eng, it| {
            let mut ok: Vec<(Finding, String)> = vec![];
            let mut unres = it.unresolved.clone();
            for f in &it.findings {
                let text = it.tree.nodes[f.node].text[f.start..f.end].to_string();
                eng.replacer.avoid.insert(text);
                let mut why = eng.blocked(&it.tree, f).map(String::from);
                let mut repl = None;
                if why.is_none() {
                    let t = eng.repl(&it.tree, f)?;
                    match Self::check_encodable(&it.tree, f, t.clone()) {
                        Ok(()) => repl = Some(t),
                        Err(e) => why = Some(e.0),
                    }
                }
                match (why, repl) {
                    (Some(w), _) => unres.push(Unresolved { reason: w, src: f.src, category: Some(f.category), node: Some(f.node) }),
                    (None, Some(t)) => ok.push((f.clone(), t)),
                    _ => {}
                }
            }
            let text = Self::render(&it.tree, 0, it.lb, it.end, &ok).map_err(|e| e.0)?;
            if fmt != Codec::Text && !ok.is_empty() {
                let before = &it.tree.nodes[0].text[it.lb..it.end];
                let same = matches!((structure(&text, fmt, &eng.config), structure(before, fmt, &eng.config)), (Ok(a), Ok(b)) if a == b);
                if !same {
                    unres.push(Unresolved { reason: "output failed structural validation".into(), src: (it.lb, it.end), category: None, node: None });
                }
            }
            nf += ok.len();
            if records_wanted {
                records.extend(ok.iter().map(|(f, _)| eng.finding_json(&it, f)));
            }
            for u in &unres {
                nu += 1;
                records.push(eng.unresolved_json(&it, u));
            }
            if !unres.is_empty() && !eng.config.partial {
                stopped = true;
                return Ok(false);
            }
            out.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
            Ok(true)
        })?;
        let summary = json!({"type": "summary", "status": if nu > 0 { "incomplete" } else { "complete" }, "findings": nf, "unresolved": nu,
                             "output": if stopped { "stopped" } else { "written" }, "warnings": self.replacer.warnings});
        records.push(summary.clone());
        Ok((summary, records))
    }
}

fn push_down(tree: &Tree, f: &mut Finding) {
    let (mut node, mut s, mut e) = (f.node, f.start, f.end);
    loop {
        let kids = &tree.nodes[node].children;
        let i = kids.partition_point(|&c| tree.nodes[c].start <= s).saturating_sub(1);
        let hit = kids[i.min(kids.len())..].iter().take(2).copied().find(|&c| tree.nodes[c].start < e && s < tree.nodes[c].end);
        let Some(h) = hit else { break };
        let ch = &tree.nodes[h];
        let m = if ch.start <= s && e <= ch.end { ch.from_parent(s, e) } else { None };
        match m {
            None => {
                f.straddle = true;
                break;
            }
            Some((a, b)) => {
                node = h;
                s = a;
                e = b;
            }
        }
    }
    f.node = node;
    f.start = s;
    f.end = e;
}
