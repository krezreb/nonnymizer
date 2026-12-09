//! Nested encodings: detect, decode and re-encode layers of a document. Mirrors nonnymizer/layers.py.
//!
//! Offsets are byte offsets. Segment codecs keep, for every decoded character, where its encoding starts (and
//! optionally ends) in the parent region, so edits splice into the original bytes.

use crate::entities;
use regex::Regex;
use serde_json::Value;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::sync::OnceLock;

const CODECS: &str = include_str!("../../nonnymizer/codecs.json");

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Codec {
    Text,
    Jsonl,
    Sql,
    Json,
    Yaml,
    JsonString,
    YamlScalar,
    SqlString,
    SqlComment,
    Base64,
    Url,
    Html,
}

impl Codec {
    pub fn name(self) -> &'static str {
        match self {
            Codec::Text => "text",
            Codec::Jsonl => "jsonl",
            Codec::Sql => "sql",
            Codec::Json => "json",
            Codec::Yaml => "yaml",
            Codec::JsonString => "json_string",
            Codec::YamlScalar => "yaml_scalar",
            Codec::SqlString => "sql_string",
            Codec::SqlComment => "sql_comment",
            Codec::Base64 => "base64",
            Codec::Url => "url",
            Codec::Html => "html_entities",
        }
    }

    fn def(self) -> &'static Value {
        static DEFS: OnceLock<HashMap<String, Value>> = OnceLock::new();
        let defs = DEFS.get_or_init(|| {
            let v: Value = serde_json::from_str(CODECS).expect("embedded codecs.json");
            v["codecs"].as_array().unwrap().iter().map(|c| (c["id"].as_str().unwrap().to_string(), c.clone())).collect()
        });
        &defs[self.name()]
    }

    pub fn priority(self) -> i64 {
        static P: OnceLock<HashMap<Codec, i64>> = OnceLock::new();
        let all = [Codec::JsonString, Codec::YamlScalar, Codec::SqlString, Codec::SqlComment, Codec::Base64, Codec::Url, Codec::Html];
        *P.get_or_init(|| all.iter().map(|c| (*c, c.def()["priority"].as_i64().unwrap_or(100))).collect()).get(&self).unwrap_or(&100)
    }

    /// A content encoding (url, base64, html entities), not a format container (JSON, YAML, SQL strings).
    pub fn transform(self) -> bool {
        self.def()["kind"].as_str() == Some("transform")
    }

    pub fn opaque(self) -> bool {
        self.def()["opaque"].as_bool().unwrap_or(false)
    }

    fn detect_cfg(self, key: &str) -> f64 {
        self.def()["detect"][key].as_f64().unwrap_or(0.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Dialect {
    #[default]
    Ansi,
    Postgres,
    Mysql,
    Sqlite,
}

impl Dialect {
    pub fn parse(s: &str) -> Option<Dialect> {
        match s {
            "ansi" => Some(Dialect::Ansi),
            "postgres" => Some(Dialect::Postgres),
            "mysql" => Some(Dialect::Mysql),
            "sqlite" => Some(Dialect::Sqlite),
            _ => None,
        }
    }
}

#[derive(Clone, Default, Debug)]
pub struct Style {
    // yaml
    pub ystyle: char, // 'p' plain, '\'' single, '"' double, '|' literal, '>' folded
    pub flow: bool,
    pub indent: usize,
    pub scan_only: bool,
    // url
    pub plus: bool,
    pub lower: bool,
    // base64
    pub urlsafe: bool,
    pub padded: bool,
    pub width: usize,
    pub eol: String,
    pub b64indent: String,
    // sql
    pub quote: String,
    pub backslash: bool,
    pub dollar: bool,
    pub dialect: Dialect,
    pub line_comment: bool,
}

/// Per decoded character: decoded byte start, raw start, and optionally raw end (relative to the region).
#[derive(Clone, Debug)]
pub struct SegMap {
    pub dpos: Vec<usize>,   // n + 1 entries
    pub rstart: Vec<usize>, // n + 1 entries
    pub rend: Option<Vec<usize>>,
}

impl SegMap {
    fn idx(&self, d: usize) -> Option<usize> {
        self.dpos.binary_search(&d).ok()
    }
}

#[derive(Debug)]
pub struct Node {
    pub text: String,
    pub codec: Codec,
    pub level: usize,
    pub parent: Option<usize>,
    pub start: usize,
    pub end: usize,
    pub map: Option<SegMap>,
    pub style: Style,
    pub at: Option<String>,
    pub key: bool,
    pub children: Vec<usize>,
    pub safe: Vec<usize>,
    seen: OnceCell<HashMap<char, String>>,
}

impl Node {
    pub fn new(text: String, codec: Codec) -> Node {
        Node { text, codec, level: 0, parent: None, start: 0, end: 0, map: None, style: Style::default(), at: None, key: false, children: vec![], safe: vec![], seen: OnceCell::new() }
    }

    fn child(parent: &Node, pidx: usize, s: usize, e: usize, text: String, codec: Codec, map: Option<SegMap>, style: Style) -> Node {
        let mut n = Node::new(text, codec);
        n.level = parent.level + 1;
        n.parent = Some(pidx);
        n.start = s;
        n.end = e;
        n.map = map;
        n.style = style;
        n
    }

    /// Encoded extent of decoded [s, e), relative to the region.
    pub fn enc_span(&self, s: usize, e: usize) -> (usize, usize) {
        let m = self.map.as_ref().unwrap();
        let (i, j) = (m.idx(s).unwrap(), m.idx(e).unwrap());
        let end = match &m.rend {
            Some(r) if j > i => r[j - 1],
            _ => m.rstart[j],
        };
        (m.rstart[i], end)
    }

    pub fn to_parent(&self, s: usize, e: usize) -> (usize, usize) {
        if self.map.is_none() {
            return (self.start, self.end);
        }
        let (a, b) = self.enc_span(s, e);
        (self.start + a, self.start + b)
    }

    /// Map a parent span inside this region to decoded offsets, or None if it does not align.
    pub fn from_parent(&self, s: usize, e: usize) -> Option<(usize, usize)> {
        let m = self.map.as_ref()?;
        let n = m.dpos.len() - 1;
        let (rs, re) = (s.checked_sub(self.start)?, e.checked_sub(self.start)?);
        let i = m.rstart[..n].partition_point(|&x| x < rs);
        if i >= n || m.rstart[i] != rs {
            return None;
        }
        let ends: &[usize] = match &m.rend {
            Some(r) => r,
            None => &m.rstart[1..],
        };
        let k = ends.partition_point(|&x| x <= re);
        if k == 0 || ends[k - 1] != re {
            return None;
        }
        let j = k;
        (i < j).then(|| (m.dpos[i], m.dpos[j]))
    }
}

pub struct Tree {
    pub nodes: Vec<Node>,
}

impl Tree {
    pub fn walk(&self) -> Vec<usize> {
        let mut out = vec![];
        let mut stack = vec![0];
        while let Some(i) = stack.pop() {
            out.push(i);
            stack.extend(self.nodes[i].children.iter().rev());
        }
        out
    }

    pub fn src(&self, mut n: usize, mut s: usize, mut e: usize) -> (usize, usize) {
        while let Some(p) = self.nodes[n].parent {
            (s, e) = self.nodes[n].to_parent(s, e);
            n = p;
        }
        (s, e)
    }

    pub fn top(&self, mut n: usize) -> usize {
        while let Some(p) = self.nodes[n].parent {
            if self.nodes[p].parent.is_none() {
                return n;
            }
            n = p;
        }
        n
    }
}

struct Seg {
    text: String,
    dpos: Vec<usize>,
    rstart: Vec<usize>,
}

impl Seg {
    fn new() -> Seg {
        Seg { text: String::new(), dpos: vec![], rstart: vec![] }
    }
    fn push(&mut self, c: char, raw: usize) {
        self.dpos.push(self.text.len());
        self.rstart.push(raw);
        self.text.push(c);
    }
    fn finish(mut self, raw_len: usize) -> (String, SegMap) {
        self.dpos.push(self.text.len());
        self.rstart.push(raw_len);
        (self.text, SegMap { dpos: self.dpos, rstart: self.rstart, rend: None })
    }
}

fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn py_isprintable(c: char) -> bool {
    c == ' ' || !(c.is_control() || c.is_whitespace() || matches!(c as u32, 0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB | 0xE000..=0xF8FF))
}

// --- json strings ---

fn ptr(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn str_end(b: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    while b[j] != b'"' {
        j += if b[j] == b'\\' { 2 } else { 1 };
    }
    j + 1
}

fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

/// Collect (start, end, pointer, is_key) for string contents of the valid JSON value at text[i..].
fn scan_json(text: &str, mut i: usize, path: &str, out: &mut Vec<(usize, usize, String, bool)>) -> usize {
    let b = text.as_bytes();
    while is_ws(b[i]) {
        i += 1;
    }
    match b[i] {
        b'{' => {
            i += 1;
            loop {
                while is_ws(b[i]) || b[i] == b',' {
                    i += 1;
                }
                if b[i] == b'}' {
                    return i + 1;
                }
                let j = str_end(b, i);
                let key: String = serde_json::from_str(&text[i..j]).unwrap_or_default();
                let at = format!("{path}/{}", ptr(&key));
                out.push((i + 1, j - 1, at.clone(), true));
                i = j;
                while is_ws(b[i]) || b[i] == b':' {
                    i += 1;
                }
                i = scan_json(text, i, &at, out);
            }
        }
        b'[' => {
            i += 1;
            let mut k = 0;
            loop {
                while is_ws(b[i]) || b[i] == b',' {
                    i += 1;
                }
                if b[i] == b']' {
                    return i + 1;
                }
                i = scan_json(text, i, &format!("{path}/{k}"), out);
                k += 1;
            }
        }
        b'"' => {
            let j = str_end(b, i);
            out.push((i + 1, j - 1, path.to_string(), false));
            j
        }
        _ => {
            while i < b.len() && !matches!(b[i], b',' | b']' | b'}' | b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            }
            i
        }
    }
}

fn hex(s: &str) -> Option<u32> {
    u32::from_str_radix(s, 16).ok()
}

fn decode_json_string(raw: &str) -> (String, SegMap) {
    let mut seg = Seg::new();
    let b = raw.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if b[i] != b'\\' {
            let c = raw[i..].chars().next().unwrap();
            seg.push(c, i);
            i += c.len_utf8();
        } else if b[i + 1] == b'u' {
            let mut cp = hex(&raw[i + 2..i + 6]).unwrap_or(0xFFFD);
            let mut n = 6;
            if (0xD800..0xDC00).contains(&cp) && raw.get(i + 6..i + 8) == Some("\\u") {
                if let Some(lo) = raw.get(i + 8..i + 12).and_then(hex) {
                    if (0xDC00..0xE000).contains(&lo) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        n = 12;
                    }
                }
            }
            seg.push(char::from_u32(cp).unwrap_or('\u{FFFD}'), i);
            i += n;
        } else {
            let c = match b[i + 1] {
                b'b' => '\x08',
                b'f' => '\x0c',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                o => o as char,
            };
            seg.push(c, i);
            i += 2;
        }
    }
    seg.finish(raw.len())
}

fn json_children(tree: &Tree, pidx: usize, s: usize, out: &mut Vec<Node>) {
    let node = &tree.nodes[pidx];
    let mut found = vec![];
    scan_json(&node.text, s, "", &mut found);
    for (cs, ce, at, is_key) in found {
        let (text, map) = decode_json_string(&node.text[cs..ce]);
        let mut c = Node::child(node, pidx, cs, ce, text, Codec::JsonString, Some(map), Style::default());
        c.at = Some(at);
        c.key = is_key;
        out.push(c);
    }
}

pub fn json_value_end(text: &str, i: usize) -> Option<usize> {
    let mut it = serde_json::Deserializer::from_str(&text[i..]).into_iter::<serde::de::IgnoredAny>();
    match it.next() {
        Some(Ok(_)) => Some(i + it.byte_offset()),
        _ => None,
    }
}

pub fn detect_json(tree: &Tree, pidx: usize, whole: bool) -> Result<Vec<Node>, String> {
    let text = &tree.nodes[pidx].text;
    let mut out = vec![];
    if whole {
        serde_json::from_str::<serde::de::IgnoredAny>(text).map_err(|e| e.to_string())?;
        json_children(tree, pidx, 0, &mut out);
        return Ok(out);
    }
    let t = text.trim_matches(|c| " \t\r\n".contains(c));
    if t.len() > 1 && t.starts_with('"') && t.ends_with('"') && t.contains('\\') && serde_json::from_str::<String>(t).is_ok() {
        json_children(tree, pidx, 0, &mut out); // a whole JSON string literal: double json_encode
        return Ok(out);
    }
    let mut from = 0;
    while let Some(off) = text[from..].find('{') {
        let i = from + off;
        match json_value_end(text, i) {
            Some(end) => {
                json_children(tree, pidx, i, &mut out);
                from = end;
            }
            None => from = i + 1,
        }
    }
    Ok(out)
}

pub fn encode_json_char(c: char, out: &mut String) {
    match c {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\x08' => out.push_str("\\b"),
        '\x0c' => out.push_str("\\f"),
        c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
        c => out.push(c),
    }
}

pub fn detect_jsonl(tree: &Tree, pidx: usize, notes: &mut Vec<(Node, String)>) -> Vec<Node> {
    let text = &tree.nodes[pidx].text;
    let mut out = vec![];
    let mut pos = 0;
    while pos < text.len() {
        let end = text[pos..].find('\n').map_or(text.len(), |k| pos + k + 1);
        let line = &text[pos..end];
        if !line.trim().is_empty() {
            if serde_json::from_str::<serde::de::IgnoredAny>(line).is_ok() {
                json_children(tree, pidx, pos, &mut out);
            } else {
                let n = Node::child(&tree.nodes[pidx], pidx, pos, end, line.to_string(), Codec::JsonString, None, Style::default());
                notes.push((n, "line is not valid JSON".into()));
            }
        }
        pos = end;
    }
    out
}

// --- url ---

fn url_stop(c: char) -> bool {
    " \t\r\n\x0c\x0b\"'<>\\`{}|^".contains(c) || py_isspace(c)
}

fn html_stop(c: char) -> bool {
    "<>\"'\r\n".contains(c) // a run spans spaces, so a decoded phrase ("José García") is one node
}

/// Maximal runs of non-stop characters that contain an anchor match.
fn runs(text: &str, anchor: &Regex, stop: fn(char) -> bool) -> Vec<(usize, usize)> {
    let mut out = vec![];
    let mut end = 0;
    for m in anchor.find_iter(text) {
        if m.start() < end {
            continue;
        }
        let mut s = m.start();
        end = m.end();
        while let Some(c) = text[..s].chars().next_back() {
            if stop(c) {
                break;
            }
            s -= c.len_utf8();
        }
        while let Some(c) = text[end..].chars().next() {
            if stop(c) {
                break;
            }
            end += c.len_utf8();
        }
        out.push((s, end));
    }
    out
}

fn hexbyte(raw: &[u8], i: usize) -> Option<u8> {
    if raw.get(i) == Some(&b'%') && i + 3 <= raw.len() && raw[i + 1].is_ascii_hexdigit() && raw[i + 2].is_ascii_hexdigit() {
        u8::from_str_radix(std::str::from_utf8(&raw[i + 1..i + 3]).ok()?, 16).ok()
    } else {
        None
    }
}

/// The character the valid UTF-8 escape at raw[i..] encodes and the escape's length.
fn url_char(b: &[u8], i: usize) -> Option<(char, usize)> {
    let need = match hexbyte(b, i)? {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => return None,
    };
    let mut bs = vec![];
    for k in 0..need {
        bs.push(hexbyte(b, i + 3 * k)?);
    }
    Some((std::str::from_utf8(&bs).ok()?.chars().next()?, 3 * need))
}

/// A '%' that starts no valid escape stays a literal character, as WHATWG percent-decoding leaves it.
fn decode_url(raw: &str, plus: bool) -> (String, SegMap) {
    let b = raw.as_bytes();
    let mut seg = Seg::new();
    let mut i = 0;
    while i < raw.len() {
        if let Some((c, n)) = if b[i] == b'%' { url_char(b, i) } else { None } {
            seg.push(c, i);
            i += n;
        } else {
            let c = raw[i..].chars().next().unwrap();
            seg.push(if plus && c == '+' { ' ' } else { c }, i);
            i += c.len_utf8();
        }
    }
    seg.finish(raw.len())
}

fn detect_url(tree: &Tree, pidx: usize) -> Vec<Node> {
    static ANCHOR: OnceLock<Regex> = OnceLock::new();
    let anchor = ANCHOR.get_or_init(|| Regex::new(r"%[0-9A-Fa-f]{2}").unwrap());
    let node = &tree.nodes[pidx];
    let mut out = vec![];
    for (s, e) in runs(&node.text, anchor, url_stop) {
        let raw = &node.text[s..e];
        let plus = raw.contains('+') && !raw.contains("%20");
        let (text, map) = decode_url(raw, plus);
        if text != raw {
            let hexes: Vec<&str> = anchor.find_iter(raw).map(|m| m.as_str()).collect();
            let lower = hexes.iter().any(|h| *h != h.to_uppercase()) && !hexes.iter().any(|h| *h != h.to_lowercase());
            out.push(Node::child(node, pidx, s, e, text, Codec::Url, Some(map), Style { plus, lower, ..Style::default() }));
        }
    }
    out
}

fn encode_url_char(c: char, st: &Style, out: &mut String) {
    if c.is_ascii_alphanumeric() || "-._~".contains(c) {
        out.push(c);
    } else if c == ' ' && st.plus {
        out.push('+');
    } else {
        let mut buf = [0u8; 4];
        for b in c.encode_utf8(&mut buf).bytes() {
            out.push_str(&if st.lower { format!("%{b:02x}") } else { format!("%{b:02X}") });
        }
    }
}

// --- html entities ---

fn entity_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"&(?:#([0-9]{1,7})|#[xX]([0-9A-Fa-f]{1,6})|([A-Za-z][A-Za-z0-9]{1,31}));").unwrap())
}

fn decode_html(raw: &str) -> (String, SegMap) {
    static ANCH: OnceLock<Regex> = OnceLock::new();
    let anch = ANCH.get_or_init(|| Regex::new(&format!("^(?:{})", entity_re().as_str())).unwrap());
    let mut seg = Seg::new();
    let mut i = 0;
    while i < raw.len() {
        let mut done = false;
        if raw.as_bytes()[i] == b'&' {
            if let Some(c) = anch.captures(&raw[i..]) {
                let val: Option<String> = if let Some(d) = c.get(1) {
                    d.as_str().parse::<u32>().ok().and_then(char::from_u32).map(String::from)
                } else if let Some(h) = c.get(2) {
                    hex(h.as_str()).and_then(char::from_u32).map(String::from)
                } else {
                    entities::lookup(c.get(3).unwrap().as_str()).map(String::from)
                };
                if let Some(v) = val.filter(|v| !v.is_empty()) {
                    for ch in v.chars() {
                        seg.push(ch, i);
                    }
                    i += c.get(0).unwrap().end();
                    done = true;
                }
            }
        }
        if !done {
            let ch = raw[i..].chars().next().unwrap();
            seg.push(ch, i);
            i += ch.len_utf8();
        }
    }
    seg.finish(raw.len())
}

fn detect_html(tree: &Tree, pidx: usize) -> Vec<Node> {
    let node = &tree.nodes[pidx];
    let mut out = vec![];
    for (s, e) in runs(&node.text, entity_re(), html_stop) {
        let (text, map) = decode_html(&node.text[s..e]);
        if text != node.text[s..e] {
            out.push(Node::child(node, pidx, s, e, text, Codec::Html, Some(map), Style::default()));
        }
    }
    out
}

fn encode_html_char(c: char, out: &mut String) {
    match c {
        '&' => out.push_str("&amp;"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        '"' => out.push_str("&quot;"),
        '\'' => out.push_str("&#39;"),
        c => out.push(c),
    }
}

// --- base64 ---

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_alpha(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'_' | b'-')
}

fn b64_decode(body: &str, urlsafe: bool) -> Option<Vec<u8>> {
    let (mut acc, mut bits, mut out) = (0u32, 0, vec![]);
    for c in body.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' if !urlsafe => 62,
            b'/' if !urlsafe => 63,
            b'-' if urlsafe => 62,
            b'_' if urlsafe => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

pub fn b64_encode(text: &str, st: &Style) -> String {
    let data = text.as_bytes();
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        for k in 0..4 {
            if k <= chunk.len() {
                s.push(STD[((n >> (18 - 6 * k)) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    if st.urlsafe {
        s = s.replace('+', "-").replace('/', "_");
    }
    if !st.padded {
        s = s.trim_end_matches('=').to_string();
    }
    if st.width > 0 {
        let sep = format!("{}{}", st.eol, st.b64indent);
        let parts: Vec<&str> = s.as_bytes().chunks(st.width).map(|c| std::str::from_utf8(c).unwrap()).collect();
        s = parts.join(&sep);
    }
    s
}

fn b64_try(raw: &str, flat: &str, width: usize, eol: &str, indent: &str) -> Option<(String, Style)> {
    let has_std = flat.contains(['+', '/']);
    let has_url = flat.contains(['-', '_']);
    let body = flat.trim_end_matches('=');
    if (has_std && has_url) || body.len() % 4 == 1 || (flat != body && flat.len() % 4 != 0) {
        return None;
    }
    let min = Codec::Base64.detect_cfg("min_length") as usize;
    let min_unpadded = Codec::Base64.detect_cfg("min_length_unpadded") as usize;
    if flat.len() < min || (flat == body && body.len() % 4 != 0 && body.len() < min_unpadded) {
        return None;
    }
    let style = Style {
        urlsafe: has_url,
        padded: flat != body || (!has_url && body.len() % 4 == 0),
        width,
        eol: eol.into(),
        b64indent: indent.into(),
        ..Style::default()
    };
    let data = b64_decode(body, has_url)?;
    let text = String::from_utf8(data).ok()?;
    let n = text.chars().count();
    let printable = text.chars().filter(|&c| py_isprintable(c) || "\t\r\n".contains(c)).count();
    if text.is_empty() || (printable as f64) < Codec::Base64.detect_cfg("min_printable_ratio") * n as f64 {
        return None;
    }
    (b64_encode(&text, &style) == raw).then_some((text, style))
}

fn detect_base64(tree: &Tree, pidx: usize) -> Vec<Node> {
    static LINE: OnceLock<Regex> = OnceLock::new();
    let line_re = LINE.get_or_init(|| Regex::new(r"(?m)^([ \t]*)([A-Za-z0-9+/_-]{4,}={0,2})[ \t]*(\r?\n|\z)").unwrap());
    let node = &tree.nodes[pidx];
    let text = &node.text;
    let mut out = vec![];
    let mut taken: Vec<(usize, usize)> = vec![];
    // find_iter is much cheaper than captures_iter; capture groups only for the (rare) matching lines
    let lines: Vec<regex::Captures> = line_re.find_iter(text).filter_map(|m| line_re.captures_at(text, m.start()).filter(|c| c.get(0).unwrap().start() == m.start())).collect();
    let mut k = 0;
    while k < lines.len() {
        let first = &lines[k];
        let width = first.get(2).unwrap().len();
        let mut j = k + 1;
        while j < lines.len()
            && lines[j].get(0).unwrap().start() == lines[j - 1].get(0).unwrap().end()
            && lines[j].get(1).unwrap().as_str() == first.get(1).unwrap().as_str()
            && lines[j - 1].get(2).unwrap().len() == width
            && !lines[j - 1].get(2).unwrap().as_str().contains('=')
            && lines[j].get(2).unwrap().len() <= width
        {
            j += 1;
        }
        if j - k >= 2 {
            let (s, e) = (first.get(2).unwrap().start(), lines[j - 1].get(2).unwrap().end());
            let flat: String = lines[k..j].iter().map(|l| l.get(2).unwrap().as_str()).collect();
            if let Some((t, st)) = b64_try(&text[s..e], &flat, width, first.get(3).unwrap().as_str(), first.get(1).unwrap().as_str()) {
                out.push(Node::child(node, pidx, s, e, t, Codec::Base64, None, st));
                taken.push((s, e));
                k = j;
                continue;
            }
        }
        k += 1;
    }
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b64_alpha(b[i]) && (i == 0 || !b64_alpha(b[i - 1])) {
            let mut r = i;
            while r < b.len() && b64_alpha(b[r]) {
                r += 1;
            }
            let mut eq = r;
            while eq < b.len() && b[eq] == b'=' {
                eq += 1;
            }
            let after_ok = eq == r || eq >= b.len() || !b64_alpha(b[eq]);
            if r - i >= 16 && eq - r <= 2 && after_ok && !taken.iter().any(|&(s, e)| s <= i && i < e) {
                let raw = &text[i..eq];
                if let Some((t, mut st)) = b64_try(raw, raw, 0, "\n", "") {
                    st.width = 0;
                    out.push(Node::child(node, pidx, i, eq, t, Codec::Base64, None, st));
                }
            }
            i = eq.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

// --- sql ---

pub struct SqlLit {
    pub start: usize,
    pub end: usize,
    pub style: Style,
    pub comment: bool,
}

/// String literals and comments, and safe cut points (just after a top-level ';' and its newline).
pub fn sql_tokens(text: &str, dialect: Dialect) -> (Vec<SqlLit>, Vec<usize>) {
    static DOLLAR: OnceLock<Regex> = OnceLock::new();
    let dollar = DOLLAR.get_or_init(|| Regex::new(r"^\$([A-Za-z_][A-Za-z0-9_]*)?\$").unwrap());
    let b = text.as_bytes();
    let n = b.len();
    let (mut lits, mut safe, mut i) = (vec![], vec![], 0);
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    while i < n {
        let c = b[i];
        if !matches!(c, b'\'' | b'"' | b'`' | b'[' | b'-' | b'#' | b'/' | b'$' | b';') {
            i += 1;
            continue;
        }
        if c == b'\'' || (c == b'"' && dialect == Dialect::Mysql) {
            let mut prev = text[..i].chars().rev();
            let (p1, p2) = (prev.next(), prev.next());
            let bs = dialect == Dialect::Mysql || (dialect == Dialect::Postgres && matches!(p1, Some('e') | Some('E')) && !word(p2));
            let mut j = i + 1;
            while j < n {
                if bs && b[j] == b'\\' {
                    j += 2;
                } else if b[j] == c {
                    if b.get(j + 1) != Some(&c) {
                        break;
                    }
                    j += 2;
                } else {
                    j += 1;
                }
            }
            if j >= n {
                break;
            }
            let style = Style { quote: (c as char).to_string(), backslash: bs, dialect, ..Style::default() };
            lits.push(SqlLit { start: i + 1, end: j, style, comment: false });
            i = j + 1;
        } else if c == b'"' || c == b'`' || (c == b'[' && dialect == Dialect::Sqlite) {
            let close = if c == b'[' { b']' } else { c };
            let mut j = text[i + 1..].find(close as char).map(|k| i + 1 + k);
            while let Some(jj) = j {
                if close != b']' && b.get(jj + 1) == Some(&close) {
                    j = text[jj + 2..].find(close as char).map(|k| jj + 2 + k);
                } else {
                    break;
                }
            }
            match j {
                None => break,
                Some(jj) => i = jj + 1,
            }
        } else if (text[i..].starts_with("--") && (dialect != Dialect::Mysql || matches!(b.get(i + 2), None | Some(b' ' | b'\t' | b'\r' | b'\n')))) || (c == b'#' && dialect == Dialect::Mysql) {
            match text[i..].find('\n') {
                None => break,
                Some(k) => {
                    let j = i + k;
                    let body = i + if c == b'#' { 1 } else { 2 };
                    lits.push(SqlLit { start: body, end: j, style: Style { line_comment: true, ..Style::default() }, comment: true });
                    i = j + 1;
                }
            }
        } else if text[i..].starts_with("/*") {
            let (mut depth, mut j) = (1, i + 2);
            while depth > 0 && j < n {
                if text[j..].starts_with("*/") {
                    depth -= 1;
                    j += 2;
                } else if dialect == Dialect::Postgres && text[j..].starts_with("/*") {
                    depth += 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            if depth > 0 {
                break;
            }
            lits.push(SqlLit { start: i + 2, end: j - 2, style: Style::default(), comment: true });
            i = j;
        } else if c == b'$' && dialect == Dialect::Postgres && !word(text[..i].chars().next_back()) && dollar.is_match(&text[i..]) {
            let tag = dollar.find(&text[i..]).unwrap().as_str().to_string();
            let body = i + tag.len();
            match text[body..].find(&tag) {
                None => break,
                Some(k) => {
                    let j = body + k;
                    lits.push(SqlLit { start: body, end: j, style: Style { quote: tag.clone(), dollar: true, dialect, ..Style::default() }, comment: false });
                    i = j + tag.len();
                }
            }
        } else if c == b';' {
            let mut j = i + 1;
            if text[j..].starts_with("\r\n") {
                j += 2;
            } else if text[j..].starts_with('\n') {
                j += 1;
            }
            safe.push(j);
            i = j;
        } else {
            i += 1;
        }
    }
    (lits, safe)
}

fn decode_sql(raw: &str, st: &Style) -> (String, SegMap) {
    let mut seg = Seg::new();
    if st.dollar {
        for (i, c) in raw.char_indices() {
            seg.push(c, i);
        }
        return seg.finish(raw.len());
    }
    let q = st.quote.as_bytes()[0];
    let pg = st.dialect == Dialect::Postgres;
    let b = raw.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        let c = raw[i..].chars().next().unwrap();
        if st.backslash && c == '\\' && i + 1 < raw.len() {
            let d = raw[i + 1..].chars().next().unwrap();
            if !pg && (d == '%' || d == '_') {
                seg.push('\\', i);
                i += 1;
                continue;
            }
            let hexlen = if pg { match d { 'x' => 2, 'u' => 4, 'U' => 8, _ => 0 } } else { 0 };
            let slice: String = raw[i + 2..].chars().take(hexlen).collect();
            if hexlen > 0 && !slice.is_empty() && slice.chars().all(|c| c.is_ascii_hexdigit()) {
                seg.push(hex(&slice).and_then(char::from_u32).unwrap_or('\u{FFFD}'), i);
                i += 2 + slice.len();
            } else if pg && ('0'..='7').contains(&d) {
                let digits: String = raw[i + 1..].chars().take(3).take_while(|c| ('0'..='7').contains(c)).collect();
                seg.push(char::from_u32(u32::from_str_radix(&digits, 8).unwrap()).unwrap_or('\u{FFFD}'), i);
                i += 1 + digits.len();
            } else {
                let v = match d {
                    '0' => '\0',
                    'b' => '\x08',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'Z' => '\x1a',
                    'f' => '\x0c',
                    o => o,
                };
                seg.push(v, i);
                i += 1 + d.len_utf8();
            }
        } else if b[i] == q && b.get(i + 1) == Some(&q) {
            seg.push(q as char, i);
            i += 2;
        } else {
            seg.push(c, i);
            i += c.len_utf8();
        }
    }
    seg.finish(raw.len())
}

pub fn detect_sql(tree: &mut Tree, pidx: usize, dialect: Dialect) -> Vec<Node> {
    let (lits, safe) = sql_tokens(&tree.nodes[pidx].text, dialect);
    tree.nodes[pidx].safe = safe;
    let node = &tree.nodes[pidx];
    let mut out = vec![];
    for l in lits {
        let raw = &node.text[l.start..l.end];
        if l.comment {
            let mut seg = Seg::new();
            for (i, c) in raw.char_indices() {
                seg.push(c, i);
            }
            let (t, m) = seg.finish(raw.len());
            out.push(Node::child(node, pidx, l.start, l.end, t, Codec::SqlComment, Some(m), l.style));
        } else {
            let (t, m) = decode_sql(raw, &l.style);
            out.push(Node::child(node, pidx, l.start, l.end, t, Codec::SqlString, Some(m), l.style));
        }
    }
    out
}

/// The text with every string literal and comment emptied.
pub fn sql_skeleton(text: &str, dialect: Dialect) -> String {
    let (lits, _) = sql_tokens(text, dialect);
    let (mut out, mut pos) = (String::new(), 0);
    for l in lits {
        out.push_str(&text[pos..l.start]);
        pos = l.end;
    }
    out.push_str(&text[pos..]);
    out
}

fn encode_sql_char(c: char, st: &Style, out: &mut String) {
    if st.dollar {
        out.push(c);
    } else if st.backslash {
        match c {
            '\\' => out.push_str("\\\\"),
            c if st.quote.starts_with(c) => {
                out.push('\\');
                out.push(c);
            }
            '\0' => out.push_str("\\0"),
            '\x08' => out.push_str("\\b"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x1a' => out.push_str("\\Z"),
            c => out.push(c),
        }
    } else if st.quote.starts_with(c) {
        out.push(c);
        out.push(c);
    } else {
        out.push(c);
    }
}

// --- re-encoding ---

#[derive(Debug)]
pub struct EncodeError(pub String);

fn seen(tree: &Tree, n: usize) -> &HashMap<char, String> {
    let node = &tree.nodes[n];
    node.seen.get_or_init(|| {
        let p = &tree.nodes[node.parent.unwrap()];
        let raw = &p.text[node.start..node.end];
        let m = node.map.as_ref().unwrap();
        let mut out = HashMap::new();
        for (k, c) in node.text.chars().enumerate() {
            out.entry(c).or_insert_with(|| raw[m.rstart[k]..m.rstart[k + 1]].to_string());
        }
        out
    })
}

/// Encode `text` for insertion into a segment-mapped region, imitating the original encoding. With `span`, the
/// decoded byte range that `text` re-encodes (a Base64 block), a character is first encoded as it was inside that
/// range: Base64 padding in a URL stays %3D even where the region also has a literal '=' separator.
pub fn encode_piece(tree: &Tree, n: usize, text: &str, span: Option<(usize, usize)>) -> Result<String, EncodeError> {
    let node = &tree.nodes[n];
    match node.codec {
        Codec::YamlScalar => return crate::yaml::encode_piece(&node.style, text),
        Codec::SqlComment => {
            if text.contains('\n') || text.contains("*/") || text.contains("/*") {
                return Err(EncodeError("replacement cannot be written inside a SQL comment".into()));
            }
            return Ok(text.to_string());
        }
        _ => {}
    }
    let seen = seen(tree, n);
    let mut local: HashMap<char, &str> = HashMap::new();
    if let Some((s, e)) = span {
        let raw = &tree.nodes[node.parent.unwrap()].text[node.start..node.end];
        let m = node.map.as_ref().unwrap();
        for k in m.idx(s).unwrap()..m.idx(e).unwrap() {
            let c = node.text[m.dpos[k]..].chars().next().unwrap();
            local.entry(c).or_insert(&raw[m.rstart[k]..m.rstart[k + 1]]);
        }
    }
    let mut out = String::new();
    for c in text.chars() {
        let got = local.get(&c).copied().filter(|s| !s.is_empty());
        match got.or_else(|| seen.get(&c).map(String::as_str).filter(|s| !s.is_empty())) {
            Some(s) => out.push_str(s),
            None => match node.codec {
                Codec::SqlString => encode_sql_char(c, &node.style, &mut out),
                Codec::JsonString => encode_json_char(c, &mut out),
                Codec::Url => encode_url_char(c, &node.style, &mut out),
                Codec::Html => encode_html_char(c, &mut out),
                _ => out.push(c),
            },
        }
    }
    if node.style.dollar && out.contains(node.style.quote.as_str()) {
        return Err(EncodeError("replacement contains the dollar-quote tag".into()));
    }
    Ok(out)
}

// --- tree ---

pub type Notes = Vec<(usize, String)>;

pub fn build(text: String, fmt: Codec, max_depth: usize, max_decoded: usize, dialect: Dialect) -> Result<(Tree, Notes), String> {
    let mut tree = Tree { nodes: vec![Node::new(text, fmt)] };
    let mut notes: Notes = vec![];
    let mut pending: Vec<(Node, String)> = vec![];
    let first = match fmt {
        Codec::Json => detect_json(&tree, 0, true)?,
        Codec::Jsonl => detect_jsonl(&tree, 0, &mut pending),
        Codec::Yaml => crate::yaml::detect_yaml(&tree, 0)?,
        Codec::Sql => detect_sql(&mut tree, 0, dialect),
        _ => vec![],
    };
    for (n, why) in pending {
        tree.nodes.push(n);
        notes.push((tree.nodes.len() - 1, why));
    }
    let mut budget = max_decoded as i64;
    expand(&mut tree, 0, first, max_depth, &mut budget, &mut notes);
    Ok((tree, notes))
}

fn detect_all(tree: &Tree, n: usize) -> Vec<Node> {
    // cheap byte checks first: most string nodes are short and contain none of the anchors
    let b = tree.nodes[n].text.as_bytes();
    let mut v = if b.contains(&b'{') { detect_json(tree, n, false).unwrap_or_default() } else { vec![] };
    if b.len() >= 16 {
        v.extend(detect_base64(tree, n));
    }
    if b.contains(&b'%') {
        v.extend(detect_url(tree, n));
    }
    if b.contains(&b'&') {
        v.extend(detect_html(tree, n));
    }
    v
}

/// Whether transform region `c` replaces the transform regions `inner`, which it strictly contains: they are
/// detected again in c's decoded text, one level deeper (base64 in a URL: url, then base64). Format containers are
/// never replaced. A base64 block must decode unchanged in c, where a URL's '+' would become a space.
fn encloses(text: &str, c: &Node, inner: &[Node]) -> bool {
    if !c.codec.transform() || c.map.is_none() {
        return false;
    }
    inner.iter().all(|h| {
        h.codec.transform()
            && c.start <= h.start
            && h.end <= c.end
            && (h.start, h.end) != (c.start, c.end)
            && (h.map.is_some() || c.from_parent(h.start, h.end).is_some_and(|(i, j)| c.text[i..j] == text[h.start..h.end]))
    })
}

fn expand(tree: &mut Tree, n: usize, extra: Vec<Node>, max_depth: usize, budget: &mut i64, notes: &mut Notes) {
    if tree.nodes[n].level >= max_depth {
        if !detect_all(tree, n).is_empty() {
            notes.push((n, "maximum nesting depth reached; deeper encodings not decoded".into()));
        }
        return;
    }
    let mut cands = extra;
    if !tree.nodes[n].style.scan_only {
        cands.extend(detect_all(tree, n));
    }
    cands.sort_by_cached_key(|c| (c.codec.priority(), c.start));
    let mut accepted: Vec<Node> = vec![]; // disjoint, sorted by start
    for c in cands {
        let lo = accepted.partition_point(|a| a.end <= c.start);
        // accepted[lo..hi] overlap c; with an empty region ("" in JSON) at c.start, hi < lo, as in Python's a[lo:hi]
        let hi = accepted.partition_point(|a| a.start < c.end).max(lo);
        if lo < hi && !encloses(&tree.nodes[n].text, &c, &accepted[lo..hi]) {
            continue;
        }
        accepted.splice(lo..hi, [c]);
    }
    for c in accepted {
        *budget -= c.text.chars().count() as i64;
        tree.nodes.push(c);
        let ci = tree.nodes.len() - 1;
        if *budget < 0 {
            notes.push((ci, "decoded size limit reached; region scanned as plain text only".into()));
            continue;
        }
        tree.nodes[n].children.push(ci);
        expand(tree, ci, vec![], max_depth, budget, notes);
    }
}
