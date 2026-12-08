//! Pattern catalog: load, validate, match. Same file format, schema and validators as the Python package.

use regex::Regex;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DEFAULT_CATALOG: &str = include_str!("../../nonnymizer/patterns.json");
pub const CREDENTIALS_CATALOG: &str = include_str!("../../nonnymizer/credentials.json");
const SCHEMA: &str = include_str!("../../nonnymizer/catalog.schema.json");

#[derive(Clone, Copy, Debug)]
pub enum Validator {
    Email,
    Ipv4,
    Ipv6,
    Phone,
    Luhn,
    Iban,
    Date,
    Ssn,
}

pub struct Pattern {
    pub id: String,
    pub category: String,
    regex: Regex,
    group: Option<usize>,
    validator: Option<Validator>,
    data: Value,
}

/// Rewrite Perl classes to their ASCII meaning (RE2 semantics). Rust's regex crate makes them Unicode-aware.
pub fn ascii_classes(rx: &str) -> String {
    let chars: Vec<char> = rx.chars().collect();
    let (mut out, mut i, mut in_class, mut class_start) = (String::new(), 0, false, false);
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            let d = chars[i + 1];
            let rep = match (d, in_class) {
                ('d', false) => Some("[0-9]"),
                ('D', false) => Some("[^0-9]"),
                ('w', false) => Some("[0-9A-Za-z_]"),
                ('W', false) => Some("[^0-9A-Za-z_]"),
                ('s', false) => Some("[\\t\\n\\f\\r ]"),
                ('S', false) => Some("[^\\t\\n\\f\\r ]"),
                ('b', false) => Some("(?-u:\\b)"),
                ('B', false) => Some("(?-u:\\B)"),
                ('d', true) => Some("0-9"),
                ('D', true) => Some("[^0-9]"),
                ('w', true) => Some("0-9A-Za-z_"),
                ('W', true) => Some("[^0-9A-Za-z_]"),
                ('s', true) => Some("\\t\\n\\f\\r "),
                ('S', true) => Some("[^\\t\\n\\f\\r ]"),
                _ => None,
            };
            match rep {
                Some(r) => out.push_str(r),
                None => {
                    out.push(c);
                    out.push(d);
                }
            }
            i += 2;
            class_start = false;
            continue;
        }
        if in_class {
            if c == '[' && chars.get(i + 1) == Some(&':') {
                let rest: String = chars[i..].iter().collect();
                if let Some(end) = rest.find(":]") {
                    let n = rest[..end + 2].chars().count();
                    out.push_str(&rest[..end + 2]);
                    i += n;
                    class_start = false;
                    continue;
                }
            }
            if c == ']' && !class_start {
                in_class = false;
            }
            class_start = false;
        } else if c == '[' {
            in_class = true;
            class_start = true;
            out.push(c);
            i += 1;
            if chars.get(i) == Some(&'^') {
                out.push('^');
                i += 1;
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

pub fn portable(rx: &str) -> Result<Regex, String> {
    Regex::new(&ascii_classes(rx)).map_err(|e| e.to_string().lines().last().unwrap_or("").trim().to_string())
}

fn before(t: &str, s: usize) -> (Option<char>, Option<char>) {
    let mut it = t[..s].chars().rev();
    (it.next(), it.next())
}

fn email(t: &str, s: usize, e: usize) -> Option<usize> {
    let v = &t[s..e];
    let at = v.rfind('@')?;
    let (local, domain) = (&v[..at], &v[at + 1..]);
    if local.is_empty() || local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.iter().any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-')) {
        return None;
    }
    let last = labels.last()?;
    (last.chars().count() > 1 && last.chars().all(char::is_alphabetic)).then_some(e)
}

fn ipv4(t: &str, s: usize, e: usize) -> Option<usize> {
    let (b1, b2) = before(t, s);
    if let Some(c) = b1 {
        if c.is_alphanumeric() || c == '.' || (c == '/' && b2.is_some_and(char::is_alphanumeric)) {
            return None; // word/1.2.3.4 is a version string
        }
    }
    let mut a = t[e..].chars();
    let (a1, a2) = (a.next(), a.next());
    if a1.is_some_and(char::is_alphanumeric) || (a1 == Some('.') && a2.is_some_and(char::is_numeric)) {
        return None;
    }
    t[s..e].parse::<Ipv4Addr>().ok().map(|_| e)
}

fn ipv6(t: &str, s: usize, e: usize) -> Option<usize> {
    let (b1, _) = before(t, s);
    let a1 = t[e..].chars().next();
    if b1.is_some_and(|c| c.is_alphanumeric() || c == ':' || c == '.') || a1.is_some_and(|c| c.is_alphanumeric() || c == ':') {
        return None;
    }
    let second = t[s..e].rfind(':').map(|i| s + i);
    for end in [Some(e), second].into_iter().flatten() {
        let value = &t[s..end];
        if end <= s || value.matches(':').count() < 2 {
            continue;
        }
        if end < e {
            let port = &t[end + 1..e];
            if port.is_empty() || !port.chars().all(char::is_numeric) {
                continue;
            }
        }
        if value.parse::<Ipv6Addr>().is_ok() {
            return Some(end);
        }
    }
    None
}

fn boundary(t: &str, s: usize, e: usize, extra: &str) -> bool {
    let bad = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || extra.contains(c));
    !(bad(t[..s].chars().next_back()) || bad(t[e..].chars().next()))
}

/// Try the full span, then drop trailing groups (at separators) up to three times.
fn shorter(t: &str, s: usize, mut e: usize, seps: &str, ok: impl Fn(&str, usize) -> bool) -> Option<usize> {
    for _ in 0..4 {
        if e <= s {
            return None;
        }
        if ok(&t[s..e], e) {
            return Some(e);
        }
        let cut = t[s..e].rfind(|c| seps.contains(c)).map(|k| s + k)?;
        if cut <= s {
            return None;
        }
        e = cut;
        while e > s && seps.contains(t[..e].chars().next_back().unwrap()) {
            e -= 1;
        }
    }
    None
}

fn phone(t: &str, s: usize, e: usize) -> Option<usize> {
    if !boundary(t, s, e, "+") {
        return None;
    }
    shorter(t, s, e, " .-", |v, end| (8..=15).contains(&v.chars().filter(char::is_ascii_digit).count()) && boundary(t, s, end, "+"))
}

pub fn luhn_ok(digits: &[u8]) -> bool {
    let total: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(k, &d)| {
            let d = (d - b'0') as u32;
            if k % 2 == 1 {
                if d > 4 { d * 2 - 9 } else { d * 2 }
            } else {
                d
            }
        })
        .sum();
    total % 10 == 0
}

/// US Social Security number: area 001-899 except 666, group 01-99, serial 0001-9999; not part of a longer number.
fn ssn(t: &str, s: usize, e: usize) -> Option<usize> {
    let d: Vec<u8> = t[s..e].bytes().filter(u8::is_ascii_digit).collect();
    if d.len() != 9 || !boundary(t, s, e, "-") {
        return None;
    }
    let (area, group, serial) = (&d[..3], &d[3..5], &d[5..]);
    if area == b"000" || area == b"666" || area[0] == b'9' || group == b"00" || serial == b"0000" {
        return None;
    }
    Some(e)
}

fn luhn(t: &str, s: usize, e: usize) -> Option<usize> {
    if !boundary(t, s, e, "-.") {
        return None;
    }
    let digits: Vec<u8> = t[s..e].bytes().filter(u8::is_ascii_digit).collect();
    if !(13..=19).contains(&digits.len()) || digits.iter().all(|&d| d == digits[0]) || !luhn_ok(&digits) {
        return None;
    }
    Some(e)
}

pub fn iban_mod97(chars: impl Iterator<Item = char>) -> u32 {
    let mut r: u32 = 0;
    for c in chars {
        let v = c.to_digit(36).unwrap_or(0);
        r = if v >= 10 { (r * 100 + v) % 97 } else { (r * 10 + v) % 97 };
    }
    r
}

pub fn iban_ok(value: &str) -> bool {
    let v: String = value.chars().filter(|&c| c != ' ').collect();
    let b = v.as_bytes();
    if !(15..=34).contains(&v.len()) || !v.is_ascii() || !b[..2].iter().all(u8::is_ascii_alphabetic) || !b[2..4].iter().all(u8::is_ascii_digit) || !b.iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    iban_mod97(v[4..].chars().chain(v[..4].chars())) == 1
}

fn iban(t: &str, s: usize, e: usize) -> Option<usize> {
    if !boundary(t, s, e, "") {
        return None;
    }
    shorter(t, s, e, " ", |v, end| iban_ok(v) && boundary(t, s, end, ""))
}

fn date(t: &str, s: usize, e: usize) -> Option<usize> {
    let parts: Vec<&str> = t[s..e].split(['.', '/', '-']).collect();
    if parts.len() != 3 || !parts.iter().all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let cands = if parts[0].len() == 4 { vec![(parts[0], parts[1], parts[2])] } else { vec![(parts[2], parts[1], parts[0]), (parts[2], parts[0], parts[1])] };
    let valid = |y: &str, m: &str, d: &str| -> bool {
        let (y, m, d): (u32, u32, u32) = (y.parse().unwrap_or(0), m.parse().unwrap_or(0), d.parse().unwrap_or(0));
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        (1900..=2100).contains(&y) && (1..=12).contains(&m) && d >= 1 && d <= days[(m - 1) as usize]
    };
    cands.iter().any(|(y, m, d)| valid(y, m, d)).then_some(e)
}

impl Pattern {
    fn compile(data: &Value) -> Result<Pattern, String> {
        let id = data["id"].as_str().unwrap_or("").to_string();
        let src = data["regex"].as_str().unwrap_or("");
        let regex = portable(src).map_err(|e| format!("pattern {id:?}: regex does not compile in the portable dialect: {e}"))?;
        if regex.is_match("") {
            return Err(format!("pattern {id:?}: regex matches the empty string"));
        }
        let group = regex.capture_names().position(|n| n == Some("pii"));
        let validator = match data.get("validator").and_then(Value::as_str) {
            Some("email") => Some(Validator::Email),
            Some("ipv4") => Some(Validator::Ipv4),
            Some("ipv6") => Some(Validator::Ipv6),
            Some("phone") => Some(Validator::Phone),
            Some("luhn") => Some(Validator::Luhn),
            Some("iban") => Some(Validator::Iban),
            Some("date") => Some(Validator::Date),
            Some("ssn") => Some(Validator::Ssn),
            _ => None,
        };
        Ok(Pattern { id, category: data["category"].as_str().unwrap_or("").to_string(), regex, group, validator, data: data.clone() })
    }

    fn validate(&self, t: &str, s: usize, e: usize) -> Option<usize> {
        match self.validator {
            None => Some(e),
            Some(Validator::Email) => email(t, s, e),
            Some(Validator::Ipv4) => ipv4(t, s, e),
            Some(Validator::Ipv6) => ipv6(t, s, e),
            Some(Validator::Phone) => phone(t, s, e),
            Some(Validator::Luhn) => luhn(t, s, e),
            Some(Validator::Iban) => iban(t, s, e),
            Some(Validator::Date) => date(t, s, e),
            Some(Validator::Ssn) => ssn(t, s, e),
        }
    }

    /// Validated (start, end) byte spans. Zero-length matches are skipped.
    pub fn find_iter(&self, text: &str, out: &mut Vec<(usize, usize)>) {
        match self.group {
            None => {
                for m in self.regex.find_iter(text) {
                    if m.start() < m.end() {
                        if let Some(e) = self.validate(text, m.start(), m.end()) {
                            out.push((m.start(), e));
                        }
                    }
                }
            }
            Some(g) => {
                for c in self.regex.captures_iter(text) {
                    if let Some(m) = c.get(g) {
                        if m.start() < m.end() {
                            if let Some(e) = self.validate(text, m.start(), m.end()) {
                                out.push((m.start(), e));
                            }
                        }
                    }
                }
            }
        }
    }

    fn examples(&self, key: &str) -> Vec<String> {
        self.data["examples"][key].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default()
    }

    pub fn example_errors(&self, negative_corpus: &[String]) -> Vec<String> {
        let mut errs = vec![];
        let hit = |t: &str| {
            let mut v = vec![];
            self.find_iter(t, &mut v);
            !v.is_empty()
        };
        for ex in self.examples("match") {
            if !hit(&ex) {
                errs.push(format!("pattern {:?}: example {ex:?} should match but does not", self.id));
            }
        }
        for ex in self.examples("no_match") {
            if hit(&ex) {
                errs.push(format!("pattern {:?}: example {ex:?} should not match but does", self.id));
            }
        }
        for ex in negative_corpus {
            if hit(ex) {
                errs.push(format!("pattern {:?}: matches negative corpus entry {ex:?}", self.id));
            }
        }
        errs
    }
}

/// Minimal JSON Schema interpreter for the keywords catalog.schema.json uses.
pub fn check_schema(value: &Value, schema: &Value, root: &Value, path: &str) -> Vec<String> {
    let schema = match schema.get("$ref").and_then(Value::as_str) {
        Some(r) => &root["$defs"][r.rsplit('/').next().unwrap_or("")],
        None => schema,
    };
    if let Some(t) = schema.get("type").and_then(Value::as_str) {
        let ok = match t {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.is_i64() || value.is_u64(),
            "boolean" => value.is_boolean(),
            _ => true,
        };
        if !ok {
            return vec![format!("{path}: expected {t}")];
        }
    }
    let mut errs = vec![];
    if let Some(en) = schema.get("enum").and_then(Value::as_array) {
        if !en.contains(value) {
            errs.push(format!("{path}: must be one of {}", Value::Array(en.clone())));
        }
    }
    if let Some(s) = value.as_str() {
        if (s.chars().count() as u64) < schema.get("minLength").and_then(Value::as_u64).unwrap_or(0) {
            errs.push(format!("{path}: too short"));
        }
        if let Some(p) = schema.get("pattern").and_then(Value::as_str) {
            if !Regex::new(p).map(|r| r.is_match(s)).unwrap_or(false) {
                errs.push(format!("{path}: does not match {p}"));
            }
        }
    }
    if let Some(a) = value.as_array() {
        if let Some(min) = schema.get("minItems").and_then(Value::as_u64) {
            if (a.len() as u64) < min {
                errs.push(format!("{path}: needs at least {min} items"));
            }
        }
        let items = schema.get("items").cloned().unwrap_or(Value::Object(Default::default()));
        for (i, v) in a.iter().enumerate() {
            errs.extend(check_schema(v, &items, root, &format!("{path}[{i}]")));
        }
    }
    if let Some(o) = value.as_object() {
        let empty = serde_json::Map::new();
        let props = schema.get("properties").and_then(Value::as_object).unwrap_or(&empty);
        for k in schema.get("required").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
            if !o.contains_key(k) {
                errs.push(format!("{path}: missing {k}"));
            }
        }
        match schema.get("additionalProperties") {
            Some(Value::Bool(false)) => {
                for k in o.keys().filter(|k| !props.contains_key(*k)) {
                    errs.push(format!("{path}: unknown key {k}"));
                }
            }
            Some(extra @ Value::Object(_)) => {
                for (k, v) in o.iter().filter(|(k, _)| !props.contains_key(*k)) {
                    errs.extend(check_schema(v, extra, root, &format!("{path}.{k}")));
                }
            }
            _ => {}
        }
        for (k, v) in o {
            if let Some(ps) = props.get(k) {
                errs.extend(check_schema(v, ps, root, &format!("{path}.{k}")));
            }
        }
    }
    errs
}

/// Merge catalogs exactly like catalog.py merge().
pub fn merge(mut datas: Vec<Value>) -> Result<Value, String> {
    let mut out = datas.remove(0);
    for d in datas {
        for c in d["categories"].as_array().into_iter().flatten() {
            let cats = out["categories"].as_array_mut().unwrap();
            if !cats.contains(c) {
                cats.push(c.clone());
            }
        }
        for p in d["patterns"].as_array().into_iter().flatten() {
            let pats = out["patterns"].as_array_mut().unwrap();
            match pats.iter().find(|q| q["id"] == p["id"]) {
                None => pats.push(p.clone()),
                Some(q) if q == p => {}
                Some(_) => return Err(format!("pattern {} is defined differently in two catalogs", p["id"])),
            }
        }
        if let Some(n) = d["negative_corpus"].as_array().filter(|n| !n.is_empty()) {
            let o = out.as_object_mut().unwrap().entry("negative_corpus").or_insert(Value::Array(vec![]));
            o.as_array_mut().unwrap().extend(n.iter().cloned());
        }
        for (k, v) in d["allow"].as_object().into_iter().flatten() {
            let allow = out.as_object_mut().unwrap().entry("allow").or_insert(Value::Object(Default::default()));
            let list = allow.as_object_mut().unwrap().entry(k.clone()).or_insert(Value::Array(vec![]));
            for x in v.as_array().into_iter().flatten() {
                if !list.as_array().unwrap().contains(x) {
                    list.as_array_mut().unwrap().push(x.clone());
                }
            }
        }
        for (kind, tmap) in d["replace"].as_object().into_iter().flatten() {
            let rep = out.as_object_mut().unwrap().entry("replace").or_insert(Value::Object(Default::default()));
            let m = rep.as_object_mut().unwrap().entry(kind.clone()).or_insert(Value::Object(Default::default()));
            for (c, t) in tmap.as_object().into_iter().flatten() {
                m.as_object_mut().unwrap().insert(c.clone(), t.clone());
            }
        }
    }
    Ok(out)
}

struct Network {
    addr: IpAddr,
    prefix: u32,
}

impl Network {
    fn parse(s: &str) -> Result<Network, String> {
        let (a, p) = s.split_once('/').unwrap_or((s, ""));
        let addr: IpAddr = a.parse().map_err(|_| format!("{s:?} does not appear to be an IPv4 or IPv6 network"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = if p.is_empty() { max } else { p.parse().map_err(|_| format!("{s:?}: bad prefix"))? };
        if prefix > max {
            return Err(format!("{s:?}: bad prefix"));
        }
        Ok(Network { addr, prefix })
    }

    fn contains(&self, ip: &IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
                u32::from(n) & mask == u32::from(*i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) };
                u128::from(n) & mask == u128::from(*i) & mask
            }
            _ => false,
        }
    }
}

/// Variables a synthetic template may use, per category; every category also has {n}. Same table as catalog.py.
pub fn synthetic_vars(category: &str) -> &'static [&'static str] {
    match category {
        "email" => &["local", "domain"],
        "ipv4" => &["o1", "o2", "o3", "o4", "host8", "host16", "host24", "doc"],
        "ipv6" => &["nhex"],
        "person_name" => &["full", "first", "last"],
        "first_name" => &["first"],
        "last_name" => &["last"],
        "postal_address" => &["address", "number", "street", "city"],
        "phone_number" | "payment_card" | "iban" | "ssn" => &["digits"],
        "date_of_birth" => &["date"],
        _ => &[],
    }
}

pub fn template_vars(template: &str) -> Vec<&str> {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    R.get_or_init(|| Regex::new(r"\{([a-z0-9_]+)\}").unwrap()).captures_iter(template).map(|c| c.get(1).unwrap().as_str()).collect()
}

#[derive(Default, Clone)]
pub struct Templates {
    pub synthetic: std::collections::HashMap<String, String>,
    pub placeholder: std::collections::HashMap<String, String>,
    pub hash: std::collections::HashMap<String, String>,
}

pub struct Catalog {
    pub templates: Templates,
    pub categories: Vec<String>,
    pub patterns: Vec<Pattern>,
    negative_corpus: Vec<String>,
    allow_values: Vec<String>,
    allow_patterns: Vec<Regex>,
    allow_networks: Vec<Network>,
}

impl Catalog {
    pub fn from_str(text: &str) -> Result<Catalog, String> {
        let data: Value = serde_json::from_str(text).map_err(|e| format!("invalid catalog: {e}"))?;
        let schema: Value = serde_json::from_str(SCHEMA).expect("embedded schema");
        let errs = check_schema(&data, &schema, &schema, "$");
        if !errs.is_empty() {
            return Err(format!("invalid catalog: {}", errs[..errs.len().min(5)].join("; ")));
        }
        let strs = |v: &Value| -> Vec<String> { v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default() };
        let categories = strs(&data["categories"]);
        let mut patterns: Vec<Pattern> = vec![];
        for pd in data["patterns"].as_array().into_iter().flatten() {
            let p = Pattern::compile(pd)?;
            if patterns.iter().any(|q| q.id == p.id) {
                return Err(format!("duplicate pattern id {:?}", p.id));
            }
            if !categories.contains(&p.category) {
                return Err(format!("pattern {:?}: unknown category {:?}", p.id, p.category));
            }
            patterns.push(p);
        }
        let mut templates = Templates::default();
        for kind in ["synthetic", "placeholder", "hash"] {
            for (cat, tpl) in data["replace"][kind].as_object().into_iter().flatten() {
                if !categories.contains(cat) {
                    return Err(format!("replace.{kind}: unknown category {cat:?}"));
                }
                let tpl = tpl.as_str().unwrap_or("").to_string();
                // hash templates take only {hash}, and need it: a token without it could not be told apart from another value's
                let mut allowed: Vec<&str> = match kind {
                    "synthetic" => [synthetic_vars(cat), &["n"]].concat(),
                    "hash" => vec!["hash"],
                    _ => vec!["n"],
                };
                allowed.sort();
                if let Some(v) = template_vars(&tpl).into_iter().find(|v| !allowed.contains(v)) {
                    return Err(format!("replace.{kind}.{cat}: unknown variable {{{v}}} (allowed: {})", allowed.join(", ")));
                }
                if kind == "hash" && !tpl.contains("{hash}") {
                    return Err(format!("replace.hash.{cat}: the template needs {{hash}}"));
                }
                match kind {
                    "synthetic" => templates.synthetic.insert(cat.clone(), tpl),
                    "placeholder" => templates.placeholder.insert(cat.clone(), tpl),
                    _ => templates.hash.insert(cat.clone(), tpl),
                };
            }
        }
        let allow = &data["allow"];
        let allow_patterns = strs(&allow["patterns"])
            .iter()
            .map(|r| portable(r).map_err(|e| format!("allow pattern {r:?} does not compile in the portable dialect: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        let allow_networks = strs(&allow["networks"]).iter().map(|n| Network::parse(n).map_err(|e| format!("allow network: {e}"))).collect::<Result<Vec<_>, _>>()?;
        Ok(Catalog {
            templates,
            categories,
            patterns,
            negative_corpus: strs(&data["negative_corpus"]),
            allow_values: strs(&allow["values"]),
            allow_patterns,
            allow_networks,
        })
    }

    pub fn load(path: Option<&str>) -> Result<Catalog, String> {
        Catalog::load_all(&path.map(|p| vec![p.to_string()]).unwrap_or_default(), false)
    }

    /// Load and merge catalogs (none: the built-in one); `credentials` adds the opt-in credential catalog.
    pub fn load_all(paths: &[String], credentials: bool) -> Result<Catalog, String> {
        let mut texts = vec![];
        for p in paths {
            texts.push(std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?);
        }
        if texts.is_empty() {
            texts.push(DEFAULT_CATALOG.to_string());
        }
        if credentials {
            texts.push(CREDENTIALS_CATALOG.to_string());
        }
        let datas = texts.iter().map(|t| serde_json::from_str(t).map_err(|e| format!("invalid catalog: {e}"))).collect::<Result<Vec<Value>, _>>()?;
        Catalog::from_str(&merge(datas)?.to_string())
    }

    pub fn check_examples(&self) -> Vec<String> {
        self.patterns.iter().flat_map(|p| p.example_errors(&self.negative_corpus)).collect()
    }

    /// Spans of `text` covered by allowed values and patterns.
    pub fn allowed_spans(&self, text: &str) -> Vec<(usize, usize)> {
        let mut spans = vec![];
        for v in &self.allow_values {
            let mut from = 0;
            while let Some(i) = text[from..].find(v.as_str()) {
                let i = from + i;
                spans.push((i, i + v.len()));
                from = i + text[i..].chars().next().map_or(1, char::len_utf8);
            }
        }
        for rx in &self.allow_patterns {
            spans.extend(rx.find_iter(text).filter(|m| m.end() > m.start()).map(|m| (m.start(), m.end())));
        }
        spans
    }

    pub fn is_allowed(&self, spans: &[(usize, usize)], text: &str, s: usize, e: usize) -> bool {
        if spans.iter().any(|&(a, b)| a <= s && e <= b) {
            return true;
        }
        if self.allow_networks.is_empty() {
            return false;
        }
        match text[s..e].parse::<IpAddr>() {
            Ok(ip) => self.allow_networks.iter().any(|n| n.contains(&ip)),
            Err(_) => false,
        }
    }
}
