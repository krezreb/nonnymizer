//! Pattern catalog: load, validate, match. Same file format, schema and validators as the Python package.

use regex::Regex;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DEFAULT_CATALOG: &str = include_str!("../../nonnymizer/patterns.json");
const SCHEMA: &str = include_str!("../../nonnymizer/catalog.schema.json");

#[derive(Clone, Copy, Debug)]
pub enum Validator {
    Email,
    Ipv4,
    Ipv6,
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
        for kind in ["synthetic", "placeholder"] {
            for (cat, tpl) in data["replace"][kind].as_object().into_iter().flatten() {
                if !categories.contains(cat) {
                    return Err(format!("replace.{kind}: unknown category {cat:?}"));
                }
                let tpl = tpl.as_str().unwrap_or("").to_string();
                let allowed: Vec<&str> = if kind == "synthetic" { synthetic_vars(cat).to_vec() } else { vec![] };
                if let Some(v) = template_vars(&tpl).into_iter().find(|v| *v != "n" && !allowed.contains(v)) {
                    let mut all: Vec<&str> = allowed.clone();
                    all.push("n");
                    all.sort();
                    return Err(format!("replace.{kind}.{cat}: unknown variable {{{v}}} (allowed: {})", all.join(", ")));
                }
                if kind == "synthetic" { templates.synthetic.insert(cat.clone(), tpl); } else { templates.placeholder.insert(cat.clone(), tpl); }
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
        match path {
            None => Catalog::from_str(DEFAULT_CATALOG),
            Some(p) => Catalog::from_str(&std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?),
        }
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
