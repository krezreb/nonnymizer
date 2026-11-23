//! YAML scalars via saphyr-parser events; scalar typing follows PyYAML's YAML 1.1 implicit resolvers so both
//! implementations treat the same plain scalars as strings.

use crate::layers::{encode_json_char, Codec, EncodeError, Node, SegMap, Style, Tree};
use regex::Regex;
use saphyr_parser::{Event, Parser, ScalarStyle, Tag};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// PyYAML's implicit tag for a plain scalar, or None when it is a string.
pub fn implicit_tag(v: &str) -> Option<&'static str> {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let rs = R.get_or_init(|| {
        [
            ("bool", r"^(?:yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)$"),
            ("float", r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"),
            ("int", r"^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$"),
            ("merge", r"^(?:<<)$"),
            ("null", r"^(?:~|null|Null|NULL|)$"),
            ("timestamp", r"^(?:[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]|[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?(?:[Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?)$"),
            ("value", r"^(?:=)$"),
        ]
        .into_iter()
        .map(|(t, r)| (t, Regex::new(r).unwrap()))
        .collect()
    });
    // PyYAML picks resolvers by first character, in registration order
    let first = v.chars().next();
    let firsts: [(&str, &str); 7] = [
        ("bool", "yYnNtTfFoO"),
        ("float", "-+0123456789."),
        ("int", "-+0123456789"),
        ("merge", "<"),
        ("null", "~nN"),
        ("timestamp", "0123456789"),
        ("value", "="),
    ];
    for (tag, rx) in rs {
        let fs = firsts.iter().find(|(t, _)| t == tag).unwrap().1;
        let applies = match first {
            None => *tag == "null",
            Some(c) => fs.contains(c),
        };
        if applies && rx.is_match(v) {
            return Some(tag);
        }
    }
    None
}

fn tag_name(t: &Tag) -> String {
    if t.handle == "tag:yaml.org,2002:" {
        t.suffix.clone()
    } else {
        format!("{}{}", t.handle, t.suffix)
    }
}

/// Scalar type as PyYAML would resolve it: None for str.
fn scalar_type(value: &str, style: ScalarStyle, tag: &Option<std::borrow::Cow<Tag>>) -> Option<String> {
    match tag {
        Some(t) => {
            let n = tag_name(t);
            (n != "str" && n != "!").then_some(n)
        }
        None if style == ScalarStyle::Plain => implicit_tag(value).map(String::from),
        None => None,
    }
}

fn ptr(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

struct Fold {
    out: Vec<char>,
    starts: Vec<usize>,
    ends: Vec<usize>,
}

/// (content, content offset, offset of the following break) per line of raw, offsets relative to `off`.
fn raw_lines(raw: &str, off: usize) -> Vec<(String, usize, Option<usize>)> {
    let mut out = vec![];
    let mut pos = 0;
    for line in raw.split('\n') {
        let brk = pos + line.len();
        out.push((line.to_string(), off + pos, (brk < raw.len()).then_some(off + brk)));
        pos = brk + 1;
    }
    out
}

fn push_content(f: &mut Fold, content: &str, off: usize) {
    for (j, c) in content.char_indices() {
        f.out.push(c);
        f.starts.push(off + j);
        f.ends.push(off + j + c.len_utf8());
    }
}

fn fold(lines: &[(String, usize, Option<usize>)], block: bool) -> Fold {
    let mut f = Fold { out: vec![], starts: vec![], ends: vec![] };
    for (k, (content, off, brk)) in lines.iter().enumerate() {
        push_content(&mut f, content, *off);
        let Some(brk) = brk else { continue };
        let nxt = &lines[k + 1].0;
        let ch = if content.is_empty() {
            '\n'
        } else if nxt.is_empty() {
            continue;
        } else if block && (content.starts_with([' ', '\t']) || nxt.starts_with([' ', '\t'])) {
            '\n'
        } else {
            ' '
        };
        f.out.push(ch);
        f.starts.push(*brk);
        f.ends.push(brk + 1);
    }
    f
}

/// Match folded text to the parser's value, allowing for chomped or kept trailing newlines.
fn finish(f: Fold, value: &str) -> Option<SegMap> {
    let (mut starts, mut ends) = (f.starts, f.ends);
    let text: String = f.out.iter().collect();
    if text != value {
        let core = text.trim_end_matches('\n');
        if value.trim_end_matches('\n') != core {
            return None;
        }
        let k = core.chars().count();
        let extra = value.chars().count() - k;
        let base = if k > 0 { ends[k - 1] } else { 0 };
        starts.truncate(k);
        ends.truncate(k);
        starts.extend(std::iter::repeat(base).take(extra));
        ends.extend(std::iter::repeat(base).take(extra));
    }
    let mut dpos = vec![];
    let mut d = 0;
    for c in value.chars() {
        dpos.push(d);
        d += c.len_utf8();
    }
    dpos.push(d);
    let last = ends.last().copied().unwrap_or(0);
    starts.push(last);
    Some(SegMap { dpos, rstart: starts, rend: Some(ends) })
}

fn identity(raw: &str) -> SegMap {
    let mut dpos: Vec<usize> = raw.char_indices().map(|(i, _)| i).collect();
    dpos.push(raw.len());
    SegMap { rstart: dpos.clone(), dpos, rend: None }
}

#[allow(clippy::too_many_arguments)]
fn scalar(tree: &Tree, root: usize, s: usize, e: usize, value: &str, style: ScalarStyle, flow: bool, at: String, key: bool) -> Node {
    let rtext = &tree.nodes[root].text;
    let raw = &rtext[s..e];
    let yst = match style {
        ScalarStyle::Plain => 'p',
        ScalarStyle::SingleQuoted => '\'',
        ScalarStyle::DoubleQuoted => '"',
        ScalarStyle::Literal => '|',
        ScalarStyle::Folded => '>',
    };
    let mk = |cs: usize, ce: usize, map: Option<SegMap>, indent: usize| -> Node {
        let mut st = Style { ystyle: yst, flow, indent, ..Style::default() };
        st.scan_only = map.is_none();
        let (cs, ce) = if map.is_none() { (s, e) } else { (cs, ce) };
        let mut n = Node::new(value.to_string(), Codec::YamlScalar);
        n.level = 1;
        n.parent = Some(root);
        n.start = cs;
        n.end = ce;
        n.map = map;
        n.style = st;
        n.at = Some(at.clone());
        n.key = key;
        n
    };
    let multi = raw.contains('\n');
    let ws = |l: &str| l.len() - l.trim_start_matches([' ', '\t']).len();
    match yst {
        'p' => {
            if !multi {
                return mk(s, e, (raw == value).then(|| identity(raw)), 0);
            }
            let lines: Vec<_> = raw_lines(raw, 0)
                .into_iter()
                .enumerate()
                .map(|(k, (l, o, b))| {
                    if k == 0 {
                        (l.trim_end_matches([' ', '\t']).to_string(), o, b)
                    } else {
                        (l.trim_matches([' ', '\t']).to_string(), o + ws(&l), b)
                    }
                })
                .collect();
            mk(s, e, finish(fold(&lines, false), value), 0)
        }
        '\'' => {
            let body = &raw[1..raw.len() - 1];
            let mut lines = raw_lines(body, 0);
            if multi {
                let last = lines.len() - 1;
                lines = lines
                    .into_iter()
                    .enumerate()
                    .map(|(k, (l, o, b))| {
                        let c = if 0 < k && k < last {
                            l.trim_matches([' ', '\t']).to_string()
                        } else if k == 0 {
                            l.trim_end_matches([' ', '\t']).to_string()
                        } else {
                            l.trim_start_matches([' ', '\t']).to_string()
                        };
                        (c, o + if k > 0 { ws(&l) } else { 0 }, b)
                    })
                    .collect();
            }
            let mut f = fold(&lines, false);
            let mut i = 0;
            while i + 1 < f.out.len() {
                if f.out[i] == '\'' && f.out[i + 1] == '\'' && f.starts[i + 1] == f.starts[i] + 1 {
                    f.ends[i] = f.ends[i + 1];
                    f.out.remove(i + 1);
                    f.starts.remove(i + 1);
                    f.ends.remove(i + 1);
                }
                i += 1;
            }
            mk(s + 1, e - 1, finish(f, value), 0)
        }
        '"' if !multi => {
            let body = &raw[1..raw.len() - 1];
            let (mut out, mut dpos, mut rstart) = (String::new(), vec![], vec![]);
            let b = body.as_bytes();
            let mut i = 0;
            while i < body.len() {
                dpos.push(out.len());
                rstart.push(i);
                if b[i] != b'\\' {
                    let c = body[i..].chars().next().unwrap();
                    out.push(c);
                    i += c.len_utf8();
                    continue;
                }
                let Some(d) = body[i + 1..].chars().next() else { return mk(s, e, None, 0) };
                let n = match d {
                    'x' => 2,
                    'u' => 4,
                    'U' => 8,
                    _ => 0,
                };
                if n > 0 {
                    match body.get(i + 2..i + 2 + n).and_then(|h| u32::from_str_radix(h, 16).ok()).and_then(char::from_u32) {
                        Some(c) => out.push(c),
                        None => return mk(s, e, None, 0),
                    }
                    i += 2 + n;
                } else {
                    let c = match d {
                        '\\' => '\\',
                        '"' => '"',
                        '/' => '/',
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        '0' => '\0',
                        'a' => '\x07',
                        'b' => '\x08',
                        'e' => '\x1b',
                        'f' => '\x0c',
                        'v' => '\x0b',
                        ' ' => ' ',
                        _ => return mk(s, e, None, 0),
                    };
                    out.push(c);
                    i += 1 + d.len_utf8();
                }
            }
            dpos.push(out.len());
            rstart.push(body.len());
            let map = (out == value).then_some(SegMap { dpos, rstart, rend: None });
            mk(s + 1, e - 1, map, 0)
        }
        '|' | '>' => {
            let Some(header_end) = raw.find('\n') else { return mk(s, e, None, 0) };
            if raw[1..header_end].chars().any(|c| c.is_ascii_digit()) {
                return mk(s, e, None, 0);
            }
            let rest = raw_lines(&raw[header_end + 1..], header_end + 1);
            let indent = rest.iter().find(|(l, _, _)| !l.trim().is_empty()).map_or(0, |(l, _, _)| l.len() - l.trim_start_matches(' ').len());
            let lines: Vec<_> = rest
                .into_iter()
                .map(|(l, o, b)| {
                    let content = if l.len() >= indent { l[indent..].to_string() } else { String::new() };
                    (content, o + indent.min(l.len()), b)
                })
                .collect();
            let f = if yst == '|' {
                let mut f = Fold { out: vec![], starts: vec![], ends: vec![] };
                for (content, off, brk) in &lines {
                    push_content(&mut f, content, *off);
                    if let Some(b) = brk {
                        f.out.push('\n');
                        f.starts.push(*b);
                        f.ends.push(b + 1);
                    }
                }
                f
            } else {
                fold(&lines, true)
            };
            mk(s, e, finish(f, value), indent)
        }
        _ => mk(s, e, None, 0),
    }
}

enum Frame {
    Map { at: String, flow: bool, expect_key: bool, cur: String },
    Seq { at: String, flow: bool, idx: usize },
    Skip(usize),
}

pub fn detect_yaml(tree: &Tree, root: usize) -> Result<Vec<Node>, String> {
    let text = &tree.nodes[root].text;
    let mut c2b: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    c2b.push(text.len());
    let mut out = vec![];
    let mut stack: Vec<Frame> = vec![];
    let mut doc = 0usize;
    let mut doc_at = String::new();
    for ev in Parser::new_from_str(text) {
        let (ev, span) = ev.map_err(|e| e.to_string())?;
        if let Some(Frame::Skip(d)) = stack.last_mut() {
            match ev {
                Event::MappingStart(..) | Event::SequenceStart(..) => *d += 1,
                Event::MappingEnd | Event::SequenceEnd => {
                    *d -= 1;
                    if *d == 0 {
                        stack.pop();
                        if let Some(Frame::Map { expect_key, .. }) = stack.last_mut() {
                            *expect_key = false; // the complex key is done; its value follows
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        // where does this node sit?  (at, flow, is_key, key_value_for_map)
        let pos = |stack: &mut Vec<Frame>, key_text: Option<&str>| -> (String, bool, bool) {
            match stack.last_mut() {
                Some(Frame::Map { at, flow, expect_key, cur }) => {
                    if *expect_key {
                        let k = format!("{at}/{}", ptr(key_text.unwrap_or("?")));
                        *cur = k.clone();
                        *expect_key = false;
                        (k, *flow, true)
                    } else {
                        *expect_key = true;
                        (cur.clone(), *flow, false)
                    }
                }
                Some(Frame::Seq { at, flow, idx }) => {
                    let r = (format!("{at}/{idx}"), *flow, false);
                    *idx += 1;
                    r
                }
                _ => (doc_at.clone(), false, false),
            }
        };
        match ev {
            Event::DocumentStart(_) => {
                doc_at = if doc > 0 { format!("/{doc}") } else { String::new() };
                doc += 1;
            }
            Event::Scalar(value, style, _, tag) => {
                let (at, flow, is_key) = pos(&mut stack, Some(&value));
                if scalar_type(&value, style, &tag).is_none() {
                    let (s, mut e) = (c2b[span.start.index()], c2b[span.end.index()]);
                    if matches!(style, ScalarStyle::Literal | ScalarStyle::Folded) {
                        // saphyr's span runs into the next line's indentation; PyYAML's ends at the line start
                        let raw = &text[s..e];
                        let trimmed = raw.trim_end_matches([' ', '\t']);
                        if trimmed.ends_with('\n') {
                            e = s + trimmed.len();
                        }
                    }
                    out.push(scalar(tree, root, s, e, &value, style, flow, at, is_key));
                }
            }
            Event::Alias(_) => {
                pos(&mut stack, Some("?"));
            }
            Event::MappingStart(..) | Event::SequenceStart(..) => {
                let is_map = matches!(ev, Event::MappingStart(..));
                let own_flow = text[c2b[span.start.index()]..].starts_with(if is_map { '{' } else { '[' });
                let key_ctx = matches!(stack.last(), Some(Frame::Map { expect_key: true, .. }));
                if key_ctx {
                    // complex key: PyYAML never walks it; its value is reported under "?"
                    if let Some(Frame::Map { at, cur, .. }) = stack.last_mut() {
                        *cur = format!("{at}/?");
                    }
                    stack.push(Frame::Skip(1));
                    continue;
                }
                let (at, _, _) = pos(&mut stack, None);
                stack.push(if is_map { Frame::Map { at, flow: own_flow, expect_key: true, cur: String::new() } } else { Frame::Seq { at, flow: own_flow, idx: 0 } });
            }
            Event::MappingEnd | Event::SequenceEnd => {
                stack.pop();
            }
            _ => {}
        }
    }
    Ok(out)
}

// --- encoding ---

fn plain_ok(value: &str, flow: bool) -> bool {
    if value.is_empty() || value != value.trim() || value.contains('\n') || value.contains(": ") || value.contains(" #") {
        return false;
    }
    if "-?:,[]{}#&*!|>'\"%@`".contains(value.chars().next().unwrap()) {
        return false;
    }
    if flow && value.contains([',', '[', ']', '{', '}']) {
        return false;
    }
    // it must read back as exactly this string
    let mut found = None;
    for ev in Parser::new_from_str(value) {
        match ev {
            Ok((Event::Scalar(v, st, _, tag), _)) => {
                if found.is_some() {
                    return false;
                }
                found = Some((v.to_string(), st, tag.is_none()));
            }
            Ok((Event::MappingStart(..) | Event::SequenceStart(..), _)) => return false,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    matches!(found, Some((v, ScalarStyle::Plain, true)) if v == value && implicit_tag(value).is_none())
}

/// Whole new value of a plain scalar; quoted only when plain style would change its meaning.
pub fn encode_plain(st: &Style, value: &str) -> String {
    if plain_ok(value, st.flow) {
        return value.to_string();
    }
    if value.contains('\n') {
        let mut s = String::from("\"");
        for c in value.chars() {
            encode_json_char(c, &mut s);
        }
        s.push('"');
        return s;
    }
    format!("'{}'", value.replace('\'', "''"))
}

pub fn encode_piece(st: &Style, text: &str) -> Result<String, EncodeError> {
    if st.ystyle == '|' {
        return Ok(text.replace('\n', &format!("\n{}", " ".repeat(st.indent))));
    }
    if text.contains('\n') && st.ystyle != '"' {
        return Err(EncodeError("replacement contains a newline".into()));
    }
    match st.ystyle {
        '\'' => Ok(text.replace('\'', "''")),
        '>' => Ok(text.to_string()),
        '"' => {
            let mut s = String::new();
            for c in text.chars() {
                encode_json_char(c, &mut s);
            }
            Ok(s)
        }
        o => Err(EncodeError(format!("cannot write into a {o} YAML scalar"))),
    }
}

// --- shape for validation ---

#[derive(PartialEq, Debug, Clone)]
pub enum Shape {
    Str,
    Other(String),
    Map(BTreeMap<String, Shape>),
    Values(Vec<Shape>),
    List(Vec<Shape>),
}

pub fn shape(text: &str, keys: bool) -> Result<Shape, String> {
    enum B {
        Map(Vec<(String, Shape)>, Option<String>),
        Seq(Vec<Shape>),
    }
    let mut docs = vec![];
    let mut stack: Vec<(B, usize)> = vec![];
    let mut anchors: BTreeMap<usize, Shape> = BTreeMap::new();
    let close = |stack: &mut Vec<(B, usize)>, docs: &mut Vec<Shape>, anchors: &mut BTreeMap<usize, Shape>, v: Shape, key_repr: String, anchor: usize| {
        if anchor > 0 {
            anchors.insert(anchor, v.clone());
        }
        match stack.last_mut() {
            Some((B::Map(items, pending), _)) => match pending.take() {
                None => *pending = Some(key_repr),
                Some(k) => items.push((k, v)),
            },
            Some((B::Seq(items), _)) => items.push(v),
            None => docs.push(v),
        }
    };
    for ev in Parser::new_from_str(text) {
        let (ev, _) = ev.map_err(|e| e.to_string())?;
        match ev {
            Event::Scalar(v, st, anchor, tag) => {
                let sh = match scalar_type(&v, st, &tag) {
                    None => Shape::Str,
                    Some(t) => Shape::Other(t),
                };
                let repr = format!("{v}:{sh:?}");
                close(&mut stack, &mut docs, &mut anchors, sh, repr, anchor);
            }
            Event::Alias(id) => {
                let sh = anchors.get(&id).cloned().unwrap_or(Shape::Other("alias".into()));
                let repr = format!("*{id}");
                close(&mut stack, &mut docs, &mut anchors, sh, repr, 0);
            }
            Event::MappingStart(anchor, _) => stack.push((B::Map(vec![], None), anchor)),
            Event::SequenceStart(anchor, _) => stack.push((B::Seq(vec![]), anchor)),
            Event::MappingEnd | Event::SequenceEnd => {
                let (b, anchor) = stack.pop().unwrap();
                let sh = match b {
                    B::Map(items, _) if keys => Shape::Map(items.into_iter().collect()),
                    B::Map(items, _) => Shape::Values(items.into_iter().map(|(_, v)| v).collect()),
                    B::Seq(items) => Shape::List(items),
                };
                let repr = format!("{sh:?}");
                close(&mut stack, &mut docs, &mut anchors, sh, repr, anchor);
            }
            _ => {}
        }
    }
    Ok(Shape::List(docs))
}
