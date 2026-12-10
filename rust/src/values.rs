//! Values to mask, listed by category in a YAML or JSON file (--values): names, addresses or any other text known
//! to be PII. Searched in every decoded layer, exactly or fuzzily (ignoring case, accents, whitespace, line breaks
//! and commas), and never inside a longer word. Same rules as nonnymizer/values.py; offsets here are in bytes.

use regex::Regex;
use saphyr_parser::{Event, Parser};
use std::collections::HashMap;
use std::sync::OnceLock;
use unicode_normalization::char::{decompose_canonical, is_combining_mark};

pub struct Values {
    pub fuzzy: bool,
    pub only: bool,                   // only these values: no catalog patterns
    pub listed: Vec<(usize, String)>, // (category index, the value as listed), one per searched form
    keys: Vec<String>,                // searched forms, longest first
    index: HashMap<String, usize>,    // searched form -> index into listed
    rx: Option<Regex>,
}

/// Letters, digits and marks, as unicodedata.category(c)[0] in "LNM" in values.py.
fn word(c: char) -> bool {
    static W: OnceLock<Regex> = OnceLock::new();
    W.get_or_init(|| Regex::new(r"^[\p{L}\p{N}\p{M}]$").unwrap()).is_match(c.encode_utf8(&mut [0; 4]))
}

/// The fuzzy form of text, and for each of its bytes the offset in text of the character it comes from: canonical
/// decomposition, without marks (accents), in lower case, without whitespace and commas.
pub fn fold(text: &str) -> (String, Vec<usize>) {
    let (mut out, mut idx) = (String::with_capacity(text.len()), Vec::with_capacity(text.len()));
    for (i, c) in text.char_indices() {
        let mut push = |l: char| {
            if l != ',' && !l.is_whitespace() && !is_combining_mark(l) {
                out.push(l);
                idx.extend(std::iter::repeat(i).take(l.len_utf8()));
            }
        };
        if c.is_ascii() {
            push(c.to_ascii_lowercase());
        } else {
            decompose_canonical(c, |d| d.to_lowercase().for_each(&mut push));
        }
    }
    (out, idx)
}

#[derive(Clone)]
enum Y {
    S(String),
    L(Vec<Y>),
    M(Vec<Y>), // keys and values, alternating
}

fn documents(text: &str) -> Result<Vec<Y>, String> {
    let (mut docs, mut stack, mut anchors): (Vec<Y>, Vec<(Y, usize)>, HashMap<usize, Y>) = (vec![], vec![], HashMap::new());
    for ev in Parser::new_from_str(text) {
        let (y, anchor) = match ev.map_err(|e| e.to_string())?.0 {
            Event::Scalar(v, _, anchor, _) => (Y::S(v.to_string()), anchor),
            Event::Alias(id) => (anchors.get(&id).cloned().ok_or("unknown alias")?, 0),
            Event::SequenceStart(anchor, _) => {
                stack.push((Y::L(vec![]), anchor));
                continue;
            }
            Event::MappingStart(anchor, _) => {
                stack.push((Y::M(vec![]), anchor));
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => stack.pop().ok_or("unbalanced")?,
            _ => continue,
        };
        if anchor > 0 {
            anchors.insert(anchor, y.clone());
        }
        match stack.last_mut() {
            Some((Y::L(items) | Y::M(items), _)) => items.push(y),
            _ => docs.push(y),
        }
    }
    Ok(docs)
}

impl Values {
    /// From YAML or JSON (JSON is YAML): a mapping of category to a list of values, every value read as written.
    /// Categories missing from `categories` (the catalog's) are added to it.
    pub fn parse(text: &str, fuzzy: bool, only: bool, categories: &mut Vec<String>) -> Result<Values, String> {
        let mut docs = documents(text).map_err(|e| format!("values: not valid YAML or JSON: {e}"))?;
        if docs.len() > 1 {
            return Err("values: not valid YAML or JSON: expected a single document".into());
        }
        let shape = || "values: expected a mapping of category to a list of values, such as person_name: [Jane Doe]".to_string();
        let mut by_cat: Vec<(String, Vec<String>)> = vec![];
        match docs.pop() {
            None => {}
            Some(Y::M(items)) => {
                for kv in items.chunks(2) {
                    let (Y::S(cat), Y::L(vals)) = (&kv[0], &kv[1]) else { return Err(shape()) };
                    let vals = vals.iter().map(|v| if let Y::S(s) = v { Ok(s.clone()) } else { Err(shape()) }).collect::<Result<Vec<_>, _>>()?;
                    match by_cat.iter_mut().find(|(c, _)| c == cat) {
                        Some(entry) => entry.1 = vals, // a repeated key: the last one wins, as in a Python dict
                        None => by_cat.push((cat.clone(), vals)),
                    }
                }
            }
            Some(_) => return Err(shape()),
        }
        if let Some((bad, _)) = by_cat.iter().find(|(c, _)| {
            !(c.starts_with(|x: char| x.is_ascii_lowercase()) && c.chars().all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == '_'))
        }) {
            return Err(format!("values: invalid category {bad:?} (use lower case letters, digits and _)"));
        }
        let (mut listed, mut index): (Vec<(usize, String)>, HashMap<String, usize>) = (vec![], HashMap::new());
        for (cat, vals) in by_cat {
            let ci = match categories.iter().position(|c| *c == cat) {
                Some(i) => i,
                None => {
                    categories.push(cat.clone());
                    categories.len() - 1
                }
            };
            for v in vals {
                let k = if fuzzy { fold(&v).0 } else { v.clone() };
                if k.is_empty() {
                    return Err(format!("values: {cat}: {v:?} is empty{}", if fuzzy { " once folded" } else { "" }));
                }
                match index.get(&k) {
                    Some(&i) if listed[i].0 != ci => {
                        return Err(format!("values: {v:?} is listed under both {} and {cat}", categories[listed[i].0]));
                    }
                    Some(_) => {}
                    None => {
                        index.insert(k, listed.len());
                        listed.push((ci, v));
                    }
                }
            }
        }
        let mut keys: Vec<String> = index.keys().cloned().collect();
        keys.sort_by(|a, b| b.chars().count().cmp(&a.chars().count()).then(a.cmp(b))); // longest first
        let rx = if keys.is_empty() {
            None
        } else {
            Some(Regex::new(&keys.iter().map(|k| regex::escape(k)).collect::<Vec<_>>().join("|")).map_err(|e| format!("values: {e}"))?)
        };
        Ok(Values { fuzzy, only, listed, keys, index, rx })
    }

    /// (start, end, index into listed) of listed values in text, left to right: at each position the longest value
    /// that is not glued to a letter, digit or mark on either side.
    pub fn find(&self, text: &str, out: &mut Vec<(usize, usize, usize)>) {
        let Some(rx) = &self.rx else { return };
        let folded;
        let (hay, idx) = if self.fuzzy {
            folded = fold(text);
            (folded.0.as_str(), Some(folded.1.as_slice()))
        } else {
            (text, None)
        };
        let mut pos = 0;
        while let Some(m) = rx.find_at(hay, pos) {
            let s = m.start();
            pos = s + hay[s..].chars().next().map_or(1, char::len_utf8);
            // the regex's pick is the longest value here; the rest if it is glued
            for k in std::iter::once(m.as_str()).chain(self.keys.iter().map(String::as_str)) {
                if let Some((a, b)) = hay[s..].starts_with(k).then(|| span(text, idx, hay.len(), s, s + k.len())).flatten() {
                    out.push((a, b, self.index[k]));
                    pos = s + k.len();
                    break;
                }
            }
        }
    }
}

/// The range in text of hay[s..e], or None if it is glued to a word or cuts a character's folded form.
fn span(text: &str, idx: Option<&[usize]>, n: usize, s: usize, e: usize) -> Option<(usize, usize)> {
    let (s, e) = match idx {
        Some(idx) => {
            if (s > 0 && idx[s - 1] == idx[s]) || (e < n && idx[e] == idx[e - 1]) {
                return None;
            }
            let last = idx[e - 1];
            (idx[s], last + text[last..].chars().next().map_or(1, char::len_utf8))
        }
        None => (s, e),
    };
    if text[..s].chars().next_back().is_some_and(word) || text[e..].chars().next().is_some_and(word) {
        return None;
    }
    Some((s, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_keeps_offsets() {
        let (f, idx) = fold("İ Straße, É");
        assert_eq!(f, "istraßee");
        assert_eq!(idx, vec![0, 3, 4, 5, 6, 7, 7, 9, 12]);
    }
}
