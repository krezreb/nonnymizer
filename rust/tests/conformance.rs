//! Runs the shared fixtures in ../conformance against the Rust implementation.

use nonnymizer::catalog::Catalog;
use nonnymizer::engine::{format_codec, Config, Engine};
use nonnymizer::layers::Dialect;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn fixtures(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            fixtures(&p, out);
        } else if p.extension().is_some_and(|x| x == "json") {
            out.push(p);
        }
    }
}

fn engine(fx: &Value, placeholder: bool) -> Engine {
    let mut cfg = Config { placeholder, ..Config::default() };
    cfg.sql_dialect = fx.get("sql_dialect").and_then(Value::as_str).and_then(Dialect::parse);
    Engine::new(Catalog::load(None).unwrap(), cfg)
}

#[test]
fn conformance_fixtures() {
    let mut files = vec![];
    fixtures(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../conformance"), &mut files);
    assert!(files.len() >= 14, "found {} fixtures", files.len());
    for f in files {
        let fx: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        let fmt = format_codec(fx["format"].as_str().unwrap()).unwrap();
        let input = fx["input"].as_str().unwrap().as_bytes();
        let mut got = vec![];
        engine(&fx, false)
            .detect(input, fmt, |r| {
                if r["type"] == "finding" {
                    got.push(serde_json::json!({"category": r["category"], "level": r["level"], "source": r["source"], "path": r["path"], "span": r["span"]}));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(Value::Array(got), fx["findings"], "findings differ for {}", f.display());
        let mut out = vec![];
        engine(&fx, true).mask(input, &mut out, fmt, true).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), fx["masked"].as_str().unwrap(), "masked output differs for {}", f.display());
    }
}

#[test]
fn catalog_examples_pass() {
    assert_eq!(Catalog::load(None).unwrap().check_examples(), Vec::<String>::new());
}

#[test]
fn ascii_classes() {
    use nonnymizer::catalog::ascii_classes;
    assert_eq!(ascii_classes(r"\d+[\w.-]\b"), r"[0-9]+[0-9A-Za-z_.-](?-u:\b)");
    assert_eq!(ascii_classes(r"[^\D]"), r"[^[^0-9]]");
    let rx = nonnymizer::catalog::portable(r"\w+").unwrap();
    assert_eq!(rx.find("Ünïcode").unwrap().as_str(), "n");
}
