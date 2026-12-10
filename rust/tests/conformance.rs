//! Runs the shared fixtures in ../conformance against the Rust implementation.

use nonnymizer::catalog::Catalog;
use nonnymizer::engine::{format_codec, Config, Engine, Replace};
use nonnymizer::layers::Dialect;
use nonnymizer::values::Values;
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
    let mut cfg = Config { replace: if placeholder { Replace::Placeholder } else { Replace::Synthetic }, ..Config::default() };
    cfg.sql_dialect = fx.get("sql_dialect").and_then(Value::as_str).and_then(Dialect::parse);
    let mut catalog = Catalog::load_all(&[], fx.get("credentials").and_then(Value::as_bool).unwrap_or(false)).unwrap();
    // conformance/values: listed values, with values_match and values_mode
    let values = fx.get("values").and_then(Value::as_str).map(|v| {
        let fuzzy = fx.get("values_match").and_then(Value::as_str) == Some("fuzzy");
        let only = fx.get("values_mode").and_then(Value::as_str) == Some("only");
        Values::parse(v, fuzzy, only, &mut catalog.categories).unwrap()
    });
    let mut engine = Engine::new(catalog, cfg);
    engine.values = values;
    engine
}

#[test]
fn conformance_fixtures() {
    let mut files = vec![];
    fixtures(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../conformance"), &mut files);
    assert!(files.len() >= 18, "found {} fixtures", files.len());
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
    assert_eq!(Catalog::load_all(&[], true).unwrap().check_examples(), Vec::<String>::new());
}

#[test]
fn ascii_classes() {
    use nonnymizer::catalog::ascii_classes;
    assert_eq!(ascii_classes(r"\d+[\w.-]\b"), r"[0-9]+[0-9A-Za-z_.-](?-u:\b)");
    assert_eq!(ascii_classes(r"[^\D]"), r"[^[^0-9]]");
    let rx = nonnymizer::catalog::portable(r"\w+").unwrap();
    assert_eq!(rx.find("Ünïcode").unwrap().as_str(), "n");
}

fn mask_with(catalog: &str, text: &str, placeholder: bool) -> Result<String, String> {
    let cfg = Config { replace: if placeholder { Replace::Placeholder } else { Replace::Synthetic }, ..Config::default() };
    let mut out = vec![];
    Engine::new(Catalog::from_str(catalog)?, cfg).mask(text.as_bytes(), &mut out, format_codec("text").unwrap(), false)?;
    Ok(String::from_utf8(out).unwrap())
}

/// Same cases as test_replacement_templates in tests/test_nonnymizer.py.
#[test]
fn replacement_templates() {
    let mut data: Value = serde_json::from_str(nonnymizer::catalog::DEFAULT_CATALOG).unwrap();
    data["patterns"].as_array_mut().unwrap().push(serde_json::json!({"id": "last_name.unquoted", "category": "last_name", "regex": "surname=(?P<pii>\\p{Lu}\\p{Ll}+)",
        "examples": {"match": ["surname=Doe"], "no_match": ["surname=x"]}, "provenance": {"source": "human", "created": "2026-11-23"}}));
    data["replace"]["synthetic"]["email"] = "person{n}@{domain}".into();
    data["replace"]["synthetic"]["ipv6"] = "{nhex}::1".into();
    data["replace"]["placeholder"]["email"] = "__EMAIL_ADDRESS_{n}__".into();
    let src = "56.25.68.23 56.9.9.9 56.25.68.23 10.1.1.1 ann@corp.example bob@corp.example ann@corp.example cy@x.example surname=Lovelace";
    assert_eq!(mask_with(&data.to_string(), src, false).unwrap(), "56.0.0.1 56.0.0.2 56.0.0.1 10.0.0.1 person1@corp.example person2@corp.example person1@corp.example person1@x.example surname=Smith");
    assert_eq!(mask_with(&data.to_string(), src, true).unwrap(), "__IP4_ADDRESS__ __IP4_ADDRESS__ __IP4_ADDRESS__ __IP4_ADDRESS__ __EMAIL_ADDRESS_1__ __EMAIL_ADDRESS_2__ __EMAIL_ADDRESS_1__ __EMAIL_ADDRESS_3__ surname=__LAST_NAME__");
    data["replace"]["synthetic"]["ipv4"] = "{doc}".into();
    assert_eq!(mask_with(&data.to_string(), "ip 56.25.68.23", false).unwrap(), "ip 192.0.2.1");
    data["replace"]["synthetic"]["ipv4"] = "{o1}.{o2}.{o3}.{host8}".into();
    let many: Vec<String> = (1..256).map(|i| format!("9.9.9.{i}")).collect();
    assert!(mask_with(&data.to_string(), &many.join(" "), false).unwrap_err().contains("pool exhausted"));
    data["replace"]["synthetic"]["ipv4"] = "{local}".into();
    assert!(Catalog::from_str(&data.to_string()).err().unwrap().contains("unknown variable {local}"));
}

/// Same cases as test_listed_values in tests/test_nonnymizer.py (without its NER).
#[test]
fn listed_values() {
    let mask = |values: &str, fuzzy: bool, only: bool, text: &str| {
        let mut catalog = Catalog::load(None).unwrap();
        let values = Values::parse(values, fuzzy, only, &mut catalog.categories).unwrap();
        let mut engine = Engine::new(catalog, Config { replace: Replace::Indexed, ..Config::default() });
        engine.values = Some(values);
        let mut out = vec![];
        engine.mask(text.as_bytes(), &mut out, format_codec("text").unwrap(), false).unwrap();
        String::from_utf8(out).unwrap()
    };
    let src = "john doe, JOHN\nDOE and John Doe; id 48213; ann@example.com\n";
    assert_eq!(mask("person_name: [John Doe]\ncustomer_id: [48213]\n", true, false, src),
               "__FULL_NAME_1__, __FULL_NAME_1__ and __FULL_NAME_1__; id __CUSTOMER_ID_1__; __EMAIL_ADDRESS_1__\n");
    assert_eq!(mask(r#"{"customer_id": ["48213"]}"#, false, true, src), "john doe, JOHN\nDOE and John Doe; id __CUSTOMER_ID_1__; ann@example.com\n");
    for (bad, err) in [("[a]", "expected a mapping"), ("Person: [a]", "invalid category"), ("a: [x]\nb: [X]", "listed under both"),
                       ("a: [' ,']", "is empty"), ("a: b", "expected a mapping"), ("a: [", "not valid YAML")] {
        let e = Values::parse(bad, true, false, &mut vec![]).err().unwrap_or_else(|| panic!("{bad}"));
        assert!(e.contains(err), "{bad}: {e}");
    }
}

/// Same cases as test_indexed_placeholders in tests/test_nonnymizer.py.
#[test]
fn indexed_placeholders() {
    let mask = |catalog: Catalog, text: &str| {
        let mut out = vec![];
        let cfg = Config { replace: Replace::Indexed, ..Config::default() };
        Engine::new(catalog, cfg).mask(text.as_bytes(), &mut out, format_codec("text").unwrap(), false).unwrap();
        String::from_utf8(out).unwrap()
    };
    let src = "ann@example.com bob@example.org ann@example.com 198.51.100.7 password=hunter2hunter2\n";
    assert_eq!(mask(Catalog::load_all(&[], true).unwrap(), src),
               "__EMAIL_ADDRESS_1__ __EMAIL_ADDRESS_2__ __EMAIL_ADDRESS_1__ __IP4_ADDRESS_1__ password=__CREDENTIAL_1__\n");
    let mut data: Value = serde_json::from_str(nonnymizer::catalog::DEFAULT_CATALOG).unwrap();
    data["replace"]["placeholder"]["email"] = "<mail {n}>".into();
    data["replace"]["placeholder"]["ipv4"] = "[ip]".into();
    assert_eq!(mask(Catalog::from_str(&data.to_string()).unwrap(), "ann@example.com 198.51.100.7"), "<mail 1> [ip]_1");
}

/// Same tokens as test_hash_tokens in tests/test_nonnymizer.py.
#[test]
fn hash_tokens() {
    let engine = || Engine::new(Catalog::load(None).unwrap(), Config { replace: Replace::Hash, hash_key: Some("k".into()), ..Config::default() });
    let mut e = engine();
    assert_eq!(e.replacer.get("person_name", "John Baker", Replace::Hash).unwrap(), "__FULL_NAME_dklq23__");
    let mut out = vec![];
    e.mask("ip 10.1.1.1 and ip 10.1.1.1, mail ann@example.com\n".as_bytes(), &mut out, format_codec("text").unwrap(), false).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "ip __IP4_ADDRESS_ckpzvl__ and ip __IP4_ADDRESS_ckpzvl__, mail __EMAIL_ADDRESS_blvdmq__\n");
    let mut e = engine();
    e.replacer.owner.insert("__FULL_NAME_dklq23__".into(), "Someone Else".into());
    assert_eq!(e.replacer.get("person_name", "John Baker", Replace::Hash).unwrap(), "__FULL_NAME_cdklq23__");
    let bad = r#"{"schema": 1, "categories": ["email"], "patterns": [], "replace": {"hash": {"email": "__EMAIL__"}}}"#;
    assert!(Catalog::from_str(bad).err().unwrap().contains("{hash}"));
}
