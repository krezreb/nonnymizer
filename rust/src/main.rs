//! nonnyr: the Rust nonnymizer CLI. Exit codes: 0 complete, 1 invalid input or failure, 2 unresolved findings.

use nonnymizer::catalog::Catalog;
use nonnymizer::engine::{format_codec, Config, Engine, Replace};
use nonnymizer::layers::Dialect;
use nonnymizer::values::Values;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: nonnyr {detect|mask|check} [input] [options]

common:  --catalog FILE (repeatable)  --credentials  --format text|jsonl|sql|json|yaml  --encoding utf-8  --sql-dialect ansi|postgres|mysql|sqlite
         --chunk-size N[k|M]  --back-context N  --max-region N[k|M]  --max-depth N  --max-decoded N  --max-document N[k|M]
         --values FILE (category: [value, ...], YAML or JSON)  --values-mode atop|only  --values-match exact|fuzzy
detect:  --report FILE
mask:    --output FILE  --report FILE  --replace synthetic|placeholder|indexed|hash  --locale en|fr|de  --partial  --mask-keys
         --hash-key KEY (or NONNY_HASH_KEY; default: the keymap's, else random)  --keymap FILE (hash tokens and originals, mode 0600)";

fn err(msg: &str) {
    eprintln!("nonnyr: {msg}");
}

fn size(v: &str) -> Result<usize, String> {
    let (num, mult) = match v.chars().last() {
        Some('k' | 'K') => (&v[..v.len() - 1], 1024),
        Some('m' | 'M') => (&v[..v.len() - 1], 1024 * 1024),
        _ => (v, 1),
    };
    num.parse::<usize>().map(|n| n * mult).map_err(|_| format!("invalid size {v:?}"))
}

struct Args {
    command: String,
    input: Option<String>,
    opts: std::collections::HashMap<String, String>,
    catalogs: Vec<String>,
    flags: std::collections::HashSet<String>,
}

fn parse(argv: Vec<String>) -> Result<Args, String> {
    let mut it = argv.into_iter();
    let command = it.next().ok_or(USAGE)?;
    if !["detect", "mask", "check"].contains(&command.as_str()) {
        return Err(USAGE.into());
    }
    let (mut input, mut opts, mut flags, mut catalogs) = (None, std::collections::HashMap::new(), std::collections::HashSet::new(), vec![]);
    let with_value = ["--catalog", "--format", "--encoding", "--sql-dialect", "--chunk-size", "--back-context", "--max-region", "--max-depth", "--max-decoded", "--max-document", "--report", "--output", "--replace", "--locale", "--hash-key", "--keymap", "--values", "--values-mode", "--values-match"];
    let bools = ["--partial", "--mask-keys", "--credentials"];
    while let Some(a) = it.next() {
        let (k, inline) = match a.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        if with_value.contains(&k.as_str()) {
            let v = match inline {
                Some(v) => v,
                None => it.next().ok_or(format!("{k} needs a value"))?,
            };
            if k == "--catalog" {
                catalogs.push(v);
            } else {
                opts.insert(k, v);
            }
        } else if bools.contains(&k.as_str()) {
            flags.insert(k);
        } else if k == "-h" || k == "--help" {
            return Err(USAGE.into());
        } else if k.starts_with("--") {
            return Err(format!("unknown option {k}\n{USAGE}"));
        } else if input.is_none() {
            input = Some(a);
        } else {
            return Err(format!("unexpected argument {a:?}"));
        }
    }
    Ok(Args { command, input, opts, flags, catalogs })
}

fn config(a: &Args) -> Result<Config, String> {
    let mut c = Config::default();
    let get = |k: &str| a.opts.get(k).map(String::as_str);
    if let Some(v) = get("--chunk-size") { c.chunk_size = size(v)?; }
    if let Some(v) = get("--back-context") { c.back_context = v.parse().map_err(|_| "invalid --back-context")?; }
    if let Some(v) = get("--max-region") { c.max_region = size(v)?; }
    if let Some(v) = get("--max-depth") { c.max_depth = v.parse().map_err(|_| "invalid --max-depth")?; }
    if let Some(v) = get("--max-decoded") { c.max_decoded_factor = v.parse().map_err(|_| "invalid --max-decoded")?; }
    if let Some(v) = get("--max-document") { c.max_document = size(v)?; }
    if let Some(v) = get("--sql-dialect") { c.sql_dialect = Some(Dialect::parse(v).ok_or(format!("invalid --sql-dialect {v:?}"))?); }
    if let Some(v) = get("--replace") {
        c.replace = match v {
            "placeholder" => Replace::Placeholder,
            "indexed" => Replace::Indexed,
            "synthetic" => Replace::Synthetic,
            "hash" => Replace::Hash,
            _ => return Err(format!("invalid --replace {v:?}")),
        };
    }
    // the variable keeps the key out of the process list; the only NONNY_ variable nonnyr reads
    c.hash_key = get("--hash-key").map(String::from).or_else(|| std::env::var("NONNY_HASH_KEY").ok());
    if let Some(v) = get("--locale") { c.locale = v.into(); }
    c.partial = a.flags.contains("--partial");
    c.mask_keys = a.flags.contains("--mask-keys");
    if let Some(e) = get("--encoding") {
        if !matches!(e.to_lowercase().replace('_', "-").as_str(), "utf-8" | "utf8") {
            return Err(format!("the Rust implementation reads utf-8 only (got --encoding {e})"));
        }
    }
    Ok(c)
}

fn input(a: &Args) -> Result<Box<dyn Read>, String> {
    Ok(match &a.input {
        Some(p) => Box::new(io::BufReader::with_capacity(1 << 16, File::open(p).map_err(|e| format!("cannot read input: {p}: {e}"))?)),
        None => Box::new(io::stdin().lock()),
    })
}

fn tmp_beside(path: &str) -> String {
    let p = Path::new(path);
    let dir = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    dir.join(format!(".{}.nonnyr-{}.tmp", p.file_name().and_then(|n| n.to_str()).unwrap_or("out"), std::process::id())).to_string_lossy().into_owned()
}

/// Written with mode 0600 like the Python CLI's files: a keymap holds PII in the clear.
fn write_atomic(path: &str, data: &[u8]) -> Result<(), String> {
    let tmp = tmp_beside(path);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(&tmp).and_then(|mut f| f.write_all(data)).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// {"hash_key": ..., "tokens": {token: original}}, or an empty object for a keymap that does not exist yet.
fn read_keymap(path: &str) -> Result<serde_json::Value, String> {
    if !Path::new(path).exists() {
        return Ok(serde_json::json!({}));
    }
    let km: serde_json::Value = std::fs::read_to_string(path).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string())).map_err(|e| format!("{path}: {e}"))?;
    if !km["tokens"].as_object().is_some_and(|t| t.values().all(|v| v.is_string())) {
        return Err(format!("{path}: not a keymap (expected {{\"hash_key\": ..., \"tokens\": {{token: value}}}})"));
    }
    Ok(km)
}

fn run(a: Args) -> Result<u8, String> {
    let mut catalog = Catalog::load_all(&a.catalogs, a.flags.contains("--credentials")).map_err(|e| format!("cannot load catalog: {e}"))?;
    if a.command == "check" {
        let errs = catalog.check_examples();
        for e in &errs {
            err(e);
        }
        eprintln!("{} patterns, {} example failures", catalog.patterns.len(), errs.len());
        return Ok(if errs.is_empty() { 0 } else { 1 });
    }
    let fmt_name = a.opts.get("--format").map(String::as_str).unwrap_or("text");
    let fmt = format_codec(fmt_name).ok_or(format!("format {fmt_name:?} not supported (supported: text, jsonl, sql, json, yaml)"))?;
    let mut cfg = config(&a)?;
    let keymap = a.opts.get("--keymap").filter(|_| a.command == "mask");
    if keymap.is_some() && cfg.replace != Replace::Hash {
        return Err("--keymap needs --replace hash".into());
    }
    let km = keymap.map(|p| read_keymap(p)).transpose()?.unwrap_or_default();
    if cfg.hash_key.is_none() {
        cfg.hash_key = km["hash_key"].as_str().map(String::from);
    }
    let values = match a.opts.get("--values") {
        None => None,
        Some(p) => {
            let only = match a.opts.get("--values-mode").map_or("atop", String::as_str) {
                "atop" => false,
                "only" => true,
                v => return Err(format!("invalid --values-mode {v:?}")),
            };
            let fuzzy = match a.opts.get("--values-match").map_or("exact", String::as_str) {
                "exact" => false,
                "fuzzy" => true,
                v => return Err(format!("invalid --values-match {v:?}")),
            };
            let text = std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
            Some(Values::parse(&text, fuzzy, only, &mut catalog.categories)?)
        }
    };
    let mut engine = Engine::new(catalog, cfg);
    engine.values = values;
    for (t, v) in km["tokens"].as_object().into_iter().flatten() {
        engine.replacer.owner.insert(t.clone(), v.as_str().unwrap_or_default().to_string());
    }
    if a.command == "detect" {
        let mut out: Box<dyn Write> = match a.opts.get("--report") {
            Some(p) => Box::new(BufWriter::new(File::create(p).map_err(|e| e.to_string())?)),
            None => Box::new(BufWriter::new(io::stdout().lock())),
        };
        let summary = engine
            .detect(input(&a)?, fmt, |rec| writeln!(out, "{rec}").map_err(|e| e.to_string()))
            .map_err(|e| format!("cannot process input: {e}"))?;
        out.flush().map_err(|e| e.to_string())?;
        eprintln!("nonnyr: {}, {} findings, {} unresolved", summary["status"].as_str().unwrap(), summary["findings"], summary["unresolved"]);
        return Ok(if summary["status"] == "complete" { 0 } else { 2 });
    }
    if let (Some(o), Some(i)) = (a.opts.get("--output"), &a.input) {
        if Path::new(o).canonicalize().ok().is_some_and(|p| Some(p) == Path::new(i).canonicalize().ok()) {
            return Err("--output must not overwrite the input file".into());
        }
    }
    let output = a.opts.get("--output").cloned();
    let (summary, records) = match &output {
        Some(path) => {
            let tmp = tmp_beside(path);
            let mut w = BufWriter::new(File::create(&tmp).map_err(|e| e.to_string())?);
            let r = engine.mask(input(&a)?, &mut w, fmt, a.opts.contains_key("--report"));
            w.flush().map_err(|e| e.to_string())?;
            drop(w);
            match r {
                Ok((s, recs)) if s["output"] == "written" => {
                    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
                    (s, recs)
                }
                Ok(x) => {
                    let _ = std::fs::remove_file(&tmp);
                    x
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(format!("cannot process input: {e}"));
                }
            }
        }
        None => {
            let mut w = BufWriter::new(io::stdout().lock());
            let r = engine.mask(input(&a)?, &mut w, fmt, a.opts.contains_key("--report")).map_err(|e| format!("cannot process input: {e}"))?;
            w.flush().map_err(|e| e.to_string())?;
            r
        }
    };
    if let Some(p) = a.opts.get("--report") {
        let body: String = records.iter().map(|r| format!("{r}\n")).collect();
        write_atomic(p, body.as_bytes())?;
    }
    if let (Some(p), true) = (keymap, summary["output"] == "written") {
        let tokens: std::collections::BTreeMap<_, _> = engine.replacer.owner.iter().collect();
        let km = serde_json::json!({"hash_key": engine.replacer.hash_key, "tokens": tokens});
        write_atomic(p, (serde_json::to_string_pretty(&km).unwrap() + "\n").as_bytes())?;
    }
    for r in &records {
        if r["type"] == "unresolved" {
            err(&format!("unresolved {} at bytes {}: {}", r.get("category").and_then(|c| c.as_str()).unwrap_or(""), r["source"], r["reason"].as_str().unwrap_or("")));
        }
    }
    for w in summary["warnings"].as_array().into_iter().flatten() {
        err(&format!("warning: {}", w.as_str().unwrap_or("")));
    }
    eprintln!("nonnyr: {}, {} findings, {} unresolved", summary["status"].as_str().unwrap(), summary["findings"], summary["unresolved"]);
    if summary["output"] == "stopped" {
        err("output stopped at the first unresolved finding (use --partial to override)");
    }
    Ok(if summary["status"] == "complete" { 0 } else { 2 })
}

fn main() -> ExitCode {
    let args = match parse(std::env::args().skip(1).collect()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    match run(args) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            err(&e);
            ExitCode::from(1)
        }
    }
}
