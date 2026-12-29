//! A local CI report. This path never submits job metrics.
mod github;
pub(crate) mod price;
mod savings;

use serde_json::Value;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const HELP: &str = "\
stoop report ci --repo OWNER/REPO --run ID[:ATTEMPT] [--compare ID[:ATTEMPT]]
stoop report ci --input REPORT.json
  --format html|json  self-contained HTML (default), or evidence for offline use
  --output FILE       create a new file; omit or use - for standard output

Reads GitHub Actions with gh. Specify the baseline first and the later run
second. Keep the report private: it includes job names and links to the runs.
--input reads a previous JSON report without contacting GitHub.";
const MAX_INPUT: u64 = 64 * 1024 * 1024;

// Reuse references are canonical run/attempt pairs, never arbitrary log text.
pub(crate) fn reused(value: Option<&Value>) -> Result<Option<Vec<String>>, &'static str> {
    let Some(value) = value else {
        return Ok(None);
    };
    let list = value.as_array().ok_or("invalid reused evidence")?;
    if list.is_empty() || list.len() > 256 {
        return Err("invalid reused evidence");
    }
    let mut result = Vec::with_capacity(list.len());
    for item in list {
        let s = item.as_str().ok_or("invalid reused evidence")?;
        let (run, attempt) = s.split_once('/').ok_or("invalid reused evidence")?;
        let canonical = |part: &str| {
            part.parse::<u64>()
                .ok()
                .is_some_and(|n| n > 0 && n.to_string() == part)
        };
        if !canonical(run) || !canonical(attempt) {
            return Err("invalid reused evidence");
        }
        result.push(s.to_owned());
    }
    Ok(Some(result))
}

/// The evidence of a leg skipped by signed passes, which has no job log: one
/// entry per command, only the named fields, and the ref that holds the record,
/// which names its signer, command and time.
pub(crate) fn signed(value: &Value) -> Option<Value> {
    let entries = value.as_array().filter(|entries| !entries.is_empty())?;
    entries
        .iter()
        .map(signed_command)
        .collect::<Option<Vec<_>>>()
        .map(Value::Array)
}

/// The command key a signed entry's ref names.
pub(crate) fn signed_key(entry: &Value) -> Option<&str> {
    entry["ref"].as_str()?.split('/').nth(3)
}

fn signed_command(value: &Value) -> Option<Value> {
    let text = |name: &str| {
        value[name]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
    };
    let (signer, key_id, reference, os, arch) = (
        text("signer")?,
        text("key_id")?,
        text("ref")?,
        text("os")?,
        text("arch")?,
    );
    let finished = value["finished"].as_u64()?;
    let hex = |part: &str| {
        part.len() == 16
            && part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let (signed_by, rest) = reference
        .strip_prefix("refs/stoop-passes/")?
        .split_once('/')?;
    let (command, leaf) = rest.split_once('/')?;
    let (time, unique) = leaf.split_once('-')?;
    let canonical = hex(signed_by)
        && signed_by == key_id
        && !command.is_empty()
        && command
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && time == finished.to_string()
        && hex(unique);
    canonical.then(|| {
        serde_json::json!({"signer":signer,"key_id":key_id,"ref":reference,"os":os,"arch":arch,"finished":finished})
    })
}

pub(crate) fn reuse_label(log: &str, reused: &[String]) -> String {
    let run = log
        .split_once("/actions/runs/")
        .and_then(|(_, tail)| tail.split_once("/job/"))
        .map(|(run, _)| run)
        .unwrap_or("");
    let originals = reused
        .iter()
        .filter_map(|item| item.split_once('/'))
        .map(|(run, attempt)| format!("run {run} attempt {attempt}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("Replay job log, run {run}; original recordings: {originals}")
}

type Attempt = (u64, Option<u64>);

enum Source {
    Actions {
        repo: String,
        run: Attempt,
        compare: Option<Attempt>,
    },
    File(PathBuf),
}

struct Options {
    source: Source,
    json: bool,
    output: Option<PathBuf>,
}

fn attempt(raw: &str) -> Result<Attempt, &'static str> {
    let number = |s: &str| {
        s.parse::<u64>()
            .ok()
            .filter(|n| *n > 0 && s.as_bytes()[0].is_ascii_digit())
            .ok_or("expected a positive run ID and optional :ATTEMPT")
    };
    match raw.split_once(':') {
        Some((run, which)) => Ok((number(run)?, Some(number(which)?))),
        None => Ok((number(raw)?, None)),
    }
}

fn valid_repo(repo: &str) -> bool {
    repo.split_once('/').is_some_and(|(owner, name)| {
        [owner, name].iter().all(|part| {
            !part.is_empty()
                && !matches!(*part, "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    })
}

fn options(args: &[OsString]) -> Result<Options, &'static str> {
    let (mut repo, mut run, mut compare, mut input, mut output, mut format) =
        (None, None, None, None, None, None);
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .filter(|v| !v.is_empty())
            .ok_or("missing option value")?;
        let text = || value.to_str().ok_or("expected UTF-8 option value");
        match flag.to_str() {
            Some("--repo") if repo.is_none() => repo = Some(text()?),
            Some("--run") if run.is_none() => run = Some(attempt(text()?)?),
            Some("--compare") if compare.is_none() => compare = Some(attempt(text()?)?),
            Some("--input") if input.is_none() => input = Some(PathBuf::from(value)),
            Some("--output") if output.is_none() => output = Some(PathBuf::from(value)),
            Some("--format") if format.is_none() => format = Some(text()?),
            _ => return Err("unknown or repeated option"),
        }
    }
    let source = match (repo, run, compare, input) {
        (None, None, None, Some(path)) => Source::File(path),
        (Some(repo), Some(run), compare, None) if valid_repo(repo) => Source::Actions {
            repo: repo.to_owned(),
            run,
            compare,
        },
        _ => return Err("use --repo OWNER/REPO with --run, or --input alone"),
    };
    let json = match format.unwrap_or("html") {
        "html" => false,
        "json" => true,
        _ => return Err("--format must be html or json"),
    };
    Ok(Options {
        source,
        json,
        output: output.filter(|p| p != Path::new("-")),
    })
}

fn load(path: &Path) -> Result<Value, String> {
    let file = File::open(path).map_err(|e| format!("cannot open input: {e}"))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > MAX_INPUT {
        return Err("expected a JSON report file of at most 64 MiB".into());
    }
    let data: Value =
        serde_json::from_reader(BufReader::new(file.take(MAX_INPUT + 1))).map_err(|e| {
            format!(
                "invalid report JSON at line {}, column {}",
                e.line(),
                e.column()
            )
        })?;
    if data["schema"] != "stoop.ci.report/1"
        || !data["repo"].as_str().is_some_and(valid_repo)
        || !data["runs"].as_array().is_some_and(|runs| {
            (1..=2).contains(&runs.len())
                && runs.iter().all(|run| {
                    run["id"].as_u64().is_some_and(|n| n > 0)
                        && run["attempt"].as_u64().is_some_and(|n| n > 0)
                        && run["plan"]["entries"].is_array()
                        && run["warnings"].is_array()
                        && run["jobs"].as_array().is_some_and(|jobs| {
                            jobs.iter().all(|job| {
                                job["id"].as_u64().is_some_and(|n| n > 0)
                                    && job["name"].is_string()
                                    && job["commands"].is_array()
                            })
                        })
                })
        })
    {
        return Err("expected a stoop.ci.report/1 document with one or two runs".into());
    }
    Ok(data)
}

// Keep the embedded JSON inert even if a key or value contains HTML or an
// entity reference. The report reads the original JSON through textContent.
struct Embedded;
impl serde_json::ser::Formatter for Embedded {
    fn write_string_fragment<W: Write + ?Sized>(
        &mut self,
        writer: &mut W,
        text: &str,
    ) -> io::Result<()> {
        let mut start = 0;
        for (i, ch) in text.match_indices(['<', '>', '&', '\u{2028}', '\u{2029}']) {
            writer.write_all(&text.as_bytes()[start..i])?;
            write!(writer, "\\u{:04x}", ch.chars().next().unwrap() as u32)?;
            start = i + ch.len();
        }
        writer.write_all(&text.as_bytes()[start..])
    }
}

fn asset(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let mut encoded = crate::pass::encode_chunk(bytes).into_bytes();
    for byte in &mut encoded {
        match *byte {
            b'-' => *byte = b'+',
            b'_' => *byte = b'/',
            _ => (),
        }
    }
    encoded.resize(encoded.len().next_multiple_of(4), b'=');
    out.write_all(&encoded)
}

fn render(out: &mut impl Write, data: &Value, json: bool) -> io::Result<()> {
    if json {
        serde_json::to_writer(&mut *out, data)?;
        return writeln!(out);
    }
    let mut template = include_str!("report.html");
    while let Some((before, token)) = template.split_once("__STOOP_") {
        out.write_all(before.as_bytes())?;
        let (name, rest) = token.split_once("__").expect("closed report token");
        match name {
            "DATA" => serde::Serialize::serialize(
                data,
                &mut serde_json::Serializer::with_formatter(&mut *out, Embedded),
            )?,
            "ICON" => asset(out, include_bytes!("../../assets/favicon-32.png"))?,
            "LOGO" => out.write_all(include_bytes!("../../assets/stoop-logo-on-light.svg"))?,
            "MONO" => asset(
                out,
                include_bytes!("../../site/static/fonts/IBMPlexMono-normal-400.woff2"),
            )?,
            "SANS" => asset(
                out,
                include_bytes!("../../site/static/fonts/IBMPlexSans-normal-400.woff2"),
            )?,
            "PHOTO" => asset(
                out,
                include_bytes!("../../site/static/images/04-city-800.webp"),
            )?,
            _ => unreachable!("unknown report token"),
        }
        template = rest;
    }
    out.write_all(template.as_bytes())
}

fn generate(opts: Options) -> Result<(), String> {
    let mut data = match opts.source {
        Source::Actions { repo, run, compare } => github::collect(&repo, run, compare)?,
        Source::File(path) => load(&path)?,
    };
    savings::normalize(&mut data)?;
    if let Some(path) = opts.output {
        let mut open = OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
        let file = open
            .open(&path)
            .map_err(|e| format!("cannot create report: {e}"))?;
        let mut out = BufWriter::new(file);
        render(&mut out, &data, opts.json).and_then(|()| out.flush())
    } else {
        let mut out = BufWriter::new(io::stdout().lock());
        render(&mut out, &data, opts.json).and_then(|()| out.flush())
    }
    .map_err(|e| format!("cannot write report: {e}"))
}

pub(crate) fn command(args: &[OsString]) -> i32 {
    if matches!(args, [arg] if arg == "--help" || arg == "-h") {
        println!("{HELP}");
        return 0;
    }
    let opts = match options(args) {
        Ok(opts) => opts,
        Err(e) => {
            eprintln!("stoop report ci: {e}\n{HELP}");
            return 2;
        }
    };
    match generate(opts) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("stoop report ci: {}", crate::run::safe(&e));
            1
        }
    }
}
