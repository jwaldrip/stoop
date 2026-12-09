//! Read legacy hook option declarations without enabling unit execution.

use super::{Arity, Hook, OptionDeclaration, ParsedHook};
use serde::Deserialize;
use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::Path;

const MAX_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Document {
    units: Option<Units>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Units {
    suite: Vec<RawSuite>,
}

#[derive(Deserialize)]
struct RawSuite {
    id: String,
    cwd: Option<String>,
    #[serde(rename = "match")]
    matches: Vec<String>,
    #[serde(default)]
    options: Vec<RawOption>,
}

#[derive(Deserialize)]
struct RawOption {
    names: Vec<String>,
    values: RawArity,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawArity {
    Integer(i64),
    Text(String),
}

struct Suite {
    id: String,
    cwd: Option<String>,
    matches: Vec<String>,
    options: Vec<OptionDeclaration>,
}

#[derive(Default)]
pub(crate) struct Config {
    suites: Vec<Suite>,
    source: Option<String>,
    pub(crate) legacy: bool,
}

struct ConfigError {
    line: usize,
    col: usize,
    problem: String,
}

impl ConfigError {
    fn at(source: &str, offset: usize, problem: impl Into<String>) -> Self {
        let offset = source.floor_char_boundary(offset.min(source.len()));
        let before = &source[..offset];
        Self {
            line: before.bytes().filter(|&byte| byte == b'\n').count() + 1,
            col: before.rsplit('\n').next().unwrap_or("").chars().count() + 1,
            problem: problem.into(),
        }
    }

    fn named(source: &str, name: &str, problem: impl Into<String>) -> Self {
        Self::at(source, source.rfind(name).unwrap_or(0), problem)
    }

    fn warning(&self) -> String {
        format!(
            "stoop: .stoop.toml:{}:{}: {}; ignoring hook option declarations and running the full command",
            self.line, self.col, super::safe(&self.problem)
        )
    }
}

fn read_regular_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let check = |metadata: std::fs::Metadata| {
        if !metadata.is_file() {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a regular file",
            ))
        } else if metadata.len() > limit {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file exceeds size limit",
            ))
        } else {
            Ok(())
        }
    };
    check(std::fs::metadata(path)?)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    check(file.metadata()?)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    Ok(bytes)
}

fn load(root: &Path) -> Result<Config, ConfigError> {
    let path = root.join(".stoop.toml");
    let source = match read_regular_bounded(&path, MAX_CONFIG_BYTES) {
        Ok(bytes) => String::from_utf8(bytes)
            .map_err(|_| ConfigError::at("", 0, "configuration is not UTF-8"))?,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && std::fs::symlink_metadata(&path)
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(Config::default());
        }
        Err(error) => {
            return Err(ConfigError::at(
                "",
                0,
                format!("cannot read configuration: {error}"),
            ))
        }
    };
    let document: Document = toml::from_str(&source).map_err(|error: toml::de::Error| {
        ConfigError::at(
            &source,
            error.span().map_or(0, |span| span.start),
            error.message(),
        )
    })?;
    let legacy = document.units.is_some();
    let mut ids = HashSet::new();
    let mut suites = Vec::new();
    for raw in document.units.unwrap_or_default().suite {
        if raw.id.is_empty() || !ids.insert(raw.id.clone()) {
            return Err(ConfigError::named(
                &source,
                &raw.id,
                "suite id is empty or duplicated",
            ));
        }
        if raw.cwd.as_deref().is_some_and(|cwd| {
            cwd != "."
                && (cwd.is_empty()
                    || cwd.starts_with('/')
                    || cwd.contains(['\\', ':'])
                    || cwd.split('/').any(|part| matches!(part, "" | "." | "..")))
        }) {
            return Err(ConfigError::named(
                &source,
                "cwd",
                "suite cwd must be root-relative",
            ));
        }
        if raw.matches.is_empty() {
            return Err(ConfigError::named(
                &source,
                "match",
                "suite match must not be empty",
            ));
        }
        let matches = raw
            .matches
            .iter()
            .map(|word| {
                super::normalize(word).map_err(|problem| ConfigError::named(&source, word, problem))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut names = HashSet::new();
        let mut options = Vec::new();
        for option in raw.options {
            if option.names.is_empty()
                || option.names.iter().any(|name| {
                    !name.starts_with('-')
                        || name.len() <= 1
                        || name == "--"
                        || name.contains('=')
                        || name.chars().any(char::is_whitespace)
                        || !names.insert(name.clone())
                })
            {
                return Err(ConfigError::named(
                    &source,
                    "names",
                    "invalid or duplicate option name",
                ));
            }
            let arity = match option.values {
                RawArity::Integer(0) => Arity::Zero,
                RawArity::Integer(1) => Arity::One,
                RawArity::Text(text) if text == "many" => Arity::Many,
                _ => {
                    return Err(ConfigError::named(
                        &source,
                        "values",
                        "option values must be 0, 1, or 'many'",
                    ))
                }
            };
            options.push(OptionDeclaration {
                names: option.names,
                arity,
            });
        }
        suites.push(Suite {
            id: raw.id,
            cwd: raw.cwd,
            matches,
            options,
        });
    }
    Ok(Config {
        suites,
        source: legacy.then_some(source),
        legacy,
    })
}

impl Config {
    pub(crate) fn key_source(&self) -> Option<&[u8]> {
        self.source.as_deref().map(str::as_bytes)
    }

    fn select(&self, argv: &[OsString], cwd: &str) -> Result<Option<&Suite>, ConfigError> {
        let cwd = if cwd.is_empty() { "." } else { cwd };
        let mut selected: Option<&Suite> = None;
        for suite in &self.suites {
            if suite.cwd.as_deref().is_some_and(|expected| expected != cwd)
                || suite.matches.len() != argv.len()
            {
                continue;
            }
            if suite.matches.iter().zip(argv).all(|(expected, actual)| {
                expected == "*"
                    || actual.to_str().is_some_and(|word| {
                        super::normalize(word).is_ok_and(|word| word == *expected)
                    })
            }) {
                if let Some(previous) = selected {
                    return Err(ConfigError::named(
                        self.source.as_deref().unwrap_or(""),
                        &suite.id,
                        format!("suites {} and {} both match", previous.id, suite.id),
                    ));
                }
                selected = Some(suite);
            }
        }
        Ok(selected)
    }
}

pub(crate) struct Prepared {
    pub hook: Option<Hook>,
    pub config: Config,
    pub invalid: bool,
}

pub(crate) fn prepare(
    root: &Path,
    cwd: &str,
    argv: &[OsString],
    literal: bool,
) -> (Option<String>, Result<Prepared, String>) {
    let parsed = if literal {
        None
    } else {
        match super::parse(argv) {
            Ok(parsed) => parsed,
            Err(error) => return (None, Err(error)),
        }
    };
    prepare_parsed(root, cwd, argv, parsed)
}

pub(crate) fn finish(
    root: &Path,
    cwd: &str,
    argv: &[OsString],
    parsed: ParsedHook,
) -> (Option<String>, Result<Prepared, String>) {
    prepare_parsed(root, cwd, argv, Some(parsed))
}

fn prepare_parsed(
    root: &Path,
    cwd: &str,
    argv: &[OsString],
    parsed: Option<ParsedHook>,
) -> (Option<String>, Result<Prepared, String>) {
    let mut warning = None;
    let mut invalid = false;
    let config = match load(root) {
        Ok(config) => config,
        Err(error) => {
            warning = Some(error.warning());
            invalid = true;
            Config::default()
        }
    };
    let suite = if invalid || parsed.is_none() {
        None
    } else {
        match config.select(argv, cwd) {
            Ok(suite) => suite,
            Err(error) => {
                warning = Some(error.warning());
                invalid = true;
                None
            }
        }
    };
    let hook = parsed
        .map(|parsed| parsed.finish(argv, suite.map_or(&[], |suite| &suite.options)))
        .transpose();
    (
        warning,
        hook.map(|hook| Prepared {
            hook,
            config,
            invalid,
        }),
    )
}
