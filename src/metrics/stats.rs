use super::format::fmt_duration;
use super::measure::Counters;
use crate::sys::{create_store_dir_all, Stored};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: u8 = 1;
const MAX_BYTES: u64 = 1024 * 1024;
const LOCK_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Default, Serialize, Deserialize)]
struct Days {
    v: u8,
    days: BTreeMap<String, Counters>,
}

impl Days {
    fn empty() -> Self {
        Self {
            v: VERSION,
            days: BTreeMap::new(),
        }
    }
}

#[derive(Debug)]
enum LoadError {
    Io(io::Error),
    Corrupt,
    Newer,
}

fn regular_read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsafe metrics file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "metrics file is too large",
        ));
    }
    Ok(Some(bytes))
}

fn load(path: &Path) -> Result<Days, LoadError> {
    let Some(bytes) = regular_read(path).map_err(LoadError::Io)? else {
        return Ok(Days::empty());
    };
    let data: Days = serde_json::from_slice(&bytes).map_err(|_| LoadError::Corrupt)?;
    if data.v > VERSION {
        return Err(LoadError::Newer);
    }
    if data.v != VERSION || data.days.keys().any(|day| !valid_date(day)) {
        return Err(LoadError::Corrupt);
    }
    Ok(data)
}

fn lock(store: &Path, dir: &Path) -> io::Result<File> {
    create_store_dir_all(store, dir)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .stored(store);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(dir.join("days.lock"))?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsafe metrics lock",
        ));
    }
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(error) => {
                let error = io::Error::from(error);
                if error.kind() != io::ErrorKind::WouldBlock || Instant::now() >= deadline {
                    return Err(error);
                }
                std::thread::sleep(
                    Duration::from_millis(2)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
    }
}

fn child_directory(store: &Path, parent: &Path, name: &str) -> io::Result<PathBuf> {
    let dir = parent.join(name);
    match fs::DirBuilder::new().stored(store).create(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    if !fs::symlink_metadata(&dir)?.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsafe metrics directory",
        ));
    }
    Ok(dir)
}

fn update(store: &Path, contribution: Counters) -> io::Result<()> {
    create_store_dir_all(store, store)?;
    let metrics = child_directory(store, store, super::exclusion::directory())?;
    let dir = child_directory(store, &metrics, "v1")?;
    let _guard = lock(store, &dir)?;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .stored(store)
        .open(store.join(".gitignore"))
    {
        Ok(mut file) => file.write_all(b"*\n")?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let path = dir.join("days.json");
    let mut data = match load(&path) {
        Ok(data) => data,
        Err(LoadError::Corrupt) => {
            fs::remove_file(&path)?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt metrics file",
            ));
        }
        Err(LoadError::Newer) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "newer metrics format",
            ))
        }
        Err(LoadError::Io(error)) => return Err(error),
    };
    let day = today();
    let cutoff = date(day.saturating_sub(400));
    data.days.retain(|key, _| key >= &cutoff);
    data.days.entry(date(day)).or_default().add(contribution);
    let body = serde_json::to_vec(&data).map_err(io::Error::other)?;
    let temporary = path.with_extension(format!("tmp{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .stored(store)
        .open(&temporary)?;
    file.write_all(&body)?;
    drop(file);
    fs::rename(temporary, path)
}

pub(crate) fn note(store: &Path, contribution: Option<Counters>) {
    let Some(contribution) = contribution else {
        return;
    };
    if !crate::overlay::available() || crate::run::env_switch("STOOP_OFF", true) {
        return;
    }
    if let Err(error) = update(store, contribution) {
        if crate::run::env_flag("STOOP_DEBUG") {
            eprintln!("stoop: metrics: {error}");
        }
    }
}

fn today() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_div(86_400)
        .min(i64::MAX as u64) as i64
}

// Gregorian civil date for a count of days since 1970-01-01, using integer arithmetic.
fn date(day: i64) -> String {
    let z = day + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dom = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    format!("{year:04}-{month:02}-{dom:02}")
}

fn valid_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes
            .iter()
            .enumerate()
            .any(|(i, byte)| i != 4 && i != 7 && !byte.is_ascii_digit())
    {
        return false;
    }
    let Ok(year) = value[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = value[5..7].parse::<usize>() else {
        return false;
    };
    let Ok(day) = value[8..10].parse::<u32>() else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let months = [
        0,
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    month > 0 && month <= 12 && day > 0 && day <= months[month]
}

#[derive(Serialize)]
struct Window {
    name: &'static str,
    from: String,
    to: String,
    checks: u64,
    skipped: u64,
    skipped_unknown: u64,
    skip_rate_pct: Option<u64>,
    saved_ms: u64,
    overhead_ms: u64,
    net_saved_ms: i128,
    largest_saved_ms: u64,
    longest_unchanged_s: u64,
    inputs_checked: u64,
}

fn windows(data: &Days, day: i64) -> Vec<Window> {
    let to = date(day);
    [
        ("1d", Some(1)),
        ("7d", Some(7)),
        ("30d", Some(30)),
        ("all", None),
    ]
    .into_iter()
    .map(|(name, length)| {
        let from = length
            .map(|length| date(day.saturating_sub(length - 1)))
            .unwrap_or_else(|| {
                data.days
                    .keys()
                    .find(|key| *key <= &to)
                    .cloned()
                    .unwrap_or_else(|| to.clone())
            });
        let mut total = Counters::default();
        for (_, counters) in data.days.range(from.clone()..=to.clone()) {
            total.add(*counters);
        }
        let rate = (total.checks != 0)
            .then(|| ((u128::from(total.skipped) * 100) / u128::from(total.checks)) as u64);
        Window {
            name,
            from,
            to: to.clone(),
            checks: total.checks,
            skipped: total.skipped,
            skipped_unknown: total.skipped_unknown,
            skip_rate_pct: rate,
            saved_ms: total.saved_ms,
            overhead_ms: total.overhead_ms,
            net_saved_ms: i128::from(total.saved_ms) - i128::from(total.overhead_ms),
            largest_saved_ms: total.largest_saved_ms,
            longest_unchanged_s: total.longest_unchanged_s,
            inputs_checked: total.inputs_checked,
        }
    })
    .collect()
}

fn signed_duration(value: i128) -> String {
    let magnitude = value.unsigned_abs().min(u128::from(u64::MAX)) as u64;
    if value < 0 {
        format!("-{}", fmt_duration(magnitude))
    } else {
        fmt_duration(magnitude)
    }
}

pub(crate) fn last_30_days(store: &Path) -> io::Result<Counters> {
    let path = store
        .join(super::exclusion::directory())
        .join("v1/days.json");
    let data = load(&path).map_err(|error| match error {
        LoadError::Io(error) => error,
        LoadError::Corrupt => io::Error::new(io::ErrorKind::InvalidData, "corrupt metrics file"),
        LoadError::Newer => io::Error::new(io::ErrorKind::InvalidData, "newer metrics format"),
    })?;
    Ok(window_30(&data, today()))
}

fn window_30(data: &Days, day: i64) -> Counters {
    let mut total = Counters::default();
    for (_, counters) in data.days.range(date(day.saturating_sub(29))..=date(day)) {
        total.add(*counters);
    }
    total
}

pub(crate) fn print(store: &Path, json: bool) {
    let data = match load(
        &store
            .join(super::exclusion::directory())
            .join("v1/days.json"),
    ) {
        Ok(data) => data,
        Err(error) => {
            if crate::run::env_flag("STOOP_DEBUG") {
                eprintln!("stoop: metrics: {error:?}");
            }
            Days::empty()
        }
    };
    let windows = windows(&data, today());
    if json {
        #[derive(Serialize)]
        struct Output<'a> {
            v: u8,
            windows: &'a [Window],
        }
        match serde_json::to_string(&Output {
            v: VERSION,
            windows: &windows,
        }) {
            Ok(output) => println!("{output}"),
            Err(error) if crate::run::env_flag("STOOP_DEBUG") => {
                eprintln!("stoop: metrics: {error}")
            }
            Err(_) => {}
        }
        return;
    }
    println!(
        "{:<24} {:>14} {:>14} {:>14} {:>14}",
        "metric", "1d", "7d", "30d", "all"
    );
    let rows: [(&str, Vec<String>); 9] = [
        (
            "checks",
            windows.iter().map(|w| w.checks.to_string()).collect(),
        ),
        (
            "skipped",
            windows.iter().map(|w| w.skipped.to_string()).collect(),
        ),
        (
            "unknown duration",
            windows
                .iter()
                .map(|w| w.skipped_unknown.to_string())
                .collect(),
        ),
        (
            "skip rate",
            windows
                .iter()
                .map(|w| {
                    w.skip_rate_pct
                        .map_or_else(|| "-".into(), |n| format!("{n}%"))
                })
                .collect(),
        ),
        (
            "minutes saved",
            windows
                .iter()
                .map(|w| (w.saved_ms / 60_000).to_string())
                .collect(),
        ),
        (
            "net time saved",
            windows
                .iter()
                .map(|w| signed_duration(w.net_saved_ms))
                .collect(),
        ),
        (
            "largest save",
            windows
                .iter()
                .map(|w| fmt_duration(w.largest_saved_ms))
                .collect(),
        ),
        (
            "oldest proof used",
            windows
                .iter()
                .map(|w| fmt_duration(w.longest_unchanged_s.saturating_mul(1_000)))
                .collect(),
        ),
        (
            "inputs verified",
            windows
                .iter()
                .map(|w| w.inputs_checked.to_string())
                .collect(),
        ),
    ];
    for (name, values) in rows {
        println!(
            "{:<24} {:>14} {:>14} {:>14} {:>14}",
            name, values[0], values[1], values[2], values[3]
        );
    }
}

pub(crate) fn store_path(o: &crate::run::Opts) -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_default();
    let root = crate::run::root_for(o, &cwd);
    crate::run::store_for(o, &cwd, &root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::measure::Measure;
    #[test]
    fn calendar_boundaries_and_leap_years() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(19_782), "2024-02-29");
        assert_eq!(date(19_783), "2024-03-01");
        assert!(valid_date("2024-02-29"));
        assert!(!valid_date("2023-02-29"));
        assert!(!valid_date("2024-13-01"));
    }
    #[test]
    fn windows_sum_and_keep_maxima() {
        let day = 20_000;
        let mut data = Days::empty();
        for (offset, value) in [(0, 1), (6, 2), (29, 3), (31, 4)] {
            data.days.insert(
                date(day - offset),
                Counters {
                    checks: value,
                    skipped: value,
                    saved_ms: 60_000 * value,
                    largest_saved_ms: value * 10,
                    longest_unchanged_s: value,
                    inputs_checked: value,
                    ..Counters::default()
                },
            );
        }
        let windows = windows(&data, day);
        assert_eq!(
            windows.iter().map(|w| w.checks).collect::<Vec<_>>(),
            [1, 3, 6, 10]
        );
        assert_eq!(
            windows
                .iter()
                .map(|w| w.largest_saved_ms)
                .collect::<Vec<_>>(),
            [10, 20, 30, 40]
        );
        assert_eq!(windows[3].from, date(day - 31));
        assert_eq!(windows[0].skip_rate_pct, Some(100));
        let empty = super::windows(&Days::empty(), day);
        assert_eq!(empty[0].skip_rate_pct, None);
    }

    #[test]
    fn badge_window_includes_thirty_days_and_rejects_corrupt_data() {
        let store = std::env::temp_dir().join(format!("stoop-badge-window-{}", std::process::id()));
        let dir = store.join("metrics/v1");
        fs::create_dir_all(&dir).unwrap();
        let day = 20_000;
        let mut data = Days::empty();
        for (offset, count) in [(30, 100), (29, 2), (0, 3), (-1, 100)] {
            data.days.insert(
                date(day - offset),
                Counters {
                    checks: count,
                    saved_ms: count * 100,
                    ..Counters::default()
                },
            );
        }
        let total = window_30(&data, day);
        assert_eq!(total.checks, 5);
        assert_eq!(total.saved_ms, 500);
        fs::write(dir.join("days.json"), b"bad json").unwrap();
        assert!(last_30_days(&store).is_err());
        fs::remove_dir_all(store).unwrap();
    }

    #[test]
    fn corrupt_storage_is_skipped_then_replaced() {
        let store =
            std::env::temp_dir().join(format!("stoop-metrics-corrupt-{}", std::process::id()));
        let dir = store.join("metrics/v1");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("days.json"), b"bad json").unwrap();
        assert!(update(&store, Measure::ExplainRun.contribution(0).unwrap()).is_err());
        assert!(!dir.join("days.json").exists());
        update(&store, Measure::ExplainRun.contribution(0).unwrap()).unwrap();
        let data = load(&dir.join("days.json")).unwrap();
        assert_eq!(data.days[&date(today())].checks, 1);
        fs::remove_dir_all(store).unwrap();
    }

    #[test]
    fn concurrent_updates_preserve_every_successful_contribution() {
        use std::sync::{Arc, Barrier};
        let store =
            std::env::temp_dir().join(format!("stoop-metrics-concurrent-{}", std::process::id()));
        let barrier = Arc::new(Barrier::new(17));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let barrier = Arc::clone(&barrier);
            let store = store.clone();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                update(
                    &store,
                    Measure::Skip {
                        duration_ms: None,
                        age_s: 0,
                        inputs: 0,
                    }
                    .contribution(0)
                    .unwrap(),
                )
            }));
        }
        barrier.wait();
        let mut completed = 0;
        for thread in threads {
            match thread.join().unwrap() {
                Ok(()) => completed += 1,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("concurrent update failed: {error}"),
            }
        }
        assert!(completed > 0);
        let data = load(&store.join("metrics/v1/days.json")).unwrap();
        assert_eq!(data.days[&date(today())].checks, completed);
        assert_eq!(data.days[&date(today())].skipped, completed);
        fs::remove_dir_all(store).unwrap();
    }

    #[test]
    fn write_discards_only_days_older_than_400() {
        let store =
            std::env::temp_dir().join(format!("stoop-metrics-retention-{}", std::process::id()));
        let dir = store.join("metrics/v1");
        fs::create_dir_all(&dir).unwrap();
        let day = today();
        let mut data = Days::empty();
        data.days.insert(date(day - 401), Counters::default());
        data.days.insert(date(day - 400), Counters::default());
        fs::write(dir.join("days.json"), serde_json::to_vec(&data).unwrap()).unwrap();
        update(&store, Measure::ExplainRun.contribution(0).unwrap()).unwrap();
        let data = load(&dir.join("days.json")).unwrap();
        assert!(!data.days.contains_key(&date(day - 401)));
        assert!(data.days.contains_key(&date(day - 400)));
        assert_eq!(data.days[&date(day)].checks, 1);
        fs::remove_dir_all(store).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn metrics_directory_symlink_is_not_followed_on_write() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("stoop-metrics-link-{}", std::process::id()));
        let store = base.join("store");
        let outside = base.join("outside");
        fs::create_dir_all(&store).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, store.join("metrics")).unwrap();
        assert!(update(&store, Measure::ExplainRun.contribution(0).unwrap()).is_err());
        assert!(!outside.join("v1").exists());
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn metrics_temporary_file_symlink_is_not_followed() {
        use std::os::unix::fs::symlink;
        let base =
            std::env::temp_dir().join(format!("stoop-metrics-temp-link-{}", std::process::id()));
        let store = base.join("store");
        let dir = store.join("metrics/v1");
        fs::create_dir_all(&dir).unwrap();
        let outside = base.join("outside");
        fs::write(&outside, b"keep").unwrap();
        symlink(
            &outside,
            dir.join(format!("days.tmp{}", std::process::id())),
        )
        .unwrap();
        assert!(update(&store, Measure::ExplainRun.contribution(0).unwrap()).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn contested_lock_gives_up_after_the_deadline() {
        let store = std::env::temp_dir().join(format!("stoop-metrics-lock-{}", std::process::id()));
        let dir = store.join("metrics/v1");
        let held = lock(&dir, &dir).unwrap();
        let started = Instant::now();
        assert!(lock(&dir, &dir).is_err());
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(80), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
        drop(held);
        fs::remove_dir_all(store).unwrap();
    }
}
