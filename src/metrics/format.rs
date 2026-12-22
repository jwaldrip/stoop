/// Keep all three terms of a savings calculation exact to the millisecond.
pub(super) struct Clock(pub u64);

impl std::fmt::Display for Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ms = self.0;
        write!(
            f,
            "{}:{:02}.{:03}",
            ms / 60_000,
            ms / 1_000 % 60,
            ms % 1_000
        )
    }
}

/// Format a recorded duration, flooring each displayed unit.
pub(crate) fn fmt_duration(ms: u64) -> String {
    if ms < 1_000 {
        return format!("{ms}ms");
    }
    let seconds = ms / 1_000;
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3_600 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        use std::fmt::Write;

        let mut minutes = seconds / 60;
        let mut result = String::new();
        for (size, unit) in [
            (365 * 24 * 60, "y"),
            (7 * 24 * 60, "w"),
            (24 * 60, "d"),
            (60, "h"),
            (1, "m"),
        ] {
            let amount = minutes / size;
            minutes %= size;
            if amount > 0 {
                if !result.is_empty() {
                    result.push_str(", ");
                }
                write!(result, "{amount}{unit}").unwrap();
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::fmt_duration;

    #[test]
    fn duration_boundaries_floor_and_pad() {
        for (ms, expected) in [
            (0, "0ms"),
            (999, "999ms"),
            (1_000, "1s"),
            (1_999, "1s"),
            (59_999, "59s"),
            (60_000, "1m 00s"),
            (61_999, "1m 01s"),
            (3_599_999, "59m 59s"),
            (3_600_000, "1h"),
            (3_661_999, "1h, 1m"),
            (86_399_999, "23h, 59m"),
            (86_400_000, "1d"),
            ((934 * 60 + 40) * 60_000, "5w, 3d, 22h, 40m"),
            (365 * 24 * 60 * 60_000 - 1, "52w, 23h, 59m"),
            (365 * 24 * 60 * 60_000, "1y"),
            (u64::MAX, "584942417y, 18w, 3d, 14h, 25m"),
        ] {
            assert_eq!(fmt_duration(ms), expected, "{ms}");
        }
    }
}
