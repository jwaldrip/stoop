use serde::{Deserialize, Serialize};

/// A decision made by one invocation. Durations are monotonic milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Measure {
    #[default]
    None,
    Overhead,
    Skip {
        duration_ms: Option<u64>,
        age_s: u64,
        inputs: u64,
    },
    Ran {
        command_ms: u64,
    },
    ExplainRun,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Counters {
    pub checks: u64,
    pub skipped: u64,
    pub skipped_unknown: u64,
    pub saved_ms: u64,
    pub overhead_ms: u64,
    pub largest_saved_ms: u64,
    pub longest_unchanged_s: u64,
    pub inputs_checked: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Contribution {
    pub counters: Counters,
    pub baseline_ms: Option<u64>,
    pub work_ms: Option<u64>,
}

impl Contribution {
    #[cfg(unix)]
    pub(crate) fn combined_baseline(self, previous: Option<u64>) -> Option<u64> {
        previous
            .zip(self.baseline_ms)
            .and_then(|(before, added)| before.checked_add(added))
            .filter(|&value| value <= super::job::MAX_BASELINE_MS)
    }

    #[cfg(unix)]
    pub(crate) fn combined_work(self, previous: Option<u64>) -> Option<u64> {
        previous
            .zip(self.work_ms)
            .and_then(|(before, added)| before.checked_add(added))
            .filter(|&value| value <= super::job::MAX_BASELINE_MS)
    }
}

impl Measure {
    pub(crate) fn timed_contribution(self, invocation_ms: u64) -> Option<Contribution> {
        let counters = self.contribution(invocation_ms)?;
        let baseline_ms = match self {
            Self::None => return None,
            Self::Overhead | Self::ExplainRun => Some(0),
            Self::Skip { duration_ms, .. } => duration_ms,
            Self::Ran { command_ms } if command_ms <= invocation_ms => Some(command_ms),
            Self::Ran { .. } => None,
        };
        let work_ms = match self {
            Self::None => return None,
            Self::Overhead | Self::ExplainRun => Some(0),
            Self::Skip { duration_ms, .. } => duration_ms.map(|_| 0),
            Self::Ran { .. } => baseline_ms,
        };
        Some(Contribution {
            counters,
            baseline_ms,
            work_ms,
        })
    }

    pub(crate) fn contribution(self, invocation_ms: u64) -> Option<Counters> {
        let mut c = Counters::default();
        match self {
            Self::None => return None,
            Self::Overhead => c.overhead_ms = invocation_ms,
            Self::Skip {
                duration_ms,
                age_s,
                inputs,
            } => {
                c.checks = 1;
                c.skipped = 1;
                c.longest_unchanged_s = age_s;
                c.inputs_checked = inputs;
                match duration_ms {
                    Some(duration) => {
                        c.saved_ms = duration.saturating_sub(invocation_ms);
                        c.overhead_ms = invocation_ms.saturating_sub(duration);
                        c.largest_saved_ms = c.saved_ms;
                    }
                    None => {
                        c.skipped_unknown = 1;
                        c.overhead_ms = invocation_ms;
                    }
                }
            }
            Self::Ran { command_ms } => {
                c.checks = 1;
                c.overhead_ms = invocation_ms.saturating_sub(command_ms);
            }
            Self::ExplainRun => {
                c.checks = 1;
                c.overhead_ms = invocation_ms;
            }
        }
        Some(c)
    }
}

impl Counters {
    pub(crate) fn add(&mut self, other: Self) {
        self.checks = self.checks.saturating_add(other.checks);
        self.skipped = self.skipped.saturating_add(other.skipped);
        self.skipped_unknown = self.skipped_unknown.saturating_add(other.skipped_unknown);
        self.saved_ms = self.saved_ms.saturating_add(other.saved_ms);
        self.overhead_ms = self.overhead_ms.saturating_add(other.overhead_ms);
        self.largest_saved_ms = self.largest_saved_ms.max(other.largest_saved_ms);
        self.longest_unchanged_s = self.longest_unchanged_s.max(other.longest_unchanged_s);
        self.inputs_checked = self.inputs_checked.saturating_add(other.inputs_checked);
    }
}

#[cfg(test)]
mod tests {
    use super::{Counters, Measure};

    #[cfg(unix)]
    #[test]
    fn incomplete_and_out_of_range_baselines_remain_unknown() {
        let known = Measure::Ran { command_ms: 1 }
            .timed_contribution(1)
            .unwrap();
        assert_eq!(
            known.combined_baseline(Some(1_209_599_999)),
            Some(1_209_600_000)
        );
        assert_eq!(known.combined_baseline(Some(1_209_600_000)), None);
        assert_eq!(known.combined_baseline(Some(u64::MAX)), None);
        assert_eq!(known.combined_baseline(None), None);
        let unknown = Measure::Skip {
            duration_ms: None,
            age_s: 0,
            inputs: 0,
        }
        .timed_contribution(1)
        .unwrap();
        assert_eq!(unknown.combined_baseline(Some(0)), None);
    }

    #[test]
    fn baseline_tracks_only_known_command_time() {
        assert_eq!(
            Measure::Overhead.timed_contribution(5).unwrap().baseline_ms,
            Some(0)
        );
        assert_eq!(
            Measure::ExplainRun
                .timed_contribution(5)
                .unwrap()
                .baseline_ms,
            Some(0)
        );
        assert_eq!(
            Measure::Ran { command_ms: 90 }
                .timed_contribution(100)
                .unwrap()
                .baseline_ms,
            Some(90)
        );
        assert_eq!(
            Measure::Ran { command_ms: 101 }
                .timed_contribution(100)
                .unwrap()
                .baseline_ms,
            None
        );
        assert_eq!(
            Measure::Skip {
                duration_ms: Some(150),
                age_s: 0,
                inputs: 0
            }
            .timed_contribution(100)
            .unwrap()
            .baseline_ms,
            Some(150)
        );
        assert_eq!(
            Measure::Skip {
                duration_ms: None,
                age_s: 0,
                inputs: 0
            }
            .timed_contribution(100)
            .unwrap()
            .baseline_ms,
            None
        );
    }

    #[test]
    fn contribution_table() {
        let base = Counters::default();
        let cases = [
            (Measure::None, None),
            (
                Measure::Overhead,
                Some(Counters {
                    overhead_ms: 100,
                    ..base
                }),
            ),
            (
                Measure::Skip {
                    duration_ms: Some(350),
                    age_s: 42,
                    inputs: 9,
                },
                Some(Counters {
                    checks: 1,
                    skipped: 1,
                    saved_ms: 250,
                    largest_saved_ms: 250,
                    longest_unchanged_s: 42,
                    inputs_checked: 9,
                    ..base
                }),
            ),
            (
                Measure::Skip {
                    duration_ms: Some(20),
                    age_s: 42,
                    inputs: 9,
                },
                Some(Counters {
                    checks: 1,
                    skipped: 1,
                    overhead_ms: 80,
                    longest_unchanged_s: 42,
                    inputs_checked: 9,
                    ..base
                }),
            ),
            (
                Measure::Skip {
                    duration_ms: None,
                    age_s: 42,
                    inputs: 9,
                },
                Some(Counters {
                    checks: 1,
                    skipped: 1,
                    skipped_unknown: 1,
                    overhead_ms: 100,
                    longest_unchanged_s: 42,
                    inputs_checked: 9,
                    ..base
                }),
            ),
            (
                Measure::Ran { command_ms: 75 },
                Some(Counters {
                    checks: 1,
                    overhead_ms: 25,
                    ..base
                }),
            ),
            (
                Measure::Ran { command_ms: 120 },
                Some(Counters { checks: 1, ..base }),
            ),
            (
                Measure::ExplainRun,
                Some(Counters {
                    checks: 1,
                    overhead_ms: 100,
                    ..base
                }),
            ),
        ];
        for (measure, expected) in cases {
            assert_eq!(measure.contribution(100), expected, "{measure:?}");
        }
    }

    #[test]
    fn aggregation_sums_counts_and_keeps_maxima() {
        let mut total = Counters {
            checks: 1,
            skipped: 1,
            saved_ms: 30,
            largest_saved_ms: 30,
            longest_unchanged_s: 90,
            inputs_checked: 5,
            ..Counters::default()
        };
        total.add(Counters {
            checks: 2,
            skipped: 1,
            skipped_unknown: 1,
            saved_ms: 40,
            overhead_ms: 6,
            largest_saved_ms: 40,
            longest_unchanged_s: 50,
            inputs_checked: 4,
        });
        assert_eq!(
            total,
            Counters {
                checks: 3,
                skipped: 2,
                skipped_unknown: 1,
                saved_ms: 70,
                overhead_ms: 6,
                largest_saved_ms: 40,
                longest_unchanged_s: 90,
                inputs_checked: 9
            }
        );
    }
}
