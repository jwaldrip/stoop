//! What the secret path guard refused in a proof, as counts.
//!
//! A refusal keeps the proof out of a relay payload, and the payload is by design the one place
//! the refused names are never shown. This module answers the question that leaves open, which
//! class of file name tripped the guard and how the proof came to hold it, without answering it
//! with a name. A count is keyed by an observation kind and a category, both fixed words from the
//! lists below. Nothing here accepts, stores or prints a path, a fragment of one, or a hash of
//! one, and `parse` rejects any word that is not on the lists, so a count that crossed a process
//! boundary cannot carry a name.

use crate::capture_guard::PathCategory;
use std::collections::BTreeMap;

/// How the proof came to hold the refused name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    /// A file or directory inside the repository that the run read, with a recorded identity.
    TrackedInput,
    /// A file or directory outside the repository that the run read, with a recorded identity.
    ExternalInput,
    /// A lookup the observer and the post-run check both saw fail, for a name that is not one of
    /// the fixed config names a relay may describe as absent.
    ObservedAbsent,
    /// An input recorded as absent with no observed failed lookup behind it. It is a name that
    /// did not exist, or a read of an untracked file that the Git marker reduced to `a`: the proof
    /// cannot tell the two apart.
    UntrackedMarker,
    /// A file the run wrote.
    Output,
    /// A protected read the Git marker collapsed into an untracked parent. The name is not kept,
    /// so there is no category.
    CollapsedParent,
}

impl Kind {
    pub(crate) const ALL: [Kind; 6] = [
        Kind::TrackedInput,
        Kind::ExternalInput,
        Kind::ObservedAbsent,
        Kind::UntrackedMarker,
        Kind::Output,
        Kind::CollapsedParent,
    ];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::TrackedInput => "tracked-input",
            Self::ExternalInput => "external-input",
            Self::ObservedAbsent => "observed-absent",
            Self::UntrackedMarker => "untracked-marker",
            Self::Output => "output",
            Self::CollapsedParent => "collapsed-parent",
        }
    }
}

/// The category of a refusal whose name was not kept.
pub(crate) const HIDDEN: &str = "hidden";

fn known_category(word: &str) -> bool {
    word == HIDDEN
        || PathCategory::ALL
            .iter()
            .any(|category| category.id() == word)
}

fn known_kind(word: &str) -> bool {
    Kind::ALL.iter().any(|kind| kind.id() == word)
}

fn valid_key(key: &str) -> bool {
    key.split_once('/')
        .is_some_and(|(kind, category)| known_kind(kind) && known_category(category))
}

/// Refusal counts keyed `kind/category`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counts(BTreeMap<String, u64>);

/// Counts above this are not counts of one proof; `parse` refuses them.
const MAX_COUNT: u64 = 1_000_000_000;
/// A marker line holds at most one entry per pair.
const MAX_ENTRIES: usize = Kind::ALL.len() * (PathCategory::ALL.len() + 1);

impl Counts {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn add(&mut self, kind: Kind, category: &'static str) {
        debug_assert!(known_category(category));
        let count = self
            .0
            .entry(format!("{}/{category}", kind.id()))
            .or_default();
        *count = count.saturating_add(1);
    }

    pub(crate) fn add_path(&mut self, kind: Kind, category: PathCategory) {
        self.add(kind, category.id());
    }

    pub(crate) fn merge(&mut self, other: &Counts) {
        for (key, count) in &other.0 {
            let slot = self.0.entry(key.clone()).or_default();
            *slot = slot.saturating_add(*count);
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, u64)> {
        self.0.iter().map(|(key, count)| (key.as_str(), *count))
    }

    /// `kind/category=N, kind/category=N`, in a fixed order.
    pub(crate) fn render(&self) -> String {
        self.0
            .iter()
            .map(|(key, count)| format!("{key}={count}"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The counts `render` wrote, or `None` for any text that is not exactly that: an unknown
    /// word, a repeated pair, a zero or oversized count, or anything else.
    pub(crate) fn parse(text: &str) -> Option<Counts> {
        let mut counts = BTreeMap::new();
        for item in text.split(", ") {
            let (key, count) = item.split_once('=')?;
            if !valid_key(key)
                || count.is_empty()
                || count.len() > 10
                || !count.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let count: u64 = count.parse().ok()?;
            if count == 0 || count > MAX_COUNT {
                return None;
            }
            if counts.insert(key.to_owned(), count).is_some() || counts.len() > MAX_ENTRIES {
                return None;
            }
        }
        Some(Counts(counts))
    }

    /// A reason with these counts appended, in the one form `split_reason` takes apart.
    #[cfg(test)]
    pub(crate) fn append_to(&self, reason: &str) -> String {
        format!("{reason} [{}]", self.render())
    }
}

/// Splits a relay's refusal reason into its words and the counts it ends with. A reason that does
/// not end in a well-formed bracket is returned whole, with no counts, except that a path guard
/// refusal whose bracket does not parse loses the bracket: nothing the relay put there that is not
/// on the fixed lists is ever echoed.
pub(crate) fn split_reason(reason: &str) -> (&str, Option<Counts>) {
    let Some((head, list)) = reason
        .strip_suffix(']')
        .and_then(|inner| inner.rsplit_once(" ["))
    else {
        return (reason, None);
    };
    match Counts::parse(list) {
        Some(counts) => (head, Some(counts)),
        None if head.contains("refused by secret path") => (head, None),
        None => (reason, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Counts {
        let mut counts = Counts::default();
        counts.add_path(Kind::TrackedInput, PathCategory::CredentialsName);
        counts.add_path(Kind::TrackedInput, PathCategory::CredentialsName);
        counts.add_path(Kind::UntrackedMarker, PathCategory::EnvFile);
        counts.add(Kind::CollapsedParent, HIDDEN);
        counts
    }

    #[test]
    fn counts_render_in_a_fixed_order_and_parse_back() {
        let counts = sample();
        let text = counts.render();
        assert_eq!(
            text,
            "collapsed-parent/hidden=1, tracked-input/credentials-name=2, untracked-marker/env-file=1"
        );
        assert_eq!(Counts::parse(&text), Some(counts));
    }

    #[test]
    fn every_kind_and_category_round_trips() {
        let mut counts = Counts::default();
        for kind in Kind::ALL {
            for category in PathCategory::ALL {
                counts.add_path(kind, category);
            }
            counts.add(kind, HIDDEN);
        }
        let text = counts.render();
        assert_eq!(Counts::parse(&text), Some(counts));
        assert!(text.bytes().all(|byte| byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || b"-/=, ".contains(&byte)));
    }

    #[test]
    fn parse_refuses_anything_that_is_not_a_known_word_pair() {
        for text in [
            "",
            "tracked-input/secrets.pem=1",
            "tracked-input/key-material",
            "tracked-input/key-material=0",
            "tracked-input/key-material=-1",
            "tracked-input/key-material=1x",
            "tracked-input/key-material=99999999999",
            "tracked-input/key-material=2000000000",
            "tracked-input/credentials=1",
            "src/key-material=1",
            "tracked-input/key-material=1,env",
            "tracked-input/key-material=1, tracked-input/key-material=2",
            "tracked-input/key-material=1; output/env-file=1",
            " tracked-input/key-material=1",
            "tracked-input/key-material=1 ",
            "Tracked-Input/key-material=1",
        ] {
            assert_eq!(Counts::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_reason_splits_only_on_a_well_formed_trailer() {
        let counts = sample();
        let reason = counts.append_to("refused by secret path guard");
        let (head, parsed) = split_reason(&reason);
        assert_eq!(head, "refused by secret path guard");
        assert_eq!(parsed, Some(counts));
        for reason in [
            "refused by secret path guard",
            "refused by secret path guard [tracked-input/key-material=1] extra",
            "[tracked-input/key-material=1]",
            "pass service refused [leaked.pem=1]",
        ] {
            assert_eq!(split_reason(reason), (reason, None), "{reason}");
        }
        // A guard refusal never echoes a bracket that is not on the fixed lists.
        for reason in [
            "refused by secret path guard []",
            "refused by secret path guard [leaked.pem=1]",
            "refused by secret path and text guard [tracked-input/leaked.pem=1]",
        ] {
            let (head, counts) = split_reason(reason);
            assert_eq!(counts, None, "{reason}");
            assert!(!head.contains('[') && !head.contains("leaked"), "{head}");
        }
    }

    #[test]
    fn the_words_match_the_list_the_action_validates_against() {
        let shared: serde_json::Value =
            serde_json::from_str(include_str!("../action/shared/guard-vocabulary.json")).unwrap();
        let words = |name: &str| -> Vec<String> {
            shared[name]
                .as_array()
                .unwrap()
                .iter()
                .map(|word| word.as_str().unwrap().to_owned())
                .collect()
        };
        let kinds: Vec<String> = Kind::ALL.iter().map(|kind| kind.id().to_owned()).collect();
        let mut categories: Vec<String> = PathCategory::ALL
            .iter()
            .map(|category| category.id().to_owned())
            .collect();
        categories.push(HIDDEN.to_owned());
        assert_eq!(words("kinds"), kinds);
        assert_eq!(words("categories"), categories);
    }

    #[test]
    fn merging_adds_counts_key_by_key() {
        let mut total = sample();
        total.merge(&sample());
        assert_eq!(total.iter().map(|(_, count)| count).sum::<u64>(), 8);
        assert_eq!(
            total
                .iter()
                .find(|(key, _)| *key == "tracked-input/credentials-name"),
            Some(("tracked-input/credentials-name", 4))
        );
    }
}
