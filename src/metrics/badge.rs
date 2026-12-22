use super::measure::Counters;
use std::borrow::Cow;
use std::fmt::Write;

const TEMPLATE: &str = include_str!("../../collector/badge/template.svg");

#[derive(Clone, Copy)]
enum Kind {
    #[cfg_attr(not(test), allow(dead_code))]
    Ci,
    Local,
}

struct Text {
    label: &'static str,
    value: Cow<'static, str>,
    long: Cow<'static, str>,
    saving: bool,
}

fn text(kind: Kind, net_ms: Option<i128>) -> Text {
    let (label, subject) = match kind {
        Kind::Ci => ("stoop", "this project's GitHub Actions jobs"),
        Kind::Local => ("stoop local", "local skips"),
    };
    let Some(net_ms) = net_ms else {
        let (value, long) = match kind {
            Kind::Ci => ("no reports yet", "stoop: no reports from this project yet"),
            Kind::Local => ("no checks yet", "stoop local: no checks recorded yet"),
        };
        return Text {
            label,
            value: value.into(),
            long: long.into(),
            saving: false,
        };
    };
    if net_ms <= 0 {
        let long = match kind {
            Kind::Ci => {
                "stoop: no net time saved by this project's GitHub Actions jobs in the last 30 days"
            }
            Kind::Local => "stoop local: no net time saved by local skips in the last 30 days",
        };
        return Text {
            label,
            value: "no net saving, 30d".into(),
            long: long.into(),
            saving: false,
        };
    }
    if net_ms < 60_000 {
        let long = match kind {
            Kind::Ci => {
                "stoop: this project's GitHub Actions jobs saved under 1 minute net in the last 30 days"
            }
            Kind::Local => "stoop local: local skips saved under 1 minute net in the last 30 days",
        };
        return Text {
            label,
            value: "under 1m saved, 30d".into(),
            long: long.into(),
            saving: true,
        };
    }
    let mut minutes = net_ms / 60_000;
    let mut value = String::with_capacity(64);
    let mut long = String::with_capacity(160);
    write!(long, "{label}: {subject} saved ").unwrap();
    for (size, unit, word) in [
        (365 * 24 * 60, "y", "year"),
        (7 * 24 * 60, "w", "week"),
        (24 * 60, "d", "day"),
        (60, "h", "hour"),
        (1, "m", "minute"),
    ] {
        let amount = minutes / size;
        minutes %= size;
        if amount == 0 {
            continue;
        }
        if !value.is_empty() {
            value.push_str(", ");
            long.push_str(", ");
        }
        write!(value, "{amount}{unit}").unwrap();
        write!(
            long,
            "{amount} {word}{}",
            if amount == 1 { "" } else { "s" }
        )
        .unwrap();
    }
    value.push_str(" saved, 30d");
    long.push_str(" net in the last 30 days");
    Text {
        label,
        value: value.into(),
        long: long.into(),
        saving: true,
    }
}

fn width_tenths(value: &str) -> Result<usize, &'static str> {
    value.bytes().try_fold(0usize, |total, byte| {
        let width = match byte {
            b' ' => 39,
            b',' => 41,
            b'0'..=b'9' | b'h' | b'n' | b'u' => 70,
            b'a' | b'o' => 67,
            b'c' | b's' => 58,
            b'd' | b'g' | b'p' => 69,
            b'e' | b'k' | b'v' | b'y' => 66,
            b'i' | b'l' => 31,
            b'm' => 107,
            b'r' => 47,
            b't' => 44,
            b'w' => 91,
            _ => return Err("unsupported badge character"),
        };
        total.checked_add(width).ok_or("badge text is too wide")
    })
}

fn render(kind: Kind, net_ms: Option<i128>) -> Result<String, &'static str> {
    let text = text(kind, net_ms);
    if ![text.label, &text.value, &text.long]
        .iter()
        .all(|value| value.is_ascii() && !value.contains(['<', '>', '&', '"']))
    {
        return Err("invalid badge text");
    }
    let label_tenths = width_tenths(text.label)?;
    let label_width = label_tenths.div_ceil(10);
    let seam = 26 + label_width;
    let value_tenths = width_tenths(&text.value)?;
    let value_width = value_tenths.div_ceil(10);
    let width = seam + 23 + value_width;
    let mut output =
        String::with_capacity(TEMPLATE.len() + text.long.len() * 2 + text.value.len() + 128);
    let mut remaining = TEMPLATE;
    while let Some(start) = remaining.find("{{") {
        output.push_str(&remaining[..start]);
        remaining = &remaining[start + 2..];
        let end = remaining.find("}}").ok_or("invalid badge template")?;
        let name = &remaining[..end];
        match name {
            "LONG" => output.push_str(&text.long),
            "VFILL" => output.push_str(if text.saving { "#1f7a4d" } else { "#4b5868" }),
            "LABEL" => output.push_str(text.label),
            "VALUE" => output.push_str(&text.value),
            "W" => write!(output, "{width}").unwrap(),
            "LTL" => write!(output, "{}.{}", label_tenths / 10, label_tenths % 10).unwrap(),
            "S" => write!(output, "{seam}").unwrap(),
            "SM1" => write!(output, "{}", seam - 1).unwrap(),
            "S2" => write!(output, "{}", seam + 2).unwrap(),
            "S7" => write!(output, "{}", seam + 7).unwrap(),
            "S8" => write!(output, "{}", seam + 8).unwrap(),
            "S10" => write!(output, "{}", seam + 10).unwrap(),
            "VX" => write!(output, "{}", seam + 16).unwrap(),
            "VTL" => write!(output, "{}.{}", value_tenths / 10, value_tenths % 10).unwrap(),
            _ => return Err("unknown badge template placeholder"),
        }
        remaining = &remaining[end + 2..];
    }
    output.push_str(remaining);
    Ok(output)
}

pub(crate) fn render_local(counters: Counters) -> Result<String, &'static str> {
    let net = (counters.checks != 0)
        .then(|| i128::from(counters.saved_ms) - i128::from(counters.overhead_ms));
    render(Kind::Local, net)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::path::Path;

    #[derive(Deserialize)]
    struct Case {
        name: String,
        kind: String,
        net_ms: Option<i64>,
    }

    #[test]
    fn shared_cases_match_golden_files() {
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../../collector/badge/cases.json")).unwrap();
        for case in cases {
            let kind = match case.kind.as_str() {
                "ci" => Kind::Ci,
                "local" => Kind::Local,
                _ => panic!("unknown badge kind"),
            };
            let svg = render(kind, case.net_ms.map(i128::from)).unwrap();
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("collector/badge/golden")
                .join(format!("{}.svg", case.name));
            assert_eq!(svg, std::fs::read_to_string(path).unwrap(), "{}", case.name);
            let lower = svg.to_ascii_lowercase();
            for forbidden in ["href", "<script", "@font-face", "url("] {
                assert!(!lower.contains(forbidden), "{}: {forbidden}", case.name);
            }
            assert!(!svg.contains("{{"));
        }
    }

    #[test]
    fn duration_values_cover_boundaries_and_maximum() {
        for (ms, expected) in [
            (
                934 * 60 * 60_000 + 40 * 60_000,
                "5w, 3d, 22h, 40m saved, 30d",
            ),
            (365 * 24 * 60 * 60_000 - 1, "52w, 23h, 59m saved, 30d"),
            (365 * 24 * 60 * 60_000, "1y saved, 30d"),
            (i64::MAX, "292471208y, 35w, 2d, 7h, 12m saved, 30d"),
        ] {
            for kind in [Kind::Ci, Kind::Local] {
                assert_eq!(text(kind, Some(i128::from(ms))).value, expected, "{ms}");
            }
        }
    }

    #[test]
    fn width_table_matches_shared_spec_and_rejects_unknown_characters() {
        let spec: serde_json::Value =
            serde_json::from_str(include_str!("../../collector/badge/spec.json")).unwrap();
        let table = spec["width_table_tenths"].as_object().unwrap();
        for byte in 0..=127u8 {
            let character = char::from(byte).to_string();
            match table.get(&character) {
                Some(expected) => assert_eq!(
                    width_tenths(&character).unwrap() as u64,
                    expected.as_u64().unwrap()
                ),
                None => assert!(width_tenths(&character).is_err()),
            }
        }
        assert_eq!(width_tenths("stoop").unwrap(), 305);
        assert!(width_tenths("z").is_err());
    }

    fn luminance(rgb: [u8; 3]) -> f64 {
        let linear = |c: u8| {
            let value = f64::from(c) / 255.0;
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(rgb[0]) + 0.7152 * linear(rgb[1]) + 0.0722 * linear(rgb[2])
    }

    fn contrast(a: [u8; 3], b: [u8; 3]) -> f64 {
        let a = luminance(a);
        let b = luminance(b);
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn text_and_dark_edge_have_required_contrast() {
        for fill in [[0x15, 0x18, 0x1c], [0x1f, 0x7a, 0x4d], [0x4b, 0x58, 0x68]] {
            assert!(contrast([255; 3], fill) >= 4.5);
        }
        assert!(contrast([0x5a, 0x68, 0x78], [0x0d, 0x11, 0x17]) >= 3.0);
    }
}
