//! CPython startup hook packaged as a bytecode-free, deterministic ZIP archive.

use super::{Asset, EnvEdit, PlanCtx, Runtime, Skip};
use crate::shim::env::prepend_path_list;
use std::borrow::Cow;
use std::sync::LazyLock;

const FILES: [(&str, &[u8]); 2] = [
    (
        "sitecustomize.py",
        include_bytes!("../../../shims/python/sitecustomize.py"),
    ),
    (
        "_stoop_hook.py",
        include_bytes!("../../../shims/python/_stoop_hook.py"),
    ),
];

fn u16le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

// Only two fixed, small, ASCII-named files are needed. A ZIP_STORED archive
// avoids a runtime ZIP dependency, timestamps and compression variation.
fn archive() -> Vec<u8> {
    let capacity = FILES
        .iter()
        .map(|(name, data)| 76 + 2 * name.len() + data.len())
        .sum::<usize>()
        + 22;
    let mut out = Vec::with_capacity(capacity);
    let mut entries = [(0, 0); FILES.len()];
    for (index, (name, data)) in FILES.into_iter().enumerate() {
        let name = name.as_bytes();
        let offset = u32::try_from(out.len()).expect("small embedded ZIP");
        let size = u32::try_from(data.len()).expect("small embedded hook");
        let name_len = u16::try_from(name.len()).expect("short ZIP entry name");
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let checksum = crc.sum();
        entries[index] = (offset, checksum);
        u32le(&mut out, 0x0403_4b50);
        u16le(&mut out, 20); // version needed
        u16le(&mut out, 0); // flags
        u16le(&mut out, 0); // stored
        u16le(&mut out, 0); // time
        u16le(&mut out, 33); // 1980-01-01
        u32le(&mut out, checksum);
        u32le(&mut out, size);
        u32le(&mut out, size);
        u16le(&mut out, name_len);
        u16le(&mut out, 0);
        out.extend_from_slice(name);
        out.extend_from_slice(data);
    }
    let central_offset = u32::try_from(out.len()).expect("small embedded ZIP");
    for ((name, data), (offset, checksum)) in FILES.into_iter().zip(entries) {
        let name = name.as_bytes();
        let size = u32::try_from(data.len()).expect("small embedded hook");
        let name_len = u16::try_from(name.len()).expect("short ZIP entry name");
        u32le(&mut out, 0x0201_4b50);
        u16le(&mut out, 20);
        u16le(&mut out, 20);
        u16le(&mut out, 0);
        u16le(&mut out, 0);
        u16le(&mut out, 0);
        u16le(&mut out, 33);
        u32le(&mut out, checksum);
        u32le(&mut out, size);
        u32le(&mut out, size);
        u16le(&mut out, name_len);
        u16le(&mut out, 0); // extra
        u16le(&mut out, 0); // comment
        u16le(&mut out, 0); // disk
        u16le(&mut out, 0); // internal attributes
        u32le(&mut out, 0); // external attributes
        u32le(&mut out, offset);
        out.extend_from_slice(name);
    }
    let central_size = u32::try_from(out.len()).expect("small ZIP directory") - central_offset;
    u32le(&mut out, 0x0605_4b50);
    u16le(&mut out, 0);
    u16le(&mut out, 0);
    u16le(&mut out, FILES.len() as u16);
    u16le(&mut out, FILES.len() as u16);
    u32le(&mut out, central_size);
    u32le(&mut out, central_offset);
    u16le(&mut out, 0);
    out
}

fn assets() -> Vec<Asset> {
    static ZIP: LazyLock<Vec<u8>> = LazyLock::new(archive);
    vec![Asset {
        path: "python/stoop.zip".into(),
        bytes: Cow::Borrowed(&ZIP),
        executable: false,
    }]
}

fn plan(ctx: &PlanCtx<'_>) -> Result<Vec<EnvEdit>, Skip> {
    // CPython ignores an entirely empty PYTHONPATH, unlike an empty component
    // within a nonempty path list. Preserve the latter through the shared helper.
    let get = |name: &std::ffi::OsStr| (ctx.get)(name).filter(|value| !value.is_empty());
    let python_ctx = PlanCtx {
        install: ctx.install,
        events: ctx.events,
        token: ctx.token,
        get: &get,
    };
    Ok(vec![prepend_path_list(
        &python_ctx,
        "PYTHONPATH",
        &ctx.install.join("python/stoop.zip"),
    )?])
}

pub(super) const RUNTIME: Runtime = Runtime {
    id: "python",
    default_on: false,
    windows: true,
    reason: "read through the python hook",
    assets,
    plan,
    path_shims: &[],
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::path::Path;

    #[test]
    fn archive_is_stored_and_deterministic() {
        let one = archive();
        assert_eq!(one, archive());
        assert!(one.starts_with(b"PK\x03\x04"));
        assert!(one.ends_with(&[0, 0]));
        assert_eq!(
            one.windows(b"sitecustomize.py".len())
                .filter(|w| *w == b"sitecustomize.py")
                .count(),
            2
        );
    }

    #[test]
    fn plan_chains_the_original_path() {
        let ctx = PlanCtx {
            install: Path::new("/hooks"),
            events: Path::new("/events"),
            token: "run",
            get: &|name| (name == OsStr::new("PYTHONPATH")).then(|| "old".into()),
        };
        let edit = plan(&ctx).unwrap();
        let EnvEdit::Set(name, value) = &edit[0] else {
            panic!("expected set")
        };
        assert_eq!(name, "PYTHONPATH");
        let paths: Vec<_> = std::env::split_paths(value).collect();
        assert_eq!(
            paths,
            [
                ctx.install.join("python/stoop.zip"),
                Path::new("old").to_path_buf()
            ]
        );
    }

    #[test]
    fn plan_treats_empty_pythonpath_as_unset() {
        for original in [None, Some("")] {
            let get = |name: &OsStr| {
                (name == OsStr::new("PYTHONPATH"))
                    .then_some(original)
                    .flatten()
                    .map(Into::into)
            };
            let ctx = PlanCtx {
                install: Path::new("/hooks"),
                events: Path::new("/events"),
                token: "run",
                get: &get,
            };
            assert_eq!(
                plan(&ctx).unwrap(),
                [EnvEdit::Set(
                    "PYTHONPATH".into(),
                    ctx.install.join("python/stoop.zip").into_os_string()
                )]
            );
        }
    }

    #[test]
    fn plan_preserves_empty_components_in_nonempty_pythonpath() {
        let original = if cfg!(windows) {
            ";first;;last;"
        } else {
            ":first::last:"
        };
        let get = |name: &OsStr| (name == OsStr::new("PYTHONPATH")).then(|| original.into());
        let ctx = PlanCtx {
            install: Path::new("/hooks"),
            events: Path::new("/events"),
            token: "run",
            get: &get,
        };
        let mut expected = ctx.install.join("python/stoop.zip").into_os_string();
        expected.push(if cfg!(windows) { ";" } else { ":" });
        expected.push(original);
        assert_eq!(
            plan(&ctx).unwrap(),
            [EnvEdit::Set("PYTHONPATH".into(), expected)]
        );
    }

    #[test]
    fn plan_rejects_a_path_list_separator() {
        let invalid = if cfg!(windows) {
            "hook;other"
        } else {
            "hook:other"
        };
        let ctx = PlanCtx {
            install: Path::new(invalid),
            events: Path::new("/events"),
            token: "run",
            get: &|_| None,
        };
        assert!(matches!(
            plan(&ctx),
            Err(Skip("hook path contains the path separator"))
        ));
    }
}
