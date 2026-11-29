use std::path::Path;

// `src/ignore.rs` uses the production path key helper for non-UTF-8 paths.
// These integration fixtures are UTF-8, but the included matcher still needs it.
#[allow(dead_code)]
pub(crate) fn to_key(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

pub(crate) fn assert_not_default_ignored(path: &Path) {
    let key = path.to_str().expect("fixture path must be UTF-8");
    let matcher = crate::fixture_ignore::Ignore::new(&[], None, &[]);
    assert!(
        path.is_absolute(),
        "fixture must have an absolute path: {key}"
    );
    assert!(
        !matcher.is_ignored(key),
        "fixture is ignored by stoop's default matcher: {key}"
    );
}
