use crate::overlay::{Attr, Host, Kind, Node};
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::io;

pub(super) struct Resolved {
    pub parent: Node,
    pub export: u32,
    pub canonical: String,
    pub name: String,
    pub found: Option<(Node, Attr)>,
    pub followed: bool,
}
fn status(error: io::Error) -> u32 {
    match error.kind() {
        io::ErrorKind::NotFound => 0xc0000034,
        io::ErrorKind::PermissionDenied => 0xc0000022,
        _ => 0xc0000001,
    }
}
fn in_export(target: &std::path::Path, root: &std::path::Path) -> Option<Vec<String>> {
    let mut components = target.components();
    for expected in root.components() {
        let actual = components.next()?;
        let equal = actual == expected;
        if !equal {
            return None;
        }
    }
    components
        .map(|c| c.as_os_str().to_str().map(str::to_owned))
        .collect()
}

pub(super) fn resolve(
    host: &dyn Host,
    export: u32,
    path: &str,
    follow_final: bool,
) -> Result<Resolved, u32> {
    let root = host.root(export);
    let current_export = export;
    let mut names = Vec::<String>::new();
    let mut stack = vec![root];
    let mut queue: VecDeque<String> = path
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let mut followed = false;
    let mut links = 0;
    if queue.is_empty() {
        return Ok(Resolved {
            export: current_export,
            canonical: String::new(),
            parent: root,
            name: String::new(),
            found: Some((root, host.getattr(root).map_err(status)?)),
            followed,
        });
    }
    while let Some(name) = queue.pop_front() {
        if name == "." {
            continue;
        }
        if name == ".." {
            if stack.len() == 1 {
                return Err(0xc0000033);
            }
            names.pop();
            stack.pop();
            continue;
        }
        if name.contains(':') || name.contains('\0') {
            return Err(0xc0000033);
        }
        let parent = *stack.last().unwrap();
        match host.lookup(parent, OsStr::new(&name)) {
            Ok((node, attr)) => {
                if attr.kind == Kind::Symlink && (!queue.is_empty() || follow_final) {
                    links += 1;
                    if links > 40 {
                        return Err(0xc000050b);
                    }
                    let target = host.readlink(node).map_err(status)?;
                    let target_path = std::path::Path::new(&target);
                    let target_text = target.to_str().ok_or(0xc0000033u32)?;
                    let mut components: VecDeque<String> = if target_path.is_absolute()
                        || target_text.starts_with(['/', '\\'])
                        || target_text.contains(':')
                    {
                        let root = host.export_path(current_export).ok_or(0xc000003au32)?;
                        let parts = in_export(target_path, &root).ok_or(0xc000003au32)?;
                        stack.clear();
                        stack.push(host.root(current_export));
                        names.clear();
                        parts.into()
                    } else {
                        target_text
                            .split(['\\', '/'])
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect()
                    };
                    components.append(&mut queue);
                    queue = components;
                    followed = true;
                } else if queue.is_empty() {
                    return Ok(Resolved {
                        parent,
                        export: current_export,
                        canonical: names
                            .iter()
                            .chain(std::iter::once(&name))
                            .cloned()
                            .collect::<Vec<_>>()
                            .join("\\"),
                        name,
                        found: Some((node, attr)),
                        followed,
                    });
                } else if attr.kind == Kind::Dir {
                    names.push(name);
                    stack.push(node);
                } else {
                    return Err(0xc0000103);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && queue.is_empty() => {
                return Ok(Resolved {
                    parent,
                    export: current_export,
                    canonical: names
                        .iter()
                        .chain(std::iter::once(&name))
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\\"),
                    name,
                    found: None,
                    followed,
                })
            }
            Err(error) => return Err(status(error)),
        }
    }
    let node = *stack.last().unwrap();
    Ok(Resolved {
        parent: node,
        export: current_export,
        canonical: names.join("\\"),
        name: String::new(),
        found: Some((node, host.getattr(node).map_err(status)?)),
        followed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_target_requires_exact_root_components() {
        let root = std::path::Path::new("base").join("straße");
        assert_eq!(
            in_export(&root.join("file"), &root),
            Some(vec!["file".to_owned()])
        );
        assert!(in_export(
            &std::path::Path::new("base").join("STRASSE").join("file"),
            &root
        )
        .is_none());
    }
}
