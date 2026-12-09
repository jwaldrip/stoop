use crate::overlay::{Attr, Host, Kind, Node};
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::io;

pub(super) struct Resolved {
    pub parent: Node,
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
pub(super) fn resolve(
    host: &dyn Host,
    export: u32,
    path: &str,
    follow_final: bool,
) -> Result<Resolved, u32> {
    let root = host.root(export);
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
                    let target = target.to_str().ok_or(0xc0000033u32)?;
                    if target.starts_with(['/', '\\']) || target.contains(':') {
                        return Err(0xc000050b);
                    }
                    let mut components: VecDeque<String> = target
                        .split(['\\', '/'])
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect();
                    components.append(&mut queue);
                    queue = components;
                    followed = true;
                } else if queue.is_empty() {
                    return Ok(Resolved {
                        parent,
                        name,
                        found: Some((node, attr)),
                        followed,
                    });
                } else if attr.kind == Kind::Dir {
                    stack.push(node);
                } else {
                    return Err(0xc0000103);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && queue.is_empty() => {
                return Ok(Resolved {
                    parent,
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
        name: String::new(),
        found: Some((node, host.getattr(node).map_err(status)?)),
        followed,
    })
}
