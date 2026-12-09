mod auth;
mod digest;
mod files;
mod locks;
mod path;
pub(super) mod server;

pub(crate) fn share_name(index: u32) -> String {
    if index == 0 {
        "ovnfs".to_owned()
    } else {
        format!("ovnfs-{index}")
    }
}

#[cfg(test)]
mod tests;
