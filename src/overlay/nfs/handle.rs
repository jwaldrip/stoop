//! NFSv3 file handles. Padding spreads macOS client hash buckets.

use crate::overlay::Node;

pub(super) const HANDLE_LEN: usize = 64;

pub(super) fn encode(node: Node, generation: u64, export: u32) -> [u8; HANDLE_LEN] {
    let mut handle = [0u8; HANDLE_LEN];
    handle[..8].copy_from_slice(&node.0.to_be_bytes());
    handle[8..16].copy_from_slice(&generation.to_be_bytes());
    let mut x = node.0 ^ generation.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    let mut sum = x % (44 * 255 + 1);
    for byte in &mut handle[16..60] {
        let value = sum.min(255);
        *byte = value as u8;
        sum -= value;
    }
    handle[60..].copy_from_slice(&export.to_be_bytes());
    handle
}

pub(super) fn decode(handle: &[u8], generation: u64) -> Option<(Node, u32)> {
    if handle.len() != HANDLE_LEN {
        return None;
    }
    let node = Node(u64::from_be_bytes(handle[..8].try_into().ok()?));
    let actual = u64::from_be_bytes(handle[8..16].try_into().ok()?);
    let export = u32::from_be_bytes(handle[60..].try_into().ok()?);
    (actual == generation && encode(node, generation, export) == handle).then_some((node, export))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn handles_round_trip_and_reject_wrong_generation() {
        let handle = encode(Node(412), 8, 1);
        assert_eq!(decode(&handle, 8), Some((Node(412), 1)));
        assert_eq!(decode(&handle, 9), None);
        let mut corrupt = handle;
        corrupt[31] ^= 1;
        assert_eq!(decode(&corrupt, 8), None);
        assert_eq!(decode(&handle[..16], 8), None);
    }

    #[test]
    fn sequential_ids_spread_byte_sum() {
        let sums: HashSet<u32> = (1..1000)
            .map(|id| encode(Node(id), 17, 0).iter().map(|&v| u32::from(v)).sum())
            .collect();
        assert!(sums.len() > 900);
    }
}
