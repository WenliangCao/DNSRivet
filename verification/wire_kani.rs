//! Run Kani on src/wire.rs as a standalone crate. See verification/README.md.

use super::{parse_query_meta, parse_rr, walk_name};
use std::mem::discriminant;

fn packet<const N: usize>() -> ([u8; N], usize) {
    let bytes = kani::any();
    let len = kani::any_where(|&len| len <= N);
    (bytes, len)
}

// Kani gives loop variables arbitrary bits at the induction step. Establish
// the Option tag before reading the end saved at the first pointer.
pub(super) fn valid_position(start: usize, cursor: usize, end: &Option<usize>, len: usize) -> bool {
    let tag = discriminant(end);
    if tag == discriminant(&None::<usize>) {
        start <= cursor
    } else {
        tag == discriminant(&Some(0usize)) && end.is_some_and(|pos| start < pos && pos <= len)
    }
}

#[kani::proof]
fn walk_name_safe() {
    let (bytes, len) = packet::<512>();
    let start = kani::any();
    let result = walk_name(&bytes[..len], start, |_| {});
    if let Some(end) = result {
        assert!(start < end && end <= len);
    }
    kani::cover!(result.is_some(), "name accepted");
}

#[kani::proof]
fn parse_rr_safe() {
    let (bytes, len) = packet::<512>();
    let offset = kani::any();
    let result = parse_rr(&bytes[..len], offset);
    if let Some(rr) = result {
        assert!(offset < rr.end && rr.end <= len);
    }
    kani::cover!(result.is_some(), "record accepted");
}

#[kani::proof]
#[kani::unwind(65)]
fn parse_query_meta_safe() {
    let (bytes, len) = packet::<80>();
    let result = parse_query_meta(&bytes[..len]);
    kani::cover!(
        result.is_some_and(|q| q.name_len >= 60),
        "long name accepted"
    );
}
