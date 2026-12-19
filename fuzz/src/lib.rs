//! Helpers shared by the fuzz targets.

use libfuzzer_sys::arbitrary::Unstructured;
use seraf_store::fuzzing::{Cell, Column};

/// Fills the columns of a table from the fuzzer's bytes. Half of the numbers are small, so the
/// values the schema allows are reached; the rest are anything. When the bytes run out every
/// answer is the default, which keeps the input small.
pub fn cells<'a, 'b>(u: &'a mut Unstructured<'b>) -> impl FnMut(Column) -> Cell + 'a {
    move |column| match column {
        Column::Count => Cell::Int(u.int_in_range(0..=3).unwrap_or(0)),
        Column::Int => Cell::Int(number(u)),
        Column::OptInt => {
            if u.ratio(1, 4).unwrap_or(true) {
                Cell::Null
            } else {
                Cell::Int(number(u))
            }
        }
        Column::Text => Cell::Text(text(u)),
        Column::Blob(hint) => {
            let len = if u.ratio(3, 4).unwrap_or(true) {
                hint
            } else {
                u.int_in_range(0..=hint.saturating_mul(2).saturating_add(8))
                    .unwrap_or(0)
            };
            Cell::Blob(u.bytes(len.min(u.len())).unwrap_or_default().to_vec())
        }
    }
}

fn number(u: &mut Unstructured<'_>) -> i64 {
    if u.ratio(1, 2).unwrap_or(true) {
        u.int_in_range(0_i64..=4).unwrap_or(0)
    } else {
        u.arbitrary().unwrap_or(0)
    }
}

fn text(u: &mut Unstructured<'_>) -> String {
    let len = u.int_in_range(0_usize..=24).unwrap_or(0);
    let bytes = u.bytes(len.min(u.len())).unwrap_or_default();
    String::from_utf8_lossy(bytes).into_owned()
}
