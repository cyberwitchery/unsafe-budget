//! fixtures shared by the unit tests.

use crate::model::{Occurrence, ScanOpts, ScanResult, Unit, UnitKind};

/// a scan by the `test` analyzer with dependencies included.
pub(crate) fn scan_result(units: &[(&str, UnitKind, u64)], details: Vec<Occurrence>) -> ScanResult {
    let opts = ScanOpts {
        include_deps: true,
        ..Default::default()
    };
    let units = units
        .iter()
        .map(|&(name, kind, unsafe_count)| Unit {
            name: name.into(),
            kind,
            unsafe_count,
        })
        .collect();
    ScanResult::from_parts("test", "rust", &opts, units, details)
}

/// a scan whose one workspace unit, `my_crate`, counts `details`.
pub(crate) fn scan_of(details: Vec<Occurrence>) -> ScanResult {
    let count = details.len() as u64;
    scan_result(&[("my_crate", UnitKind::Workspace, count)], details)
}
