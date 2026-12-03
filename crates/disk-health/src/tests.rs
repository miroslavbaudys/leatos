use super::*;
use alloc::vec;

fn healthy() -> Health {
    Health {
        fails_now: Some(false),
        temperature_c: Some(40),
        temperature_warn_c: Some(70),
        percentage_used: Some(3),
        spare_pct: Some(100),
        spare_threshold_pct: Some(10),
        media_errors: Some(0),
        link_errors: Some(0),
        bytes_written: Some(1_000),
        ..Health::default()
    }
}

#[test]
fn healthy_passes() {
    let a = assess(&healthy());
    assert_eq!(a.verdict, Verdict::Passed);
    assert!(a.findings.is_empty());
}

#[test]
fn nothing_stated_passes() {
    // A disk that states nothing has no findings: not a failure.
    assert_eq!(assess(&Health::default()).verdict, Verdict::Passed);
}

#[test]
fn disk_verdict_fails() {
    let h = Health { fails_now: Some(true), ..healthy() };
    let a = assess(&h);
    assert_eq!(a.verdict, Verdict::Failing);
    assert_eq!(a.findings, vec![Finding::DiskFails]);
}

#[test]
fn wear_levels() {
    for (used, verdict) in [(89, Verdict::Passed), (90, Verdict::Warning), (100, Verdict::Failing), (255, Verdict::Failing)] {
        let h = Health { percentage_used: Some(used), ..healthy() };
        assert_eq!(assess(&h).verdict, verdict, "used {used}");
    }
}

#[test]
fn spare_needs_a_threshold() {
    // QEMU's NVMe: spare 0, threshold 0 → nothing.
    let h = Health { spare_pct: Some(0), spare_threshold_pct: Some(0), ..healthy() };
    assert_eq!(assess(&h).verdict, Verdict::Passed);
    let h = Health { spare_pct: Some(5), spare_threshold_pct: Some(10), ..healthy() };
    assert_eq!(assess(&h).findings, vec![Finding::SpareLow { spare: 5, threshold: 10 }]);
}

#[test]
fn errors_and_heat_warn() {
    let h = Health { media_errors: Some(2), link_errors: Some(1), temperature_c: Some(70), ..healthy() };
    let a = assess(&h);
    assert_eq!(a.verdict, Verdict::Warning);
    assert_eq!(
        a.findings,
        vec![
            Finding::MediaErrors { count: 2 },
            Finding::LinkErrors { count: 1 },
            Finding::TooHot { now: 70, limit: 70 }
        ]
    );
}

#[test]
fn self_test_results() {
    for (result, verdict) in [
        (SelfTestResult::Passed, Verdict::Passed),
        (SelfTestResult::Aborted, Verdict::Passed),
        (SelfTestResult::InProgress, Verdict::Passed),
        (SelfTestResult::Failed(7), Verdict::Warning),
    ] {
        let h = Health { last_self_test: Some(SelfTest { result, at_hours: None }), ..healthy() };
        assert_eq!(assess(&h).verdict, verdict, "{result:?}");
    }
}

#[test]
fn format_findings_count_once() {
    let h = Health {
        format_findings: vec![
            Finding::AttributeAtThreshold { id: 5, prefail: true },
            Finding::CountersDisagree { attribute: 241 },
            Finding::AttributeAtThreshold { id: 5, prefail: true },
        ],
        ..healthy()
    };
    let a = assess(&h);
    assert_eq!(a.verdict, Verdict::Failing);
    assert_eq!(a.findings.len(), 2);
    // Informational only.
    let h = Health { format_findings: vec![Finding::CountersDisagree { attribute: 241 }], ..healthy() };
    assert_eq!(assess(&h).verdict, Verdict::Passed);
    let h = Health { format_findings: vec![Finding::AttributeAtThreshold { id: 194, prefail: false }], ..healthy() };
    assert_eq!(assess(&h).verdict, Verdict::Warning);
}

#[test]
fn rises_only_up_and_stated() {
    let old = Health { media_errors: Some(0), unsafe_shutdowns: Some(18), temperature_max_c: Some(50), ..healthy() };
    let new = Health {
        media_errors: Some(2),
        unsafe_shutdowns: Some(18),
        temperature_max_c: Some(55),
        link_errors: None,
        ..healthy()
    };
    assert_eq!(
        rises(&old, &new),
        vec![
            Rise { counter: Counter::MediaErrors, from: 0, to: 2 },
            Rise { counter: Counter::TemperatureMax, from: 50, to: 55 }
        ]
    );
    // Down (another disk) is no rise.
    assert!(rises(&new, &old).is_empty());
}

#[test]
fn write_rate_per_day() {
    let old = Health { bytes_written: Some(1_000), ..healthy() };
    let new = Health { bytes_written: Some(1_000 + 3_600), ..healthy() };
    assert_eq!(write_rate(&old, &new, 3_600), Some(86_400));
    assert_eq!(write_rate(&old, &new, 0), None);
    assert_eq!(write_rate(&new, &old, 60), None);
    let unknown = Health { bytes_written: None, ..healthy() };
    assert_eq!(write_rate(&old, &unknown, 60), None);
    let huge = Health { bytes_written: Some(u64::MAX), ..healthy() };
    assert_eq!(write_rate(&old, &huge, 1), Some(u64::MAX));
}
