//! Human-readable rendering of a score [`Report`].

use std::fmt::Write as _;

use crate::score::{Coverage, Report, severity_name};
use crate::text::sanitise;

fn num(value: Option<f64>) -> String {
    value.map_or_else(|| "n/a".to_owned(), |v| format!("{v:.3}"))
}

fn cov(c: &Coverage) -> String {
    format!("{}/{}", c.covered, c.expected)
}

/// Render the report as a plain-text table. Data-derived strings are sanitised.
#[must_use]
pub fn table(report: &Report) -> String {
    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = render(report, &mut out);
    out
}

fn render(r: &Report, out: &mut String) -> std::fmt::Result {
    let m = &r.metrics;
    writeln!(
        out,
        "sentinel-eval score (report v{}, UDM v{}): {} scenario(s), {} expected incident(s), {} prediction(s), {} forwarded",
        r.report_version,
        r.udm_version,
        r.inputs.scenarios,
        r.inputs.expected_incidents,
        r.inputs.predictions,
        r.inputs.forwarded_predictions
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "{:<10} {:>15} {:>18} {:>7}",
        "severity", "recall", "precision", "f1"
    )?;
    for (name, recall, precision, f1) in [
        (
            "critical",
            &m.recall.critical,
            &m.precision.critical,
            m.f1.critical,
        ),
        ("high", &m.recall.high, &m.precision.high, m.f1.high),
    ] {
        writeln!(
            out,
            "{name:<10} {:>15} {:>18} {:>7}",
            format!(
                "{}/{} {}",
                recall.detected,
                recall.expected,
                num(recall.value)
            ),
            format!(
                "{}/{} {}",
                precision.true_positives,
                precision.forwarded,
                num(precision.value)
            ),
            num(f1)
        )?;
    }
    writeln!(
        out,
        "{:<10} {:>15} {:>18} {:>7}",
        "overall",
        num(m.overall.recall),
        num(m.overall.precision),
        num(m.overall.f1)
    )?;
    writeln!(out)?;
    render_techniques(r, out)?;
    render_expected(r, out)?;
    render_gates(r, out)
}

fn render_techniques(r: &Report, out: &mut String) -> std::fmt::Result {
    let m = &r.metrics;
    writeln!(out, "{:<12} {:>12}", "technique", "recall")?;
    for (technique, t) in &m.techniques {
        writeln!(
            out,
            "{technique:<12} {:>12}",
            format!("{}/{} {:.3}", t.recalled, t.expected, t.value)
        )?;
    }
    writeln!(out)
}

fn render_expected(r: &Report, out: &mut String) -> std::fmt::Result {
    writeln!(out, "expected incidents")?;
    for e in &r.expected {
        let name = sanitise(&format!("{}/{}", e.scenario, e.label));
        let matched = e.matched.as_ref().map_or_else(
            || "no match".to_owned(),
            |m| {
                format!(
                    "match {} ({}, {}/{} events)",
                    m.prediction,
                    severity_name(m.severity),
                    m.overlap,
                    m.expected_events
                )
            },
        );
        writeln!(
            out,
            "  {name}  min {}  {}  {matched}",
            severity_name(e.min_severity),
            if e.detected { "DETECTED" } else { "MISSED" }
        )?;
        if let Some(c) = &e.completeness {
            writeln!(
                out,
                "    completeness: events {}  entities {}  techniques {}  order {}",
                cov(&c.events),
                cov(&c.entities),
                cov(&c.techniques),
                match c.order_ok {
                    None => "n/a",
                    Some(true) => "ok",
                    Some(false) => "WRONG",
                }
            )?;
        }
    }
    writeln!(out)
}

fn render_gates(r: &Report, out: &mut String) -> std::fmt::Result {
    writeln!(out, "benign leakage: {}", r.benign_leakage.len())?;
    writeln!(
        out,
        "integrity violations: {}",
        r.integrity_violations.len()
    )?;
    writeln!(out)?;
    writeln!(out, "gates")?;
    for g in &r.gates {
        writeln!(
            out,
            "  {} {}",
            if g.passed { "PASS" } else { "FAIL" },
            g.name
        )?;
        for f in &g.failures {
            writeln!(out, "       - {}", sanitise(f))?;
        }
    }
    if r.gate(crate::score::GATE_HIGH_PRECISION).is_none() {
        writeln!(out, "  SKIP high_precision_no_regression (no --baseline)")?;
    }
    writeln!(out)?;
    writeln!(out, "result: {}", if r.passed { "PASS" } else { "FAIL" })
}
