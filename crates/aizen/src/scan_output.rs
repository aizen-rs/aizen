use std::{
    error::Error,
    io::{self, Write},
};

use aizen_core::policy::RiskAssessment;
use aizen_scan::{cbom::CbomWriter, ScanOutcome, ScanReport};
use clap::ValueEnum;
use serde_json::json;

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Format {
    Table,
    Json,
    /// CycloneDX 1.6 cryptography bill of materials.
    Cbom,
    /// SARIF 2.1.0 findings and probe failures.
    Sarif,
}

/// Renders scan reports independently of how and when they were obtained.
pub(crate) enum ScanOutput<W> {
    Table(W),
    Json { output: W, first: bool },
    Cbom(CbomWriter<W>),
    Sarif { output: W, first: bool },
}

impl<W: Write> ScanOutput<W> {
    pub(crate) fn new(mut output: W, format: Format) -> Result<Self, Box<dyn Error>> {
        Ok(match format {
            Format::Table => {
                writeln!(
                    output,
                    "TARGET\tIP\tTLS\tKEY EXCHANGE\tHYBRID\tCERT TRUST\tRISK\tDETAIL"
                )?;
                Self::Table(output)
            }
            Format::Json => {
                output.write_all(b"[")?;
                Self::Json {
                    output,
                    first: true,
                }
            }
            Format::Cbom => Self::Cbom(CbomWriter::new(output)?),
            Format::Sarif => {
                output.write_all(br#"{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":"#)?;
                serde_json::to_writer(
                    &mut output,
                    &json!({
                        "name": "aizen",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://aizen-rs.dev",
                        "rules": [
                            {"id": "AIZEN001", "name": "ClassicalKeyExchange"},
                            {"id": "AIZEN002", "name": "LegacyTls"},
                            {"id": "AIZEN003", "name": "IndeterminateKeyExchange"},
                            {"id": "AIZEN004", "name": "ProbeFailed"}
                        ]
                    }),
                )?;
                output.write_all(br#"},"results":["#)?;
                Self::Sarif {
                    output,
                    first: true,
                }
            }
        })
    }

    pub(crate) fn write_report(&mut self, report: &ScanReport) -> Result<(), Box<dyn Error>> {
        match self {
            Self::Table(output) => write_row(output, report)?,
            Self::Json { output, first } => {
                if !*first {
                    writeln!(output, ",")?;
                }
                serde_json::to_writer(output, report)?;
                *first = false;
            }
            Self::Cbom(output) => {
                output.write_report(report)?;
                if let ScanOutcome::Failure { error } = &report.outcome {
                    eprintln!("aizen: {}: {error}", report.target);
                }
            }
            Self::Sarif { output, first } => {
                if let Some(result) = sarif_result(report) {
                    if !*first {
                        output.write_all(b",\n")?;
                    }
                    serde_json::to_writer(output, &result)?;
                    *first = false;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<(), Box<dyn Error>> {
        match self {
            Self::Table(mut output) => output.flush()?,
            Self::Json { mut output, .. } => {
                writeln!(output, "]")?;
                output.flush()?;
            }
            Self::Cbom(output) => output.finish()?,
            Self::Sarif { mut output, .. } => {
                writeln!(output, "]}}]}}")?;
                output.flush()?;
            }
        }
        Ok(())
    }
}

fn sarif_result(report: &ScanReport) -> Option<serde_json::Value> {
    let target = report.target.to_string();
    let (rule, level, message, properties) = match &report.outcome {
        ScanOutcome::Success {
            evidence,
            risk,
            certificate_trust,
            ..
        } => {
            let (rule, level, message) = match risk {
                RiskAssessment::Hybrid => return None,
                RiskAssessment::Classical => {
                    ("AIZEN001", "warning", "Negotiated classical key exchange")
                }
                RiskAssessment::Legacy => ("AIZEN002", "error", "Negotiated a legacy TLS protocol"),
                RiskAssessment::Indeterminate => (
                    "AIZEN003",
                    "note",
                    "Could not classify the negotiated key exchange",
                ),
            };
            (
                rule,
                level,
                format!("{target}: {message}"),
                json!({
                    "target": target,
                    "ip": report.ip,
                    "risk": risk,
                    "certificateTrust": certificate_trust,
                    "tlsVersion": evidence.protocol_version_name(),
                    "keyExchangeGroup": evidence.named_group().map(|group| format!("{group:?}"))
                }),
            )
        }
        ScanOutcome::Failure { error } => (
            "AIZEN004",
            "warning",
            format!("{target}: probe failed: {error}"),
            json!({"target": target, "ip": report.ip, "probeError": error}),
        ),
    };
    Some(json!({
        "ruleId": rule,
        "level": level,
        "message": {"text": message},
        "locations": [{"logicalLocations": [{"name": target, "fullyQualifiedName": target}]}],
        "properties": properties
    }))
}

fn write_row(out: &mut impl Write, report: &ScanReport) -> io::Result<()> {
    let target = &report.target;
    let ip = report.ip.map_or_else(|| "-".into(), |ip| ip.to_string());
    match &report.outcome {
        ScanOutcome::Success {
            evidence,
            risk,
            hybrid_protected,
            certificate_trust,
        } => {
            let group = evidence
                .named_group()
                .map_or_else(|| "-".into(), |group| format!("{group:?}"));
            let version = evidence.protocol_version_name();
            write!(out, "{target}\t{ip}\t{version}\t{group}\t{hybrid_protected}\t{certificate_trust:?}\t{risk:?}\t")?;
            if let Some(leaf) = evidence.peer_certificates().first() {
                write!(out, "{}", leaf.public_key_algorithm())?;
                if let Some(bits) = leaf.public_key_bits {
                    write!(out, " {bits}-bit")?;
                }
                if let Ok(expiry) = time::OffsetDateTime::from_unix_timestamp(leaf.not_after_unix) {
                    write!(out, ", expires {}", expiry.date())?;
                }
            } else {
                write!(out, "-")?;
            }
            writeln!(out)
        }
        ScanOutcome::Failure { error } => {
            writeln!(out, "{target}\t{ip}\t-\t-\t-\t-\t-\t{error}")
        }
    }
}
