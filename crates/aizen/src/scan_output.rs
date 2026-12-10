use std::{
    error::Error,
    io::{self, Write},
};

use aizen_scan::{cbom::CbomWriter, ScanOutcome, ScanReport};
use clap::ValueEnum;

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Format {
    Table,
    Json,
    /// CycloneDX 1.6 cryptography bill of materials.
    Cbom,
}

/// Renders scan reports independently of how and when they were obtained.
pub(crate) enum ScanOutput<W> {
    Table(W),
    Json { output: W, first: bool },
    Cbom(CbomWriter<W>),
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
        }
        Ok(())
    }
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
