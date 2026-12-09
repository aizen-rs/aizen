mod gate;
mod service;
mod tunnel;

use std::{
    cell::Cell,
    error::Error,
    io::{self, BufWriter, Write},
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use aizen_scan::{NegotiationPolicy, ScanOptions, ScanOutcome, ScanReport, Scanner, Target};
use clap::{Args, Parser, Subcommand, ValueEnum};
use futures_util::{stream, StreamExt};
use rustls::RootCertStore;
use rustls_pki_types::{pem::PemObject, CertificateDer};
use tokio::{
    fs::File,
    io::{AsyncBufReadExt, BufReader},
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Probe TLS negotiation and certificate evidence.
    Scan(ScanArgs),
    /// Terminate hybrid-capable TLS and forward HTTP requests upstream.
    Gate(gate::GateArgs),
    /// Forward TCP streams through mutually authenticated hybrid TLS.
    Tunnel(tunnel::TunnelArgs),
}

#[derive(Args)]
struct ScanArgs {
    /// Hostnames or IPs, optionally with a port.
    #[arg(value_name = "TARGET", required_unless_present = "file")]
    targets: Vec<String>,
    /// Read one target per line. Blank lines and lines starting with # are ignored.
    #[arg(short, long, value_name = "PATH")]
    file: Option<PathBuf>,
    /// Default port for targets that omit it.
    #[arg(short, long, default_value = "443")]
    port: NonZeroU16,
    /// TLS key exchange policy.
    #[arg(long, value_enum, default_value = "hybrid-preferred")]
    policy: PolicyArg,
    /// Skip certificate chain, hostname and date validation. Mark results unverified.
    #[arg(long)]
    insecure: bool,
    /// Additional PEM trust roots for strict certificate verification.
    #[arg(long, conflicts_with = "insecure")]
    ca_cert: Option<PathBuf>,
    /// Timeout in seconds for each of DNS, TCP connect and TLS handshake.
    #[arg(long, default_value = "5")]
    timeout: NonZeroU64,
    /// Maximum in-flight probes.
    #[arg(short, long, default_value = "16")]
    concurrency: NonZeroUsize,
    /// Report format.
    #[arg(long, value_enum, default_value = "table")]
    format: Format,
    /// Exit 1 if any target lacks positive hybrid negotiation evidence.
    #[arg(long)]
    fail_on_vulnerable: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum PolicyArg {
    HybridPreferred,
    HybridRequired,
    ClassicOnly,
}

impl From<PolicyArg> for NegotiationPolicy {
    fn from(policy: PolicyArg) -> Self {
        match policy {
            PolicyArg::HybridPreferred => Self::HybridPreferred,
            PolicyArg::HybridRequired => Self::HybridRequired,
            PolicyArg::ClassicOnly => Self::ClassicOnly,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Table,
    Json,
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("aizen: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(command: Command) -> Result<ExitCode, Box<dyn Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        match command {
            Command::Scan(args) => scan(args).await,
            Command::Gate(args) => gate::run(args).await.map(|()| ExitCode::SUCCESS),
            Command::Tunnel(args) => tunnel::run(args).await.map(|()| ExitCode::SUCCESS),
        }
    });
    // A system DNS lookup can outlive the deadline of its probe.
    runtime.shutdown_background();
    result
}

async fn scan(args: ScanArgs) -> Result<ExitCode, Box<dyn Error>> {
    let file = if let Some(path) = args.file {
        let file = File::open(&path).await.map_err(|error| {
            io::Error::new(error.kind(), format!("{}: {error}", path.display()))
        })?;
        Some((BufReader::new(file).lines(), path, 1))
    } else {
        None
    };

    let file_targets = stream::unfold(file, |state| async move {
        let (mut lines, path, number) = state?;
        match lines.next_line().await {
            Ok(Some(line)) => Some((Ok(line), Some((lines, path, number + 1)))),
            Ok(None) => None,
            Err(error) => Some((Err(format!("{}:{number}: {error}", path.display())), None)),
        }
    });
    let input_error = Cell::new(false);
    let targets = stream::iter(args.targets.into_iter().map(Ok))
        .chain(file_targets)
        .filter_map(|line| {
            let target = line.and_then(|line| {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    Ok(None)
                } else {
                    Target::parse(line, args.port.get())
                        .map(Some)
                        .map_err(|error| error.to_string())
                }
            });
            let target = target.unwrap_or_else(|error| {
                input_error.set(true);
                eprintln!("aizen: {error}");
                None
            });
            std::future::ready(target)
        });

    let roots = if args.insecure {
        RootCertStore::empty()
    } else {
        let mut roots = public_roots();
        if let Some(path) = args.ca_cert.as_deref() {
            add_pem_roots(&mut roots, path)?;
        }
        roots
    };
    let scanner = Scanner::new(
        ScanOptions {
            policy: args.policy.into(),
            insecure: args.insecure,
            timeout: Duration::from_secs(args.timeout.get()),
            concurrency: args.concurrency,
        },
        roots,
    )?;
    let reports = scanner.scan_many(targets);
    futures_util::pin_mut!(reports);

    let mut out = BufWriter::new(io::stdout().lock());
    match args.format {
        Format::Json => write!(out, "[")?,
        Format::Table => writeln!(
            out,
            "TARGET\tIP\tTLS\tKEY EXCHANGE\tHYBRID\tCERT TRUST\tRISK\tDETAIL"
        )?,
    }

    let mut first = true;
    let mut missing_hybrid = false;
    while let Some(report) = reports.next().await {
        missing_hybrid |= !report.has_hybrid_evidence();
        match args.format {
            Format::Json => {
                if !first {
                    writeln!(out, ",")?;
                }
                serde_json::to_writer(&mut out, &report)?;
            }
            Format::Table => write_row(&mut out, &report)?,
        }
        first = false;
    }
    if matches!(args.format, Format::Json) {
        writeln!(out, "]")?;
    }
    out.flush()?;

    if first && !input_error.get() {
        eprintln!("aizen: no targets supplied");
    }
    Ok(if first || input_error.get() {
        ExitCode::from(2)
    } else if args.fail_on_vulnerable && missing_hybrid {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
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

fn public_roots() -> RootCertStore {
    webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect()
}

fn add_pem_roots(roots: &mut RootCertStore, path: &Path) -> Result<(), Box<dyn Error>> {
    let before = roots.len();
    for certificate in CertificateDer::pem_file_iter(path)? {
        roots.add(certificate?)?;
    }
    if roots.len() == before {
        return Err(format!("{} contains no PEM certificates", path.display()).into());
    }
    Ok(())
}
