use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use nf_config::{IpVersionMode, ProxyEndpoint, ScanMode, ScanPreset, ScanSettings};
use nf_core::{CoreError, CoreResult, Exporter, ProxyEngine, ScanEvent, ScanResult};
use nf_engines::{download_xray_core, XrayPatternihaEngine};
use nf_export::{CsvExporter, JsonExporter, ShareUriExporter, TxtExporter};
use nf_scanner::ScanOrchestrator;
use nf_targets::{CidrIpSource, SamplerConfig};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Parser)]
#[command(
    name = "probeforge",
    version,
    about = "Modular network & edge IP scanner"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan candidate IPv4/IPv6 edge addresses using the multi-stage funnel.
    Scan(Box<ScanArgs>),
    /// Download and SHA-256 verify `patterniha/Xray-core` for real-core scanning.
    UpdateCore(UpdateCoreArgs),
}

#[derive(Debug, Parser)]
struct UpdateCoreArgs {
    /// Destination directory where the extracted Xray binary is stored.
    #[arg(long, default_value = "cores/xray-patterniha")]
    dest: PathBuf,
    /// Optional release tag (defaults to latest).
    #[arg(long)]
    tag: Option<String>,
    /// Optional GitHub repository slug (`owner/repo`).
    #[arg(long)]
    repo: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Configless,
    RealCore,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IpVersionArg {
    V4,
    V6,
    Dual,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PresetArg {
    Balanced,
    LowLatency,
    HighThroughput,
    UploadStability,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Txt,
    Csv,
    Json,
    ShareUri,
}

#[derive(Debug, Parser)]
struct ScanArgs {
    #[arg(long, value_enum, default_value_t = ModeArg::Configless)]
    mode: ModeArg,
    #[arg(long, value_enum, default_value_t = IpVersionArg::Dual)]
    ip_version: IpVersionArg,
    #[arg(long, value_enum, default_value_t = PresetArg::Balanced)]
    preset: PresetArg,
    #[arg(long, default_value_t = 200)]
    max_candidates: usize,
    #[arg(long, default_value = "443")]
    ports: String,
    #[arg(long)]
    sni: Option<String>,
    #[arg(long)]
    host: Option<String>,
    #[arg(long)]
    ws_path: Option<String>,
    #[arg(long)]
    allow_pops: Option<String>,
    #[arg(long)]
    block_pops: Option<String>,
    #[arg(long, default_value_t = 2500)]
    timeout_ms: u64,
    #[arg(long, default_value_t = 48)]
    concurrency: usize,
    #[arg(long)]
    no_trace: bool,
    #[arg(long)]
    no_throughput: bool,
    #[arg(long)]
    ws_upgrade: bool,
    #[arg(long, default_value_t = 0)]
    recheck: usize,
    #[arg(long, default_value_t = 10)]
    recheck_delay: u64,
    #[arg(long)]
    uri: Option<String>,
    /// Path to a raw Xray outbound JSON file (preserves decoy/finalmask/xmux verbatim).
    #[arg(long)]
    raw_json: Option<PathBuf>,
    /// Comma-separated CIDRs/IPs or path to a text file with one CIDR/IP per line.
    #[arg(long)]
    cidrs: Option<String>,
    /// Enable Whitelist Hunt (1-per-/24, no pruning, /24 neighbor expansion, L4-only fallback).
    #[arg(long)]
    whitelist_hunt: bool,
    /// Keep scanning continuously until Ctrl+C (or --stop-after hits).
    #[arg(long)]
    continuous: bool,
    /// Stop after collecting N passing candidates (0 = unlimited).
    #[arg(long, default_value_t = 0)]
    stop_after: usize,
    #[arg(long)]
    xray_bin: Option<PathBuf>,
    #[arg(long)]
    xray_sha256: Option<String>,
    #[arg(long, default_value_t = 24)]
    top_core: usize,
    #[arg(long, default_value_t = 12)]
    pool_batch: usize,
    #[arg(long)]
    finalmask: Option<String>,
    #[arg(long, value_enum, default_value_t = FormatArg::Txt)]
    format: FormatArg,
    #[arg(long, short)]
    output: Option<PathBuf>,
    #[arg(long, default_value_t = 20)]
    top: usize,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Scan(args) => run_scan(*args).await,
        Commands::UpdateCore(args) => run_update_core(args).await,
    };
    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run_update_core(args: UpdateCoreArgs) -> CoreResult<()> {
    eprintln!(
        "[core] downloading Xray-core into '{}'...",
        args.dest.display()
    );
    let installed =
        download_xray_core(&args.dest, args.tag.as_deref(), args.repo.as_deref()).await?;
    eprintln!("[core] installed tag: {}", installed.tag);
    eprintln!("[core] asset:         {}", installed.asset_name);
    eprintln!("[core] binary:        {}", installed.binary_path.display());
    eprintln!("[core] sha256:        {}", installed.sha256);
    eprintln!(
        "[core] verified:      {}",
        if installed.checksum_verified {
            "yes"
        } else {
            "no digest published"
        }
    );
    Ok(())
}

fn parse_ports(raw: &str) -> CoreResult<Vec<u16>> {
    let mut ports = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let port = part
            .parse::<u16>()
            .map_err(|_| CoreError::InvalidConfig(format!("invalid port: '{part}'")))?;
        if port == 0 {
            return Err(CoreError::InvalidConfig(
                "port 0 is not allowed".to_string(),
            ));
        }
        ports.push(port);
    }
    if ports.is_empty() {
        return Err(CoreError::InvalidConfig(
            "at least one port is required".to_string(),
        ));
    }
    Ok(ports)
}

fn parse_list(raw: &Option<String>) -> Vec<String> {
    raw.as_deref()
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_cidrs_arg(raw: Option<&str>) -> CoreResult<Vec<String>> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let path = std::path::Path::new(val);
    let content = if path.is_file() {
        std::fs::read_to_string(path)?
    } else {
        val.to_string()
    };
    Ok(content
        .split(['\n', '\r', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect())
}

fn build_settings(args: &ScanArgs) -> CoreResult<ScanSettings> {
    let mut settings = ScanSettings {
        mode: match args.mode {
            ModeArg::Configless => ScanMode::Configless,
            ModeArg::RealCore => ScanMode::RealCore,
        },
        ip_version: match args.ip_version {
            IpVersionArg::V4 => IpVersionMode::V4Only,
            IpVersionArg::V6 => IpVersionMode::V6Only,
            IpVersionArg::Dual => IpVersionMode::DualStack,
        },
        ports: parse_ports(&args.ports)?,
        max_candidates: args.max_candidates,
        timeout_ms: args.timeout_ms,
        min_concurrency: 1.max(args.concurrency / 4),
        initial_concurrency: args.concurrency,
        max_concurrency: args.concurrency.max(args.concurrency.saturating_mul(2)),
        enable_edge_trace: !args.no_trace,
        enable_throughput: !args.no_throughput,
        enable_ws_upgrade: args.ws_upgrade,
        ws_path: args.ws_path.clone(),
        allowed_pops: parse_list(&args.allow_pops),
        blocked_pops: parse_list(&args.block_pops),
        recheck_top_n: args.recheck,
        recheck_delay_secs: args.recheck_delay,
        ..ScanSettings::default()
    };

    settings.tls.sni = args.sni.clone();
    settings.tls.host_header = args.host.clone();
    settings.core.test_uri = args.uri.clone();
    if let Some(ref json_path) = args.raw_json {
        settings.core.raw_outbound_json = Some(std::fs::read_to_string(json_path)?);
    }
    settings.custom_cidrs = parse_cidrs_arg(args.cidrs.as_deref())?;
    if args.whitelist_hunt {
        settings.whitelist_hunt = true;
        settings.enable_pruner = false;
        settings.enable_neighbor_expansion = true;
        settings.allow_l4_only_fallback = true;
    }
    settings.continuous_scan = args.continuous;
    settings.stop_after_n = args.stop_after;
    settings.core.top_candidates = args.top_core;
    settings.core.pool_batch_size = args.pool_batch;
    settings.core.finalmask = args.finalmask.clone();
    settings.core.binary_path = args
        .xray_bin
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    settings.core.expected_sha256 = args.xray_sha256.clone();

    let preset = match args.preset {
        PresetArg::Balanced => ScanPreset::Balanced,
        PresetArg::LowLatency => ScanPreset::LowLatency,
        PresetArg::HighThroughput => ScanPreset::HighThroughput,
        PresetArg::UploadStability => ScanPreset::UploadStability,
    };
    settings.apply_preset(preset);
    settings.validate()?;
    Ok(settings)
}

fn build_engine(
    args: &ScanArgs,
    settings: &ScanSettings,
) -> CoreResult<Option<Arc<dyn ProxyEngine>>> {
    if settings.mode != ScanMode::RealCore {
        return Ok(None);
    }
    let bin = args.xray_bin.as_ref().ok_or_else(|| {
        CoreError::InvalidConfig("--xray-bin is required when --mode real-core is used".to_string())
    })?;
    if let Some(ref raw_json) = settings.core.raw_outbound_json {
        let parsed: serde_json::Value = serde_json::from_str(raw_json)
            .map_err(|e| CoreError::InvalidConfig(format!("invalid --raw-json content: {e}")))?;
        let engine = XrayPatternihaEngine::from_raw_json(
            bin,
            settings.core.expected_sha256.clone(),
            parsed,
            settings.core.pool_batch_size,
            settings.core.test_url_204.clone(),
        );
        return Ok(Some(Arc::new(engine)));
    }
    let uri = args.uri.as_deref().ok_or_else(|| {
        CoreError::InvalidConfig(
            "--uri or --raw-json is required when --mode real-core is used".to_string(),
        )
    })?;
    let template = ProxyEndpoint::parse(uri)?;
    let engine = XrayPatternihaEngine::new(
        bin,
        settings.core.expected_sha256.clone(),
        template,
        settings.core.pool_batch_size,
        settings.core.test_url_204.clone(),
    );
    Ok(Some(Arc::new(engine)))
}

async fn run_scan(args: ScanArgs) -> CoreResult<()> {
    let settings = build_settings(&args)?;
    let engine = build_engine(&args, &settings)?;

    let mut sampler =
        SamplerConfig::cloudflare_default(settings.ports.clone(), settings.max_candidates);
    if !settings.custom_cidrs.is_empty() {
        sampler.name = "custom-cidrs".to_string();
        sampler.cidrs = settings.custom_cidrs.clone();
    }
    sampler.one_per_slash24_first = settings.whitelist_hunt;
    sampler.include_v4 = matches!(
        settings.ip_version,
        IpVersionMode::V4Only | IpVersionMode::DualStack
    );
    sampler.include_v6 = matches!(
        settings.ip_version,
        IpVersionMode::V6Only | IpVersionMode::DualStack
    );
    let source = CidrIpSource::new(sampler);

    let cancel = CancellationToken::new();
    let cancel_signal = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("\ncancelling scan...");
            cancel_signal.cancel();
        }
    });

    let (tx, mut rx) = mpsc::channel::<ScanEvent>(64);
    let printer = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match ev {
                ScanEvent::PhaseChanged { phase } => {
                    eprintln!("[phase] {phase:?}");
                }
                ScanEvent::Progress(p) => {
                    eprint!(
                        "\r[scan] {}/{} | pass={} drop={} | conc={} | {:.1}s   ",
                        p.processed,
                        p.total_candidates,
                        p.passed,
                        p.rejected,
                        p.current_concurrency,
                        p.elapsed_ms as f64 / 1000.0
                    );
                }
                ScanEvent::Warning { message } => {
                    eprintln!("\n[warn] {message}");
                }
                ScanEvent::Finished {
                    total_passed,
                    elapsed_ms,
                } => {
                    eprintln!(
                        "\n[done] {total_passed} passed in {:.2}s",
                        elapsed_ms as f64 / 1000.0
                    );
                }
                ScanEvent::Failed { error } => {
                    eprintln!("\n[fail] {error}");
                }
                ScanEvent::ResultBatch { .. } | ScanEvent::ResultsReplaced { .. } => {}
            }
        }
    });

    let orchestrator = ScanOrchestrator::with_defaults(settings, engine);
    let results = orchestrator.run(&source, cancel, Some(tx)).await;
    let _ = printer.await;
    let results = results?;

    print_summary_table(&results, args.top);

    let exported = export_results(&results, args.format, args.uri.as_deref())?;
    if let Some(ref path) = args.output {
        tokio::fs::write(path, exported.as_bytes()).await?;
        eprintln!(
            "[export] wrote {} bytes to '{}'",
            exported.len(),
            path.display()
        );
    } else if !exported.is_empty() {
        println!("{exported}");
    }
    Ok(())
}

fn export_results(
    results: &[ScanResult],
    format: FormatArg,
    uri_template: Option<&str>,
) -> CoreResult<String> {
    match format {
        FormatArg::Txt => TxtExporter::new(false).export(results),
        FormatArg::Csv => CsvExporter::new().export(results),
        FormatArg::Json => JsonExporter::new().export(results),
        FormatArg::ShareUri => {
            let tpl = uri_template.ok_or_else(|| {
                CoreError::InvalidConfig("--uri is required for --format share-uri".to_string())
            })?;
            ShareUriExporter::from_uri(tpl)?.export(results)
        }
    }
}

fn print_summary_table(results: &[ScanResult], limit: usize) {
    if results.is_empty() {
        eprintln!("No clean candidates found.");
        return;
    }
    eprintln!(
        "{:<4} {:<39} {:<5} {:<5} {:>6} {:>8} {:>8} {:>8} {:>8} {:<5}",
        "#", "IP", "PORT", "POP", "SCORE", "RTT(ms)", "JIT(ms)", "DL(Mb)", "UL(Mb)", "CORE"
    );
    for (idx, r) in results.iter().take(limit).enumerate() {
        let m = &r.metrics;
        let pop = m
            .edge
            .as_ref()
            .and_then(|e| e.pop_code.as_deref())
            .unwrap_or("-");
        let rtt = m
            .core_ttfb_ms
            .or(m.http_p50_ms)
            .or(m.tls_rtt_ms)
            .or(m.tcp_rtt_ms)
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "-".to_string());
        let jit = m
            .jitter_ms
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "-".to_string());
        let dl = m
            .core_download_mbps
            .or(m.download_mbps)
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "-".to_string());
        let ul = m
            .core_upload_mbps
            .or(m.upload_mbps)
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "-".to_string());
        eprintln!(
            "{:<4} {:<39} {:<5} {:<5} {:>6.1} {:>8} {:>8} {:>8} {:>8} {:<5}",
            idx + 1,
            r.candidate.ip,
            r.candidate.port,
            pop,
            r.score,
            rtt,
            jit,
            dl,
            ul,
            if r.verified_by_core { "yes" } else { "-" }
        );
    }
}
