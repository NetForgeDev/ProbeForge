//! Result exporters implementing [`nf_core::Exporter`].

use nf_config::ProxyEndpoint;
use nf_core::{CoreError, CoreResult, Exporter, IpFamily, ScanResult};

/// Plain-text exporter writing one clean IP (or `ip:port`) per line.
#[derive(Debug, Clone, Copy, Default)]
pub struct TxtExporter {
    pub include_port: bool,
}

impl TxtExporter {
    pub const fn new(include_port: bool) -> Self {
        Self { include_port }
    }
}

impl Exporter for TxtExporter {
    fn format_id(&self) -> &str {
        "txt"
    }

    fn file_extension(&self) -> &str {
        "txt"
    }

    fn export(&self, results: &[ScanResult]) -> CoreResult<String> {
        let mut out = String::new();
        for res in results {
            if self.include_port {
                let ip = match res.candidate.family() {
                    IpFamily::V6 => format!("[{}]", res.candidate.ip),
                    IpFamily::V4 => res.candidate.ip.to_string(),
                };
                out.push_str(&format!("{ip}:{}\n", res.candidate.port));
            } else {
                out.push_str(&format!("{}\n", res.candidate.ip));
            }
        }
        Ok(out)
    }
}

/// RFC 4180-safe CSV exporter including all collected metrics and PoP metadata.
#[derive(Debug, Default)]
pub struct CsvExporter;

impl CsvExporter {
    pub const fn new() -> Self {
        Self
    }
}

impl Exporter for CsvExporter {
    fn format_id(&self) -> &str {
        "csv"
    }

    fn file_extension(&self) -> &str {
        "csv"
    }

    fn export(&self, results: &[ScanResult]) -> CoreResult<String> {
        let mut out = String::from(
            "ip,port,family,score,pop,country,tls_version,tcp_rtt_ms,tls_rtt_ms,\
             http_p50_ms,http_p95_ms,jitter_ms,drop_rate,download_mbps,upload_mbps,\
             ws_upgrade_ok,core_ttfb_ms,core_download_mbps,core_upload_mbps,verified_by_core\n",
        );
        for r in results {
            let m = &r.metrics;
            let edge = m.edge.as_ref();
            let family = match r.candidate.family() {
                IpFamily::V4 => "v4",
                IpFamily::V6 => "v6",
            };
            let fields = [
                r.candidate.ip.to_string(),
                r.candidate.port.to_string(),
                family.to_string(),
                format!("{:.2}", r.score),
                csv_escape(edge.and_then(|e| e.pop_code.as_deref()).unwrap_or("")),
                csv_escape(edge.and_then(|e| e.country.as_deref()).unwrap_or("")),
                csv_escape(edge.and_then(|e| e.tls_version.as_deref()).unwrap_or("")),
                fmt_opt_f64(m.tcp_rtt_ms),
                fmt_opt_f64(m.tls_rtt_ms),
                fmt_opt_f64(m.http_p50_ms),
                fmt_opt_f64(m.http_p95_ms),
                fmt_opt_f64(m.jitter_ms),
                fmt_opt_f64(m.drop_rate),
                fmt_opt_f64(m.download_mbps),
                fmt_opt_f64(m.upload_mbps),
                m.ws_upgrade_ok.map(|b| b.to_string()).unwrap_or_default(),
                fmt_opt_f64(m.core_ttfb_ms),
                fmt_opt_f64(m.core_download_mbps),
                fmt_opt_f64(m.core_upload_mbps),
                r.verified_by_core.to_string(),
            ];
            out.push_str(&fields.join(","));
            out.push('\n');
        }
        Ok(out)
    }
}

/// Pretty-printed JSON exporter for automation, dashboards, and archival.
#[derive(Debug, Default)]
pub struct JsonExporter;

impl JsonExporter {
    pub const fn new() -> Self {
        Self
    }
}

impl Exporter for JsonExporter {
    fn format_id(&self) -> &str {
        "json"
    }

    fn file_extension(&self) -> &str {
        "json"
    }

    fn export(&self, results: &[ScanResult]) -> CoreResult<String> {
        serde_json::to_string_pretty(results)
            .map_err(|e| CoreError::Export(format!("failed to serialize JSON: {e}")))
    }
}

/// Generates ready-to-import `vless://`, `vmess://`, or `trojan://` share URIs
/// from a base template while preserving SNI, Host, and advanced core options.
#[derive(Debug, Clone)]
pub struct ShareUriExporter {
    template: ProxyEndpoint,
}

impl ShareUriExporter {
    pub fn new(template: ProxyEndpoint) -> Self {
        Self { template }
    }

    pub fn from_uri(raw: &str) -> CoreResult<Self> {
        Ok(Self::new(ProxyEndpoint::parse(raw)?))
    }
}

impl Exporter for ShareUriExporter {
    fn format_id(&self) -> &str {
        "share-uri"
    }

    fn file_extension(&self) -> &str {
        "txt"
    }

    fn export(&self, results: &[ScanResult]) -> CoreResult<String> {
        let mut lines = Vec::with_capacity(results.len());
        let base_remark = self
            .template
            .remark
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("ProbeForge");

        for res in results {
            let mut ep = self
                .template
                .with_endpoint(res.candidate.ip, res.candidate.port);
            let pop = res
                .metrics
                .edge
                .as_ref()
                .and_then(|e| e.pop_code.as_deref())
                .unwrap_or("EDGE");
            ep.remark = Some(format!("{base_remark} | {pop} | {:.1}", res.score));
            lines.push(ep.to_share_uri()?);
        }

        if lines.is_empty() {
            Ok(String::new())
        } else {
            Ok(format!("{}\n", lines.join("\n")))
        }
    }
}

fn fmt_opt_f64(val: Option<f64>) -> String {
    val.map(|v| format!("{v:.2}")).unwrap_or_default()
}

fn csv_escape(input: &str) -> String {
    if input.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", input.replace('"', "\"\""))
    } else {
        input.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nf_core::{EdgeMeta, ProbeMetrics, TargetCandidate};
    use std::net::{IpAddr, Ipv6Addr};

    fn sample_v6_result() -> ScanResult {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0x6810, 0x85e5));
        ScanResult {
            candidate: TargetCandidate::new(ip, 2053, "2606:4700::/48"),
            passed_stages: Vec::new(),
            metrics: ProbeMetrics {
                http_p50_ms: Some(92.4),
                download_mbps: Some(34.5),
                upload_mbps: Some(14.2),
                edge: Some(EdgeMeta {
                    pop_code: Some("FRA".to_string()),
                    country: Some("DE".to_string()),
                    tls_version: Some("TLSv1.3".to_string()),
                    ..EdgeMeta::default()
                }),
                ..ProbeMetrics::default()
            },
            score: 84.75,
            verified_by_core: false,
            failure_reason: None,
        }
    }

    #[test]
    fn txt_exporter_brackets_ipv6_with_port() -> CoreResult<()> {
        let out = TxtExporter::new(true).export(&[sample_v6_result()])?;
        assert_eq!(out.trim(), "[2606:4700::6810:85e5]:2053");
        Ok(())
    }

    #[test]
    fn csv_and_json_exporters_include_metrics() -> CoreResult<()> {
        let res = [sample_v6_result()];
        let csv = CsvExporter::new().export(&res)?;
        assert!(csv.contains("FRA"));
        assert!(csv.contains("84.75"));

        let json = JsonExporter::new().export(&res)?;
        assert!(json.contains("\"pop_code\": \"FRA\""));
        Ok(())
    }

    #[test]
    fn share_uri_exporter_preserves_domain_sni_and_advanced_fields() -> CoreResult<()> {
        let tpl = "vless://00000000-0000-0000-0000-000000000001@cdn.example.com:443?type=ws&security=tls&path=%2Fws&finalmask=merge#MyNode";
        let out = ShareUriExporter::from_uri(tpl)?.export(&[sample_v6_result()])?;
        let parsed = ProxyEndpoint::parse(out.trim())?;
        assert_eq!(parsed.address, "2606:4700::6810:85e5");
        assert_eq!(parsed.port, 2053);
        assert_eq!(parsed.sni.as_deref(), Some("cdn.example.com"));
        assert_eq!(parsed.finalmask.as_deref(), Some("merge"));
        assert!(parsed.remark.as_deref().is_some_and(|r| r.contains("FRA")));
        Ok(())
    }
}
