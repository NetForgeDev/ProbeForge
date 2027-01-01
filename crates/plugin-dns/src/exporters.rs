//! Multi-resolver exporters for MasterDnsVPN, SlipNet, findns/Soar, and sing-box DNS.

use nf_core::{CoreError, CoreResult, ScanResult};
use serde_json::{json, Value};

fn format_ep(res: &ScanResult) -> String {
    let ip = res.candidate.ip.to_string();
    if ip.contains(':') {
        format!("[{ip}]:{}", res.candidate.port)
    } else {
        format!("{ip}:{}", res.candidate.port)
    }
}

fn extra_str<'a>(res: &'a ScanResult, key: &str) -> &'a str {
    res.metrics
        .edge
        .as_ref()
        .and_then(|e| e.extra.get(key))
        .map(String::as_str)
        .unwrap_or("")
}

/// Exports a ready-to-paste `MasterDnsVPN` TOML resolver array ranked by score.
pub fn export_masterdns_toml(results: &[ScanResult]) -> CoreResult<String> {
    if results.is_empty() {
        return Err(CoreError::Export("no DNS results to export".to_string()));
    }
    let mut out = String::from("# ProbeForge -> MasterDnsVPN resolvers\nresolvers = [\n");
    for res in results {
        let rtt = res
            .metrics
            .http_p50_ms
            .map(|v| format!("{v:.1}ms"))
            .unwrap_or_else(|| "-".to_string());
        let checks = extra_str(res, "checks");
        let edns = extra_str(res, "edns");
        let qname = extra_str(res, "max_qname");
        out.push_str(&format!(
            "  \"{}\", # score={:.1} rtt={} checks={} edns={} qname={}\n",
            format_ep(res),
            res.score,
            rtt,
            checks,
            edns,
            qname
        ));
    }
    out.push_str("]\n");
    Ok(out)
}

/// Exports a clean ranked resolver list formatted for SlipNet multi-resolver import.
pub fn export_slipnet_list(results: &[ScanResult]) -> CoreResult<String> {
    if results.is_empty() {
        return Err(CoreError::Export("no DNS results to export".to_string()));
    }
    let mut out = String::from("# ProbeForge -> SlipNet Resolver List\n");
    for res in results {
        let checks = extra_str(res, "checks");
        let flags = extra_str(res, "flags");
        let rtt = res
            .metrics
            .http_p50_ms
            .map(|v| format!("{v:.1}ms"))
            .unwrap_or_else(|| "-".to_string());
        out.push_str(&format!(
            "{} # {} | {} | {}\n",
            res.candidate.ip, checks, rtt, flags
        ));
    }
    Ok(out)
}

/// Exports structured JSON compatible with `findns`, `Soar`, and automation scripts.
pub fn export_findns_json(results: &[ScanResult]) -> CoreResult<String> {
    let entries: Vec<Value> = results
        .iter()
        .map(|res| {
            json!({
                "ip": res.candidate.ip.to_string(),
                "port": res.candidate.port,
                "score": (res.score * 10.0).round() / 10.0,
                "rtt_ms": res.metrics.http_p50_ms,
                "jitter_ms": res.metrics.jitter_ms,
                "drop_rate": res.metrics.drop_rate,
                "checks": extra_str(res, "checks"),
                "flags": extra_str(res, "flags"),
                "edns": extra_str(res, "edns").parse::<u16>().unwrap_or(0),
                "max_qname": extra_str(res, "max_qname").parse::<usize>().unwrap_or(0),
                "records": extra_str(res, "records").split(',').filter(|s| !s.is_empty() && *s != "—").collect::<Vec<_>>(),
                "engines": extra_str(res, "engines").split(',').map(str::trim).filter(|s| !s.is_empty() && *s != "—").collect::<Vec<_>>(),
                "integrity": extra_str(res, "hijack"),
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({ "resolvers": entries }))
        .map_err(|e| CoreError::Export(format!("failed serializing DNS JSON: {e}")))
}

/// Exports a ready-to-import `sing-box` DNS servers snippet.
pub fn export_singbox_dns_json(results: &[ScanResult]) -> CoreResult<String> {
    if results.is_empty() {
        return Err(CoreError::Export("no DNS results to export".to_string()));
    }
    let servers: Vec<Value> = results
        .iter()
        .enumerate()
        .map(|(i, res)| {
            json!({
                "tag": format!("pf-dns-{}", i + 1),
                "address": format!("udp://{}", format_ep(res)),
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({ "dns": { "servers": servers } }))
        .map_err(|e| CoreError::Export(format!("failed serializing sing-box DNS JSON: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nf_core::{EdgeMeta, TargetCandidate};
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_dns_result() -> ScanResult {
        let mut r = ScanResult::new(TargetCandidate::new(
            IpAddr::V4(Ipv4Addr::new(64, 6, 65, 6)),
            53,
            "64.6.65.0/24",
        ));
        r.score = 92.6;
        r.metrics.http_p50_ms = Some(76.4);
        let mut edge = EdgeMeta::default();
        edge.extra.insert("checks".to_string(), "6/6".to_string());
        edge.extra
            .insert("flags".to_string(), "NS TXT RND DPI EDNS NXD".to_string());
        edge.extra.insert("edns".to_string(), "1232".to_string());
        edge.extra
            .insert("max_qname".to_string(), "230".to_string());
        edge.extra
            .insert("records".to_string(), "TXT,A,AAAA".to_string());
        edge.extra
            .insert("engines".to_string(), "MasterDns, Soar, VayDNS".to_string());
        edge.extra
            .insert("hijack".to_string(), "CLEAN+0x20".to_string());
        r.metrics.edge = Some(edge);
        r
    }

    #[test]
    fn exports_all_dns_formats_cleanly() -> CoreResult<()> {
        let rows = [sample_dns_result()];
        assert!(export_masterdns_toml(&rows)?.contains("\"64.6.65.6:53\""));
        assert!(export_slipnet_list(&rows)?.contains("64.6.65.6 # 6/6"));
        assert!(export_findns_json(&rows)?.contains("\"edns\": 1232"));
        assert!(export_singbox_dns_json(&rows)?.contains("udp://64.6.65.6:53"));
        Ok(())
    }
}
