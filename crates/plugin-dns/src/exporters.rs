//! Multi-resolver exporters for MasterDnsVPN, SlipNet, findns/Soar, and sing-box DNS.

use nf_core::{CoreError, CoreResult, ScanResult};
use serde_json::{json, Value};

use crate::e2e::{build_vaydns_args, expand_custom_args};
use crate::models::{DnsE2eEngine, DnsSettings};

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

/// Exports a complete, ready-to-run client configuration using the user's real settings & winning resolvers.
pub fn export_ready_config(results: &[ScanResult], settings: &DnsSettings) -> CoreResult<String> {
    if results.is_empty() {
        return Err(CoreError::Export("no DNS results to export".to_string()));
    }
    let ok_only: Vec<&ScanResult> = results.iter().filter(|r| r.verified_by_core).collect();
    let chosen: Vec<&ScanResult> = if ok_only.is_empty() {
        results.iter().take(8).collect()
    } else {
        ok_only
    };

    if settings.e2e_engine == DnsE2eEngine::MasterDns
        || settings
            .e2e_raw_config
            .to_ascii_uppercase()
            .contains("ENCRYPTION_KEY")
    {
        let resolver_lines: Vec<String> = chosen
            .iter()
            .map(|r| format!("  \"{}\",", format_ep(r)))
            .collect();
        let raw = settings.e2e_raw_config.trim();
        let mut lines: Vec<String> = Vec::new();
        if !raw.is_empty()
            && !raw.starts_with('{')
            && !raw.to_ascii_lowercase().starts_with("masterdns://")
            && raw.to_ascii_uppercase().contains("DOMAIN")
        {
            let mut in_resolvers = false;
            for line in raw.lines() {
                let t = line.trim();
                if in_resolvers {
                    if t.contains(']') {
                        in_resolvers = false;
                    }
                    continue;
                }
                if let Some((k, v)) = t.split_once('=') {
                    let up = k.trim().to_ascii_uppercase();
                    if up == "RESOLVERS" || up == "RESOLVERS_FILE" {
                        if up == "RESOLVERS" && v.contains('[') && !v.contains(']') {
                            in_resolvers = true;
                        }
                        continue;
                    }
                }
                lines.push(line.to_string());
            }
        } else {
            let method_code = crate::e2e::masterdns_encrypt_code(&settings.e2e_encrypt_method);
            lines.push(format!("DOMAINS = [\"{}\"]", settings.tunnel_domain.trim()));
            lines.push(format!("DATA_ENCRYPTION_METHOD = {method_code}"));
            lines.push(format!(
                "ENCRYPTION_KEY = \"{}\"",
                settings.e2e_pubkey.trim()
            ));
            lines.push("PROTOCOL_TYPE = \"SOCKS5\"".to_string());
            lines.push("LISTEN_IP = \"127.0.0.1\"".to_string());
            lines.push("LISTEN_PORT = 1080".to_string());
            if !settings.e2e_socks_user.trim().is_empty() {
                lines.push(format!(
                    "SOCKS5_USER = \"{}\"",
                    settings.e2e_socks_user.trim()
                ));
                lines.push(format!(
                    "SOCKS5_PASS = \"{}\"",
                    settings.e2e_socks_pass.trim()
                ));
            }
        }
        lines.push("RESOLVERS = [".to_string());
        lines.extend(resolver_lines);
        lines.push("]".to_string());
        return Ok(format!("{}\n", lines.join("\n")));
    }

    if matches!(
        settings.e2e_engine,
        DnsE2eEngine::Vaydns | DnsE2eEngine::DnsttCompat
    ) {
        let compat = settings.e2e_engine == DnsE2eEngine::DnsttCompat;
        let bin = if settings.e2e_custom_bin.trim().is_empty() {
            "vaydns-client"
        } else {
            settings.e2e_custom_bin.trim()
        };
        let mut out = String::from("# ProbeForge -> Ready VayDNS/DNSTT Commands\n");
        for (i, r) in chosen.iter().take(5).enumerate() {
            let args = build_vaydns_args(
                r.candidate.ip,
                r.candidate.port,
                settings,
                "127.0.0.1:1080",
                compat,
            );
            out.push_str(&format!(
                "# #{}: score={:.1}\n{bin} {}\n\n",
                i + 1,
                r.score,
                args.join(" ")
            ));
        }
        return Ok(out);
    }

    if settings.e2e_engine == DnsE2eEngine::Custom && !settings.e2e_custom_args.trim().is_empty() {
        let bin = if settings.e2e_custom_bin.trim().is_empty() {
            "dns-client"
        } else {
            settings.e2e_custom_bin.trim()
        };
        let mut out = String::from("# ProbeForge -> Ready Custom Commands\n");
        for (i, r) in chosen.iter().take(5).enumerate() {
            let args = expand_custom_args(
                &settings.e2e_custom_args,
                r.candidate.ip,
                r.candidate.port,
                &settings.tunnel_domain,
                &settings.e2e_pubkey,
                "127.0.0.1:1080",
            );
            out.push_str(&format!(
                "# #{}: score={:.1}\n{bin} {}\n\n",
                i + 1,
                r.score,
                args.join(" ")
            ));
        }
        return Ok(out);
    }

    export_masterdns_toml(results)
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

    #[test]
    fn exports_ready_config_preserving_user_keys_and_winners() -> CoreResult<()> {
        let mut row = sample_dns_result();
        row.verified_by_core = true;
        let settings = DnsSettings {
            e2e_engine: DnsE2eEngine::MasterDns,
            tunnel_domain: "t.example.org".to_string(),
            e2e_pubkey: "my-key".to_string(),
            e2e_raw_config: "DOMAIN = \"t.example.org\"\nENCRYPTION_KEY = \"my-key\"\nMTU = 180\nRESOLVERS = [\n  \"9.9.9.9:53\"\n]\n".to_string(),
            ..DnsSettings::default()
        };
        let out = export_ready_config(&[row], &settings)?;
        assert!(out.contains("MTU = 180"));
        assert!(out.contains("\"64.6.65.6:53\""));
        assert!(!out.contains("9.9.9.9:53"));
        Ok(())
    }
}
