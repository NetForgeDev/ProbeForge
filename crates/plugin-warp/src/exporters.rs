//! Multi-format exporters for WireGuard, AmneziaWG, Xray-core, sing-box, and usque MASQUE.

use std::net::IpAddr;

use nf_core::{CoreError, CoreResult, ScanResult};
use serde_json::{json, Value};

use crate::account::parse_reserved_bytes;
use crate::models::{AmneziaVersion, WarpSettings, CLOUDFLARE_WARP_SERVER_PUBKEY};

fn format_endpoint(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

fn ensure_cidr(addr: &str, v4_default: &str, v6: bool) -> String {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return v4_default.to_string();
    }
    if trimmed.contains('/') {
        trimmed.to_string()
    } else if v6 {
        format!("{trimmed}/128")
    } else {
        format!("{trimmed}/32")
    }
}

fn effective_server_pub(settings: &WarpSettings) -> &str {
    let s = settings.account.server_public_key.trim();
    if s.is_empty() {
        CLOUDFLARE_WARP_SERVER_PUBKEY
    } else {
        s
    }
}

fn is_masque_result(item: &ScanResult) -> bool {
    item.metrics
        .edge
        .as_ref()
        .and_then(|e| e.extra.get("proto"))
        .is_some_and(|p| p.starts_with("masque"))
}

fn filter_wg_results(results: &[ScanResult]) -> CoreResult<Vec<&ScanResult>> {
    if results.is_empty() {
        return Err(CoreError::Export("no scan results to export".to_string()));
    }
    let filtered: Vec<&ScanResult> = results.iter().filter(|r| !is_masque_result(r)).collect();
    if filtered.is_empty() {
        return Err(CoreError::Export(
            "no WireGuard/AmneziaWG endpoints found in current results".to_string(),
        ));
    }
    Ok(filtered)
}

fn filter_masque_results(results: &[ScanResult]) -> CoreResult<Vec<&ScanResult>> {
    if results.is_empty() {
        return Err(CoreError::Export("no scan results to export".to_string()));
    }
    let filtered: Vec<&ScanResult> = results.iter().filter(|r| is_masque_result(r)).collect();
    if filtered.is_empty() {
        return Err(CoreError::Export(
            "no MASQUE endpoints found in current results".to_string(),
        ));
    }
    Ok(filtered)
}

fn build_single_wg_conf(
    item: &ScanResult,
    settings: &WarpSettings,
    include_amnezia: bool,
) -> String {
    let endpoint = format_endpoint(item.candidate.ip, item.candidate.port);
    let priv_key = if settings.account.private_key.trim().is_empty() {
        "<YOUR_PRIVATE_KEY>"
    } else {
        settings.account.private_key.trim()
    };
    let v4 = ensure_cidr(&settings.account.ipv4_address, "172.16.0.2/32", false);
    let v6 = ensure_cidr(&settings.account.ipv6_address, "2606:4700:110::2/128", true);
    let dns = if settings.account.dns.trim().is_empty() {
        "1.1.1.1, 2606:4700:4700::1111"
    } else {
        settings.account.dns.trim()
    };
    let mtu = if settings.account.mtu == 0 {
        1280
    } else {
        settings.account.mtu
    };

    let mut out = String::new();
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {priv_key}\n"));
    out.push_str(&format!("Address = {v4}, {v6}\n"));
    out.push_str(&format!("DNS = {dns}\n"));
    out.push_str(&format!("MTU = {mtu}\n"));

    if include_amnezia {
        let a = &settings.amnezia;
        out.push_str(&format!("Jc = {}\n", a.jc));
        out.push_str(&format!("Jmin = {}\n", a.jmin));
        out.push_str(&format!("Jmax = {}\n", a.jmax));
        // Explicitly emit neutral S1/S2/H1-H4 for WARP-compatible clients (Throne / AmneziaWG / WG Tunnel).
        if matches!(a.version, AmneziaVersion::WarpCompatible) {
            out.push_str("S1 = 0\n");
            out.push_str("S2 = 0\n");
            out.push_str("H1 = 1\n");
            out.push_str("H2 = 2\n");
            out.push_str("H3 = 3\n");
            out.push_str("H4 = 4\n");
        } else {
            out.push_str(&format!("S1 = {}\n", a.s1));
            out.push_str(&format!("S2 = {}\n", a.s2));
            if matches!(a.version, AmneziaVersion::SelfHostedV20) {
                out.push_str(&format!("S3 = {}\n", a.s3));
                out.push_str(&format!("S4 = {}\n", a.s4));
            }
            out.push_str(&format!("H1 = {}\n", a.h1));
            out.push_str(&format!("H2 = {}\n", a.h2));
            out.push_str(&format!("H3 = {}\n", a.h3));
            out.push_str(&format!("H4 = {}\n", a.h4));
            if let Some(ref key) = a.header_protection_key {
                if !key.trim().is_empty() {
                    out.push_str(&format!("HeaderProtectionKey = {}\n", key.trim()));
                }
            }
            if a.random_trailers {
                out.push_str("RandomTrailers = on\n");
            }
        }
        for (idx, val) in [&a.i1, &a.i2, &a.i3, &a.i4, &a.i5].iter().enumerate() {
            if !val.trim().is_empty() {
                out.push_str(&format!("I{} = {}\n", idx + 1, val.trim()));
            }
        }
    }

    out.push_str("\n[Peer]\n");
    out.push_str(&format!("PublicKey = {}\n", effective_server_pub(settings)));
    out.push_str("AllowedIPs = 0.0.0.0/0, ::/0\n");
    out.push_str(&format!("Endpoint = {endpoint}\n"));
    out.push_str("PersistentKeepalive = 25\n");
    out
}

/// Exports WireGuard `.conf` or AmneziaWG `.conf` for all supplied results.
pub fn export_wg_conf(
    results: &[ScanResult],
    settings: &WarpSettings,
    include_amnezia: bool,
) -> CoreResult<String> {
    let wg_rows = filter_wg_results(results)?;
    if wg_rows.len() == 1 {
        return Ok(build_single_wg_conf(wg_rows[0], settings, include_amnezia));
    }
    let mut sections = Vec::with_capacity(wg_rows.len());
    for (idx, item) in wg_rows.into_iter().enumerate() {
        let ep = format_endpoint(item.candidate.ip, item.candidate.port);
        let conf = build_single_wg_conf(item, settings, include_amnezia);
        sections.push(format!(
            "# === #{} {ep} (score {:.1}) ===\n{conf}",
            idx + 1,
            item.score
        ));
    }
    Ok(sections.join("\n"))
}

/// Exports `Xray-core` WireGuard outbound JSON (optionally chained as `WARP-in-WARP`).
pub fn export_xray_json(results: &[ScanResult], settings: &WarpSettings) -> CoreResult<String> {
    let wg_rows = filter_wg_results(results)?;
    let reserved = parse_reserved_bytes(&settings.account.reserved);
    let mtu = if settings.account.mtu == 0 {
        1280
    } else {
        settings.account.mtu
    };
    let v4 = ensure_cidr(&settings.account.ipv4_address, "172.16.0.2/32", false);
    let v6 = ensure_cidr(&settings.account.ipv6_address, "2606:4700:110::2/128", true);
    let build_one = |item: &ScanResult, tag: String| {
        json!({
            "tag": tag,
            "protocol": "wireguard",
            "settings": {
                "secretKey": settings.account.private_key,
                "address": [v4, v6],
                "peers": [{
                    "publicKey": effective_server_pub(settings),
                    "endpoint": format_endpoint(item.candidate.ip, item.candidate.port),
                    "allowedIPs": ["0.0.0.0/0", "::/0"]
                }],
                "reserved": reserved.to_vec(),
                "mtu": mtu,
                "noKernelTun": true
            }
        })
    };

    let value: Value = if settings.warp_in_warp {
        let mut primary = build_one(wg_rows[0], "warp-out".to_string());
        let hop2_src = wg_rows.get(1).copied().unwrap_or(wg_rows[0]);
        let mut hop2 = build_one(hop2_src, "warp-in-warp".to_string());
        hop2["streamSettings"] = json!({ "sockopt": { "dialerProxy": "warp-out" } });
        primary["tag"] = Value::String("warp-out".to_string());
        json!({ "outbounds": [hop2, primary] })
    } else if wg_rows.len() == 1 {
        build_one(wg_rows[0], "warp-out".to_string())
    } else {
        let list: Vec<Value> = wg_rows
            .into_iter()
            .enumerate()
            .map(|(i, item)| build_one(item, format!("warp-{}", i + 1)))
            .collect();
        json!({ "outbounds": list })
    };

    serde_json::to_string_pretty(&value)
        .map_err(|e| CoreError::Export(format!("failed serializing Xray WARP JSON: {e}")))
}

/// Exports `sing-box` WireGuard outbound JSON.
pub fn export_singbox_json(results: &[ScanResult], settings: &WarpSettings) -> CoreResult<String> {
    let wg_rows = filter_wg_results(results)?;
    let reserved = parse_reserved_bytes(&settings.account.reserved);
    let v4 = ensure_cidr(&settings.account.ipv4_address, "172.16.0.2/32", false);
    let v6 = ensure_cidr(&settings.account.ipv6_address, "2606:4700:110::2/128", true);
    let mtu = if settings.account.mtu == 0 {
        1280
    } else {
        settings.account.mtu
    };
    let build_one = |item: &ScanResult, tag: String| {
        json!({
            "type": "wireguard",
            "tag": tag,
            "server": item.candidate.ip.to_string(),
            "server_port": item.candidate.port,
            "local_address": [v4, v6],
            "private_key": settings.account.private_key,
            "peer_public_key": effective_server_pub(settings),
            "reserved": reserved.to_vec(),
            "mtu": mtu
        })
    };
    let value: Value = if wg_rows.len() == 1 {
        build_one(wg_rows[0], "warp-out".to_string())
    } else {
        let list: Vec<Value> = wg_rows
            .into_iter()
            .enumerate()
            .map(|(i, item)| build_one(item, format!("warp-{}", i + 1)))
            .collect();
        json!({ "outbounds": list })
    };
    serde_json::to_string_pretty(&value)
        .map_err(|e| CoreError::Export(format!("failed serializing sing-box JSON: {e}")))
}

/// Exports `usque` MASQUE configuration JSON for the top candidate endpoint.
pub fn export_usque_json(results: &[ScanResult], settings: &WarpSettings) -> CoreResult<String> {
    let masque_rows = filter_masque_results(results)?;
    let best = masque_rows[0];
    let use_h2 = best
        .metrics
        .edge
        .as_ref()
        .and_then(|e| e.extra.get("proto"))
        .is_some_and(|p| p == "masque_h2");
    // Upstream Diniboy1123/usque expects an ECDSA P-256 key enrolled via `usque register`
    // and selects HTTP/2 via `--http2` (using `endpoint_h2_v4` / `endpoint_h2_v6`).
    let ip_str = best.candidate.ip.to_string();
    let mut cfg: Value = if !settings.usque_config_json.trim().is_empty() {
        serde_json::from_str(settings.usque_config_json.trim())
            .map_err(|e| CoreError::Export(format!("invalid saved usque_config_json: {e}")))?
    } else {
        json!({
            "private_key": "<CLICK: Register MASQUE in Account tab>",
            "endpoint_v4": "162.159.198.1",
            "endpoint_v6": "2606:4700:103::1",
            "endpoint_h2_v4": "162.159.198.2",
            "endpoint_h2_v6": "",
            "endpoint_pub_key": "",
            "id": settings.account.device_id,
            "access_token": "",
            "ipv4": if settings.account.ipv4_address.trim().is_empty() { "172.16.0.2".to_string() } else { settings.account.ipv4_address.clone() },
            "ipv6": settings.account.ipv6_address
        })
    };
    if let Some(obj) = cfg.as_object_mut() {
        match (use_h2, best.candidate.ip.is_ipv6()) {
            (true, true) => obj.insert("endpoint_h2_v6".to_string(), Value::String(ip_str)),
            (true, false) => obj.insert("endpoint_h2_v4".to_string(), Value::String(ip_str)),
            (false, true) => obj.insert("endpoint_v6".to_string(), Value::String(ip_str)),
            (false, false) => obj.insert("endpoint_v4".to_string(), Value::String(ip_str)),
        };
    }
    serde_json::to_string_pretty(&cfg)
        .map_err(|e| CoreError::Export(format!("failed serializing usque JSON: {e}")))
}

/// Exports shareable `Mihomo / Clash.Meta` YAML (`type: masque`) proxies for all selected endpoints.
pub fn export_mihomo_masque_yaml(
    results: &[ScanResult],
    settings: &WarpSettings,
) -> CoreResult<String> {
    let masque_rows = filter_masque_results(results)?;
    let base: Value = if !settings.usque_config_json.trim().is_empty() {
        serde_json::from_str(settings.usque_config_json.trim()).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    let priv_key = base
        .get("private_key")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("<REGISTER_MASQUE_FIRST>");
    let pub_key = base
        .get("endpoint_pub_key")
        .and_then(Value::as_str)
        .unwrap_or("");
    let ip_v4 = base
        .get("ipv4")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("172.16.0.2");
    let ip_v6 = base.get("ipv6").and_then(Value::as_str).unwrap_or("");
    let mtu = if settings.account.mtu == 0 {
        1280
    } else {
        settings.account.mtu
    };

    let mut yaml = String::from("proxies:\n");
    for (idx, item) in masque_rows.into_iter().enumerate() {
        let sni = item
            .metrics
            .edge
            .as_ref()
            .and_then(|e| e.extra.get("sni"))
            .filter(|s| !s.is_empty())
            .map(String::as_str)
            .unwrap_or(settings.masque_sni.as_str());
        let name = format!("ProbeForge-MASQUE-{}", idx + 1);
        yaml.push_str(&format!("  - name: \"{name}\"\n"));
        yaml.push_str("    type: masque\n");
        yaml.push_str(&format!("    server: \"{}\"\n", item.candidate.ip));
        yaml.push_str(&format!("    port: {}\n", item.candidate.port));
        yaml.push_str(&format!("    private-key: \"{priv_key}\"\n"));
        if !pub_key.is_empty() {
            yaml.push_str(&format!("    public-key: \"{pub_key}\"\n"));
        }
        yaml.push_str(&format!("    ip: \"{ip_v4}\"\n"));
        if !ip_v6.is_empty() {
            yaml.push_str(&format!("    ipv6: \"{ip_v6}\"\n"));
        }
        if !sni.trim().is_empty() {
            yaml.push_str(&format!("    sni: \"{}\"\n", sni.trim()));
        }
        yaml.push_str(&format!("    mtu: {mtu}\n"));
        yaml.push_str("    udp: true\n");
    }
    Ok(yaml)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nf_core::TargetCandidate;
    use std::net::Ipv4Addr;

    #[test]
    fn awg_warp_compatible_omits_server_sh_params() -> CoreResult<()> {
        let hit = ScanResult::new(TargetCandidate::new(
            IpAddr::V4(Ipv4Addr::new(162, 159, 192, 1)),
            2408,
            "162.159.192.0/24",
        ));
        let mut settings = WarpSettings::default();
        settings.amnezia.version = AmneziaVersion::WarpCompatible;
        settings.amnezia.i1 = "<r 32>".to_string();
        let conf = export_wg_conf(&[hit], &settings, true)?;
        assert!(conf.contains("I1 = <r 32>"));
        assert!(conf.contains("S1 = 0"));
        assert!(conf.contains("S2 = 0"));
        assert!(conf.contains("H1 = 1"));
        assert!(conf.contains("H4 = 4"));
        Ok(())
    }

    #[test]
    fn dual_exports_filter_wg_and_masque_results() -> CoreResult<()> {
        let mut wg = ScanResult::new(TargetCandidate::new(
            IpAddr::V4(Ipv4Addr::new(162, 159, 192, 1)),
            2408,
            "162.159.192.0/24",
        ));
        wg.metrics
            .edge
            .get_or_insert_with(Default::default)
            .extra
            .insert("proto".to_string(), "awg".to_string());

        let mut mq = ScanResult::new(TargetCandidate::new(
            IpAddr::V4(Ipv4Addr::new(162, 159, 198, 1)),
            443,
            "162.159.198.0/24",
        ));
        mq.metrics
            .edge
            .get_or_insert_with(Default::default)
            .extra
            .insert("proto".to_string(), "masque_h3".to_string());

        let settings = WarpSettings::default();
        let wg_conf = export_wg_conf(&[wg.clone(), mq.clone()], &settings, true)?;
        assert!(wg_conf.contains("162.159.192.1:2408"));
        assert!(!wg_conf.contains("162.159.198.1"));

        let mq_yaml = export_mihomo_masque_yaml(&[wg.clone(), mq.clone()], &settings)?;
        assert!(mq_yaml.contains("162.159.198.1"));
        assert!(!mq_yaml.contains("162.159.192.1"));

        assert!(export_wg_conf(&[mq], &settings, true).is_err());
        assert!(export_usque_json(&[wg], &settings).is_err());
        Ok(())
    }
}
