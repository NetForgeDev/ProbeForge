//! Universal config importer for WARP, AmneziaWG, and MASQUE across URI, `.conf`, JSON, and YAML.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::{AmneziaVersion, NoisePreset, WarpProtocol, WarpSettings};
use nf_core::{CoreError, CoreResult};

/// Outcome returned after importing any external config string into [`WarpSettings`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportSummary {
    pub settings: WarpSettings,
    pub detected_format: String,
    pub endpoint: Option<String>,
}

/// Decodes RFC 3986 `%XX` sequences while preserving literal `+` characters in base64 keys.
pub fn percent_decode_preserve_plus(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn sanitize_b64_key(raw: &str) -> String {
    // Heal keys previously damaged by form-urlencoded `+` -> ` ` conversion.
    raw.trim().replace(' ', "+")
}

/// Auto-detects and imports `wg://`, `awg://`, `.conf`, `usque` JSON, `Xray` JSON,
/// `sing-box` JSON, `Mihomo` YAML (`type: masque`/`wireguard`), or a plain `ip:port` endpoint.
pub fn import_warp_config(raw: &str, current: &WarpSettings) -> CoreResult<ImportSummary> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidConfig("empty config input".to_string()));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("wg://") || lower.starts_with("awg://") {
        return import_wg_uri(trimmed, current);
    }
    if trimmed.contains("[Interface]") || trimmed.contains("[Peer]") {
        return import_ini_conf(trimmed, current);
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return import_json_config(trimmed, current);
    }
    if trimmed.contains("type:") && (trimmed.contains("masque") || trimmed.contains("wireguard")) {
        return import_mihomo_yaml(trimmed, current);
    }
    if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        let mut next = current.clone();
        next.custom_cidrs = vec![addr.ip().to_string()];
        next.custom_ports = vec![addr.port()];
        return Ok(ImportSummary {
            settings: next,
            detected_format: "endpoint".to_string(),
            endpoint: Some(addr.to_string()),
        });
    }

    Err(CoreError::InvalidConfig(
        "unrecognized format (expected wg://, .conf, usque/Xray/sing-box JSON, Mihomo YAML, or ip:port)"
            .to_string(),
    ))
}

fn split_host_port(authority: &str) -> (String, Option<u16>) {
    let auth = authority.trim();
    if let Some(rest) = auth.strip_prefix('[') {
        if let Some((ip, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (ip.to_string(), port);
        }
    }
    if let Some((h, p)) = auth.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), Some(port));
        }
    }
    (auth.to_string(), None)
}

fn format_endpoint_only(host: &str, port: Option<u16>) -> Option<String> {
    let clean = host.trim();
    let ip = clean.parse::<std::net::IpAddr>().ok()?;
    Some(match (ip, port) {
        (std::net::IpAddr::V6(v6), Some(p)) => format!("[{v6}]:{p}"),
        (std::net::IpAddr::V4(v4), Some(p)) => format!("{v4}:{p}"),
        (ip, None) => format!("{ip}:2408"),
    })
}

fn apply_local_addresses(next: &mut WarpSettings, raw: &str) {
    let normalized = raw.replace('-', ",");
    for part in normalized
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if part.contains(':') {
            next.account.ipv6_address = part.to_string();
        } else {
            next.account.ipv4_address = part.to_string();
        }
    }
}

fn import_wg_uri(raw: &str, current: &WarpSettings) -> CoreResult<ImportSummary> {
    let after_scheme = raw
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| CoreError::InvalidUri("missing ://".to_string()))?;
    let without_frag = after_scheme.split('#').next().unwrap_or(after_scheme);
    let (authority, query) = match without_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (without_frag, ""),
    };
    let (host, port) = split_host_port(authority);

    let mut next = current.clone();
    let endpoint = format_endpoint_only(&host, port);
    let mut amz_enabled = raw.to_ascii_lowercase().starts_with("awg://");

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_preserve_plus(k_raw).to_ascii_lowercase();
        let val = percent_decode_preserve_plus(v_raw);
        match key.as_str() {
            "private_key" | "privatekey" | "secret_key" => {
                next.account.private_key = sanitize_b64_key(&val);
            }
            "public_key" | "publickey" | "peer_public_key" => {
                next.account.server_public_key = sanitize_b64_key(&val);
            }
            "local_address" | "address" => apply_local_addresses(&mut next, &val),
            "reserved" => next.account.reserved = val,
            "dns" => next.account.dns = val,
            "mtu" => {
                if let Ok(m) = val.parse::<u16>() {
                    next.account.mtu = m;
                }
            }
            "enable_amnezia" => {
                if val.eq_ignore_ascii_case("true") || val == "1" {
                    amz_enabled = true;
                }
            }
            "jc" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.jc = n;
                    if n > 0 {
                        amz_enabled = true;
                    }
                }
            }
            "jmin" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.jmin = n;
                }
            }
            "jmax" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.jmax = n;
                }
            }
            "s1" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.s1 = n;
                }
            }
            "s2" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.s2 = n;
                }
            }
            "s3" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.s3 = n;
                }
            }
            "s4" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.s4 = n;
                }
            }
            "h1" => next.amnezia.h1 = val,
            "h2" => next.amnezia.h2 = val,
            "h3" => next.amnezia.h3 = val,
            "h4" => next.amnezia.h4 = val,
            "i1" => {
                next.amnezia.i1 = val;
                amz_enabled = true;
            }
            "i2" => next.amnezia.i2 = val,
            "i3" => next.amnezia.i3 = val,
            "i4" => next.amnezia.i4 = val,
            "i5" => next.amnezia.i5 = val,
            "header_protection_key" => next.amnezia.header_protection_key = Some(val),
            "random_trailers" => next.amnezia.random_trailers = val == "true",
            _ => {}
        }
    }

    if amz_enabled {
        next.protocol = WarpProtocol::AmneziaWg;
        next.amnezia.noise_preset = NoisePreset::Custom;
        next.amnezia.version = infer_awg_version(&next);
    } else {
        next.protocol = WarpProtocol::WireGuard;
    }

    Ok(ImportSummary {
        settings: next,
        detected_format: if amz_enabled { "awg_uri" } else { "wg_uri" }.to_string(),
        endpoint,
    })
}

fn infer_awg_version(s: &WarpSettings) -> AmneziaVersion {
    let a = &s.amnezia;
    if a.s3 > 0 || a.s4 > 0 || a.h1.contains('-') || a.header_protection_key.is_some() {
        AmneziaVersion::SelfHostedV20
    } else if a.s1 == 0 && a.s2 == 0 {
        AmneziaVersion::WarpCompatible
    } else if !a.i1.trim().is_empty() {
        AmneziaVersion::SelfHostedV15
    } else {
        AmneziaVersion::SelfHostedV10
    }
}

fn import_ini_conf(raw: &str, current: &WarpSettings) -> CoreResult<ImportSummary> {
    let mut next = current.clone();
    let mut endpoint = None;
    let mut amz_seen = false;

    for line in raw.lines().map(str::trim) {
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with('[')
        {
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim();
        match key.as_str() {
            "privatekey" => next.account.private_key = sanitize_b64_key(val),
            "publickey" => next.account.server_public_key = sanitize_b64_key(val),
            "address" => apply_local_addresses(&mut next, val),
            "dns" => next.account.dns = val.to_string(),
            "mtu" => {
                if let Ok(m) = val.parse::<u16>() {
                    next.account.mtu = m;
                }
            }
            "reserved" => next.account.reserved = val.to_string(),
            "endpoint" => {
                let (h, p) = split_host_port(val);
                endpoint = format_endpoint_only(&h, p);
            }
            "jc" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.jc = n;
                    amz_seen = true;
                }
            }
            "jmin" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.jmin = n;
                }
            }
            "jmax" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.jmax = n;
                }
            }
            "s1" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.s1 = n;
                }
            }
            "s2" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.s2 = n;
                }
            }
            "s3" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.s3 = n;
                }
            }
            "s4" => {
                if let Ok(n) = val.parse::<u16>() {
                    next.amnezia.s4 = n;
                }
            }
            "h1" => next.amnezia.h1 = val.to_string(),
            "h2" => next.amnezia.h2 = val.to_string(),
            "h3" => next.amnezia.h3 = val.to_string(),
            "h4" => next.amnezia.h4 = val.to_string(),
            "i1" => {
                next.amnezia.i1 = val.to_string();
                amz_seen = true;
            }
            "i2" => next.amnezia.i2 = val.to_string(),
            "i3" => next.amnezia.i3 = val.to_string(),
            "i4" => next.amnezia.i4 = val.to_string(),
            "i5" => next.amnezia.i5 = val.to_string(),
            "headerprotectionkey" => next.amnezia.header_protection_key = Some(val.to_string()),
            "randomtrailers" => {
                next.amnezia.random_trailers =
                    val.eq_ignore_ascii_case("on") || val.eq_ignore_ascii_case("true");
            }
            _ => {}
        }
    }

    if amz_seen {
        next.protocol = WarpProtocol::AmneziaWg;
        next.amnezia.noise_preset = NoisePreset::Custom;
        next.amnezia.version = infer_awg_version(&next);
    } else {
        next.protocol = WarpProtocol::WireGuard;
    }

    Ok(ImportSummary {
        settings: next,
        detected_format: if amz_seen { "awg_conf" } else { "wg_conf" }.to_string(),
        endpoint,
    })
}

fn import_json_config(raw: &str, current: &WarpSettings) -> CoreResult<ImportSummary> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| CoreError::InvalidConfig(format!("invalid JSON config: {e}")))?;

    // Unwrap `{ "outbounds": [...] }` if user pasted a full Xray/sing-box config.
    let node = val
        .get("outbounds")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .or_else(|| val.as_array().and_then(|arr| arr.first()))
        .unwrap_or(&val);

    let mut next = current.clone();
    // 1. usque config.json
    if node.get("endpoint_pub_key").is_some()
        || node.get("endpoint_v4").is_some()
        || node.get("access_token").is_some()
    {
        next.usque_config_json =
            serde_json::to_string_pretty(node).unwrap_or_else(|_| raw.to_string());
        let ep_v4 = node
            .get("endpoint_v4")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ep_h2_v4 = node
            .get("endpoint_h2_v4")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        // Prefer H3 (`endpoint_v4`) when present so enrolled configs aren't misread as H2.
        let has_h2 = ep_v4.is_none() && ep_h2_v4.is_some();
        let ep_ip = if has_h2 {
            ep_h2_v4.unwrap_or("162.159.198.2")
        } else {
            ep_v4.unwrap_or("162.159.198.1")
        };
        let (h, p) = split_host_port(ep_ip);
        let ep = format_endpoint_only(&h, Some(p.unwrap_or(443)));
        next.protocol = if has_h2 {
            WarpProtocol::MasqueH2
        } else {
            WarpProtocol::MasqueH3
        };
        return Ok(ImportSummary {
            settings: next,
            detected_format: "usque_json".to_string(),
            endpoint: ep,
        });
    }

    // 2. Xray WireGuard outbound
    if node.get("protocol").and_then(Value::as_str) == Some("wireguard") {
        let s = node.get("settings").unwrap_or(&Value::Null);
        if let Some(sk) = s.get("secretKey").and_then(Value::as_str) {
            next.account.private_key = sanitize_b64_key(sk);
        }
        if let Some(addrs) = s.get("address").and_then(Value::as_array) {
            let joined: Vec<&str> = addrs.iter().filter_map(Value::as_str).collect();
            apply_local_addresses(&mut next, &joined.join(","));
        }
        if let Some(peer) = s
            .get("peers")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        {
            if let Some(pk) = peer.get("publicKey").and_then(Value::as_str) {
                next.account.server_public_key = sanitize_b64_key(pk);
            }
            if let Some(ep_str) = peer.get("endpoint").and_then(Value::as_str) {
                let (h, p) = split_host_port(ep_str);
                let ep = format_endpoint_only(&h, p);
                next.protocol = WarpProtocol::WireGuard;
                return Ok(ImportSummary {
                    settings: next,
                    detected_format: "xray_json".to_string(),
                    endpoint: ep,
                });
            }
        }
        next.protocol = WarpProtocol::WireGuard;
        return Ok(ImportSummary {
            settings: next,
            detected_format: "xray_json".to_string(),
            endpoint: None,
        });
    }

    // 3. sing-box WireGuard or MASQUE outbound
    let sb_type = node.get("type").and_then(Value::as_str).unwrap_or("");
    if matches!(sb_type, "wireguard" | "masque") {
        let server = node.get("server").and_then(Value::as_str).unwrap_or("");
        let port = node
            .get("server_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok());
        let ep = format_endpoint_only(server, port);
        if let Some(mtu) = node
            .get("mtu")
            .and_then(Value::as_u64)
            .and_then(|m| u16::try_from(m).ok())
        {
            next.account.mtu = mtu;
        }
        if sb_type == "masque" {
            if let Some(sni) = node
                .get("tls")
                .and_then(|t| t.get("server_name"))
                .and_then(Value::as_str)
            {
                next.masque_sni = sni.to_string();
            }
            next.protocol = WarpProtocol::MasqueH3;
            return Ok(ImportSummary {
                settings: next,
                detected_format: "singbox_masque".to_string(),
                endpoint: ep,
            });
        }
        if let Some(pk) = node.get("private_key").and_then(Value::as_str) {
            next.account.private_key = sanitize_b64_key(pk);
        }
        if let Some(pub_k) = node.get("peer_public_key").and_then(Value::as_str) {
            next.account.server_public_key = sanitize_b64_key(pub_k);
        }
        if let Some(res) = node.get("reserved").and_then(Value::as_array) {
            let nums: Vec<String> = res
                .iter()
                .filter_map(Value::as_u64)
                .map(|n| n.to_string())
                .collect();
            if nums.len() == 3 {
                next.account.reserved = nums.join(",");
            }
        }
        next.protocol = WarpProtocol::WireGuard;
        return Ok(ImportSummary {
            settings: next,
            detected_format: "singbox_wg".to_string(),
            endpoint: ep,
        });
    }

    Err(CoreError::InvalidConfig(
        "unsupported JSON structure (expected usque, Xray wireguard, or sing-box wireguard/masque)"
            .to_string(),
    ))
}

fn import_mihomo_yaml(raw: &str, current: &WarpSettings) -> CoreResult<ImportSummary> {
    let mut next = current.clone();
    let mut server = String::new();
    let mut port: Option<u16> = None;
    let mut is_masque = false;
    let mut priv_key = String::new();
    let mut pub_key = String::new();
    let mut v4 = String::new();
    let mut v6 = String::new();

    let mut seen_entry = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("- ") && seen_entry {
            // Stop at the second proxy item so multi-proxy lists never merge fields.
            break;
        }
        let cleaned = trimmed.trim_start_matches('-').trim();
        let Some((k_raw, v_raw)) = cleaned.split_once(':') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim().trim_matches('"').trim_matches('\'');
        match key.as_str() {
            "type" => {
                is_masque = val.eq_ignore_ascii_case("masque");
                seen_entry = true;
            }
            "server" => {
                server = val.to_string();
                seen_entry = true;
            }
            "port" => port = val.parse::<u16>().ok(),
            "private-key" => priv_key = val.to_string(),
            "public-key" => pub_key = val.to_string(),
            "ip" => v4 = val.to_string(),
            "ipv6" => v6 = val.to_string(),
            "sni" => next.masque_sni = val.to_string(),
            "mtu" => {
                if let Ok(m) = val.parse::<u16>() {
                    next.account.mtu = m;
                }
            }
            _ => {}
        }
    }

    let endpoint = format_endpoint_only(&server, port);
    if is_masque {
        next.protocol = WarpProtocol::MasqueH3;
        if !priv_key.is_empty() {
            let cfg = serde_json::json!({
                "private_key": priv_key,
                "endpoint_v4": if server.contains(':') { "162.159.198.1" } else { &server },
                "endpoint_v6": if server.contains(':') { &server } else { "2606:4700:103::1" },
                "endpoint_pub_key": pub_key,
                "ipv4": if v4.is_empty() { "172.16.0.2" } else { &v4 },
                "ipv6": v6,
            });
            next.usque_config_json = serde_json::to_string_pretty(&cfg).unwrap_or_default();
        }
    } else {
        next.protocol = WarpProtocol::WireGuard;
        if !priv_key.is_empty() {
            next.account.private_key = sanitize_b64_key(&priv_key);
        }
        if !pub_key.is_empty() {
            next.account.server_public_key = sanitize_b64_key(&pub_key);
        }
        if !v4.is_empty() {
            next.account.ipv4_address = v4;
        }
        if !v6.is_empty() {
            next.account.ipv6_address = v6;
        }
    }

    Ok(ImportSummary {
        settings: next,
        detected_format: if is_masque {
            "mihomo_masque"
        } else {
            "mihomo_wg"
        }
        .to_string(),
        endpoint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wg_uri_preserves_literal_plus_and_decodes_percent3d() -> CoreResult<()> {
        let uri = "wg://188.114.99.233:500?private_key=AAAA+BBBB%3D&local_address=172.16.0.2/32-2606:4700:110::2/128&mtu=1280&enable_amnezia=true&jc=4&jmin=36&jmax=72&public_key=bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo%3D";
        let res = import_warp_config(uri, &WarpSettings::default())?;
        assert_eq!(res.detected_format, "awg_uri");
        assert_eq!(res.endpoint.as_deref(), Some("188.114.99.233:500"));
        assert_eq!(res.settings.account.private_key, "AAAA+BBBB=");
        assert_eq!(
            res.settings.account.server_public_key,
            "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
        );
        assert_eq!(res.settings.amnezia.jc, 4);
        assert_eq!(res.settings.amnezia.jmin, 36);
        assert_eq!(res.settings.amnezia.jmax, 72);
        Ok(())
    }

    #[test]
    fn imports_awg_conf_and_mihomo_masque() -> CoreResult<()> {
        let conf = "[Interface]\nPrivateKey = AAAA+111=\nJc = 3\nJmin = 40\nJmax = 80\nI1 = <r 32>\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = 162.159.192.1:2408\n";
        let res = import_warp_config(conf, &WarpSettings::default())?;
        assert_eq!(res.detected_format, "awg_conf");
        assert_eq!(res.endpoint.as_deref(), Some("162.159.192.1:2408"));

        let yaml = "proxies:\n  - name: \"M1\"\n    type: masque\n    server: \"162.159.198.1\"\n    port: 443\n    private-key: \"PKEY\"\n    public-key: \"PUBK\"\n    sni: \"consumer-masque.cloudflareclient.com\"\n";
        let m = import_warp_config(yaml, &WarpSettings::default())?;
        assert_eq!(m.detected_format, "mihomo_masque");
        assert_eq!(m.settings.protocol, WarpProtocol::MasqueH3);
        Ok(())
    }

    #[test]
    fn usque_json_with_both_endpoints_imports_as_masque_h3() -> CoreResult<()> {
        let raw = r#"{"private_key":"P","endpoint_v4":"162.159.198.1","endpoint_h2_v4":"162.159.198.2","endpoint_pub_key":"K"}"#;
        let res = import_warp_config(raw, &WarpSettings::default())?;
        assert_eq!(res.detected_format, "usque_json");
        assert_eq!(res.settings.protocol, WarpProtocol::MasqueH3);
        assert_eq!(res.endpoint.as_deref(), Some("162.159.198.1:443"));
        Ok(())
    }

    #[test]
    fn mihomo_yaml_skips_comments_and_stops_at_second_proxy() -> CoreResult<()> {
        let yaml = "proxies:\n  # type: wireguard\n  - name: \"First\"\n    type: masque\n    server: \"162.159.198.1\"\n    port: 443\n  - name: \"Second\"\n    type: wireguard\n    server: \"162.159.192.9\"\n    port: 2408\n";
        let res = import_warp_config(yaml, &WarpSettings::default())?;
        assert_eq!(res.detected_format, "mihomo_masque");
        assert_eq!(res.endpoint.as_deref(), Some("162.159.198.1:443"));
        Ok(())
    }
}
