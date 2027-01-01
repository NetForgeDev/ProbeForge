//! Universal real-config importer for DNS tunnel configs (MasterDnsVPN TOML, CLI, SlipNet URI, JSON).

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use nf_core::{CoreError, CoreResult};

use crate::models::{DnsE2eEngine, DnsLocalProto, DnsSettings, DnsTransport};

/// Outcome returned after auto-detecting and importing any real DNS tunnel config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsImportSummary {
    pub settings: DnsSettings,
    pub detected_format: String,
    pub resolvers_imported: usize,
}

/// Auto-detects and imports `MasterDnsVPN client_config.toml`, `slipnet://`, JSON, or CLI commands.
pub fn import_dns_config(raw: &str, current: &DnsSettings) -> CoreResult<DnsImportSummary> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidConfig("empty config input".to_string()));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("masterdns://")
        || lower.starts_with("stormdns://")
        || lower.starts_with("cottendns://")
    {
        return import_masterdns_uri(trimmed, current);
    }
    if lower.starts_with("slipnet://")
        || lower.starts_with("dnst://")
        || lower.starts_with("dnstt://")
        || lower.starts_with("vaydns://")
        || lower.starts_with("noizdns://")
        || lower.starts_with("slipstream://")
    {
        return import_uri_config(trimmed, current);
    }
    if trimmed.starts_with('{') {
        return import_json_config(trimmed, current);
    }
    if let Some(decoded) = decode_b64_text(trimmed) {
        if decoded.trim_start().starts_with('{') {
            return import_json_config(&decoded, current);
        }
    }
    if is_masterdns_toml(trimmed) {
        return import_masterdns_toml(trimmed, current);
    }
    if lower.contains("vaydns")
        || lower.contains("dnstt-client")
        || lower.contains("slipstream")
        || lower.contains("soar")
        || (trimmed.contains(" -") && trimmed.contains('.'))
    {
        return import_cli_command(trimmed, current);
    }

    Err(CoreError::InvalidConfig(
        "unrecognized config (expected MasterDnsVPN TOML, slipnet:// URI, JSON, or CLI command)"
            .to_string(),
    ))
}

fn is_masterdns_toml(raw: &str) -> bool {
    let up = raw.to_ascii_uppercase();
    up.contains("DOMAIN")
        && (up.contains("ENCRYPTION_KEY")
            || up.contains("ENCRYPTION_METHOD")
            || up.contains("LISTEN_PORT")
            || up.contains("RESOLVERS"))
}

fn strip_quotes(s: &str) -> String {
    s.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_string()
}

fn decode_b64_text(raw: &str) -> Option<String> {
    let clean = raw.trim();
    let bytes = STANDARD
        .decode(clean)
        .or_else(|_| STANDARD_NO_PAD.decode(clean))
        .or_else(|_| URL_SAFE.decode(clean))
        .or_else(|_| URL_SAFE_NO_PAD.decode(clean))
        .ok()?;
    String::from_utf8(bytes).ok()
}

/// Strips any `:port` suffix from an `ip:port` or `[ipv6]:port` string so `CidrIpSource` parses it.
fn percent_decode(input: &str) -> String {
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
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

fn extract_resolver_ip(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return Some(s.to_string());
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ip_part, _)) = rest.split_once(']') {
            if ip_part.parse::<std::net::IpAddr>().is_ok() {
                return Some(ip_part.to_string());
            }
        }
    }
    if let Some((ip_part, port_part)) = s.rsplit_once(':') {
        if port_part.parse::<u16>().is_ok() && ip_part.parse::<std::net::IpAddr>().is_ok() {
            return Some(ip_part.to_string());
        }
    }
    None
}

fn map_masterdns_method_int(code: u64) -> &'static str {
    match code {
        0 => "none",
        1 => "xor",
        2 => "chacha20",
        3 => "aes-128-gcm",
        4 => "aes-192-gcm",
        _ => "aes-256-gcm",
    }
}

fn import_masterdns_uri(raw: &str, current: &DnsSettings) -> CoreResult<DnsImportSummary> {
    let payload = raw
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(raw)
        .split('#')
        .next()
        .unwrap_or("")
        .trim();
    let decoded = decode_b64_text(payload).ok_or_else(|| {
        CoreError::InvalidUri("invalid base64 payload in masterdns:// URI".to_string())
    })?;
    if decoded.trim_start().starts_with('{') {
        let mut summary = import_json_config(&decoded, current)?;
        summary.detected_format = "masterdns_uri".to_string();
        summary.settings.e2e_raw_config = raw.to_string();
        return Ok(summary);
    }
    import_masterdns_toml(&decoded, current)
}

fn import_masterdns_toml(raw: &str, current: &DnsSettings) -> CoreResult<DnsImportSummary> {
    let mut next = current.clone();
    next.e2e_enabled = true;
    next.e2e_engine = DnsE2eEngine::MasterDns;
    next.e2e_raw_config = raw.to_string();

    let mut resolvers: Vec<String> = Vec::new();
    let mut in_resolvers_array = false;

    for line in raw.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if in_resolvers_array {
            for part in code.trim_end_matches(']').split(',') {
                let item = strip_quotes(part);
                if !item.is_empty() {
                    resolvers.push(item);
                }
            }
            if code.contains(']') {
                in_resolvers_array = false;
            }
            continue;
        }
        let Some((k_raw, v_raw)) = code.split_once('=') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_uppercase();
        let val = v_raw.trim();
        match key.as_str() {
            "DOMAIN" | "DOMAINS" => {
                let cleaned = strip_quotes(
                    val.trim_matches(&['[', ']'][..])
                        .split(',')
                        .next()
                        .unwrap_or(val),
                );
                if !cleaned.is_empty() {
                    next.tunnel_domain = cleaned;
                }
            }
            "ENCRYPTION_KEY" => next.e2e_pubkey = strip_quotes(val),
            "ENCRYPTION_METHOD" | "DATA_ENCRYPTION_METHOD" => {
                let cleaned = strip_quotes(val).to_ascii_lowercase();
                if let Ok(code) = cleaned.parse::<u64>() {
                    next.e2e_encrypt_method = map_masterdns_method_int(code).to_string();
                } else if !cleaned.is_empty() {
                    next.e2e_encrypt_method = cleaned;
                }
            }
            "SOCKS5_USER" | "USERNAME" => next.e2e_socks_user = strip_quotes(val),
            "SOCKS5_PASS" | "PASSWORD" => next.e2e_socks_pass = strip_quotes(val),
            "RESOLVERS" if val.starts_with('[') => {
                let body = val.trim_start_matches('[');
                for part in body.trim_end_matches(']').split(',') {
                    let item = strip_quotes(part);
                    if !item.is_empty() {
                        resolvers.push(item);
                    }
                }
                if !val.contains(']') {
                    in_resolvers_array = true;
                }
            }
            _ => {}
        }
    }

    if !next.e2e_socks_user.is_empty() {
        next.e2e_local_proto = DnsLocalProto::Socks5;
    }
    let cleaned_ips: Vec<String> = resolvers
        .iter()
        .filter_map(|r| extract_resolver_ip(r))
        .collect();
    let count = cleaned_ips.len();
    if count > 0 {
        next.custom_targets = cleaned_ips.join("\n");
    }

    Ok(DnsImportSummary {
        settings: next,
        detected_format: "masterdns_toml".to_string(),
        resolvers_imported: count,
    })
}

fn import_json_config(raw: &str, current: &DnsSettings) -> CoreResult<DnsImportSummary> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| CoreError::InvalidConfig(format!("invalid JSON config: {e}")))?;
    let mut next = current.clone();
    next.e2e_enabled = true;
    next.e2e_raw_config = raw.to_string();

    // Unwrap nested `whitedns.profile` / `masterdns` structures when present.
    let profile = val.get("profile").unwrap_or(&val);
    let server = profile.get("server").unwrap_or(profile);
    let schema = val
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();

    if let Some(domain) = server
        .get("domain")
        .or_else(|| server.get("tunnel_domain"))
        .or_else(|| server.get("zone"))
        .or_else(|| profile.get("domain"))
        .and_then(Value::as_str)
    {
        next.tunnel_domain = domain.trim().to_string();
    }
    if let Some(key) = server
        .get("encryption_key")
        .or_else(|| server.get("pubkey"))
        .or_else(|| server.get("public_key"))
        .or_else(|| server.get("key"))
        .or_else(|| profile.get("encryption_key"))
        .and_then(Value::as_str)
    {
        next.e2e_pubkey = key.trim().to_string();
    }
    if let Some(method_val) = server
        .get("encryption_method")
        .or_else(|| server.get("data_encryption_method"))
    {
        if let Some(code) = method_val.as_u64() {
            next.e2e_encrypt_method = map_masterdns_method_int(code).to_string();
        } else if let Some(s) = method_val.as_str() {
            next.e2e_encrypt_method = s.trim().to_ascii_lowercase();
        }
    }
    if let Some(user) = server
        .get("socks_user")
        .or_else(|| server.get("username"))
        .or_else(|| profile.get("socks_user"))
        .and_then(Value::as_str)
    {
        next.e2e_socks_user = user.trim().to_string();
    }
    if let Some(pass) = server
        .get("socks_pass")
        .or_else(|| server.get("password"))
        .or_else(|| profile.get("socks_pass"))
        .and_then(Value::as_str)
    {
        next.e2e_socks_pass = pass.trim().to_string();
    }
    if let Some(xray) = val.get("xray_uri").and_then(Value::as_str) {
        next.e2e_chain_xray_uri = xray.trim().to_string();
    }

    let engine_hint = val
        .get("engine")
        .or_else(|| val.get("tunnel_type"))
        .or_else(|| profile.get("engine"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_whitedns = schema.contains("whitedns")
        || schema.contains("masterdns")
        || server.get("encryption_key").is_some();
    next.e2e_engine = match engine_hint.as_str() {
        "masterdns" | "master_dns" => DnsE2eEngine::MasterDns,
        "dnstt" | "dnstt_compat" | "noizdns" => DnsE2eEngine::DnsttCompat,
        "vaydns" => DnsE2eEngine::Vaydns,
        _ if is_whitedns => DnsE2eEngine::MasterDns,
        _ if !next.e2e_pubkey.is_empty() => DnsE2eEngine::Vaydns,
        _ => DnsE2eEngine::Custom,
    };

    let mut resolvers = Vec::new();
    let res_arr = profile
        .get("resolvers")
        .or_else(|| val.get("resolvers"))
        .and_then(Value::as_array);
    if let Some(arr) = res_arr {
        for item in arr {
            if let Some(s) = item.as_str() {
                if let Some(ip) = extract_resolver_ip(s) {
                    resolvers.push(ip);
                }
            } else if let Some(ip) = item.get("ip").and_then(Value::as_str) {
                if let Some(clean) = extract_resolver_ip(ip) {
                    resolvers.push(clean);
                }
            }
        }
    }
    let count = resolvers.len();
    if count > 0 {
        next.custom_targets = resolvers.join("\n");
    }

    Ok(DnsImportSummary {
        settings: next,
        detected_format: if is_whitedns {
            "whitedns_json".to_string()
        } else {
            "dns_json".to_string()
        },
        resolvers_imported: count,
    })
}

fn import_uri_config(raw: &str, current: &DnsSettings) -> CoreResult<DnsImportSummary> {
    let after = raw
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| CoreError::InvalidUri("missing ://".to_string()))?;
    let without_frag = after.split('#').next().unwrap_or(after);
    if !without_frag.contains('?') {
        if let Some(decoded) = decode_b64_text(without_frag) {
            if decoded.trim_start().starts_with('{') {
                return import_json_config(&decoded, current);
            }
        }
    }
    let (authority, query) = match without_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (without_frag, ""),
    };

    let mut next = current.clone();
    next.e2e_enabled = true;
    next.e2e_custom_bin.clear();
    next.e2e_custom_args.clear();
    next.e2e_raw_config = raw.to_string();
    let mut resolvers = Vec::new();

    let (host_part, path_part) = match authority.trim().split_once('/') {
        Some((h, p)) => (h.trim(), p.trim()),
        None => (authority.trim(), ""),
    };
    if !host_part.is_empty() && host_part.parse::<std::net::IpAddr>().is_ok() {
        resolvers.push(host_part.to_string());
    } else if !host_part.is_empty() && host_part.contains('.') && !host_part.contains('=') {
        next.tunnel_domain = host_part.to_string();
    }

    for seg in path_part
        .split('/')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        match seg.as_str() {
            "vaydns" => next.e2e_engine = DnsE2eEngine::Vaydns,
            "dnstt" | "dnst" | "noizdns" => next.e2e_engine = DnsE2eEngine::DnsttCompat,
            "masterdns" => next.e2e_engine = DnsE2eEngine::MasterDns,
            "slipstream" | "soar" => next.e2e_engine = DnsE2eEngine::Custom,
            "socks" | "socks5" => next.e2e_local_proto = DnsLocalProto::Socks5,
            "ssh" => next.e2e_local_proto = DnsLocalProto::SshBanner,
            "http" | "http_proxy" => next.e2e_local_proto = DnsLocalProto::HttpProxy,
            _ => {}
        }
    }

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v.trim());
        match k.trim().to_ascii_lowercase().as_str() {
            "domain" | "zone" | "host" => next.tunnel_domain = val,
            "pubkey" | "key" | "pk" => next.e2e_pubkey = val,
            "user" | "username" => next.e2e_socks_user = val,
            "pass" | "password" => next.e2e_socks_pass = val,
            "dnstt-compat" | "dnstt_compat" => {
                if val.eq_ignore_ascii_case("true") || val == "1" {
                    next.e2e_engine = DnsE2eEngine::DnsttCompat;
                }
            }
            "resolver" | "dns" | "ip" => {
                for item in val.split(',').filter_map(extract_resolver_ip) {
                    resolvers.push(item);
                }
            }
            "mode" | "engine" | "type" => {
                next.e2e_engine = match val.to_ascii_lowercase().as_str() {
                    "dnstt" | "dnst" | "noizdns" => DnsE2eEngine::DnsttCompat,
                    "masterdns" => DnsE2eEngine::MasterDns,
                    "slipstream" | "soar" => DnsE2eEngine::Custom,
                    _ => DnsE2eEngine::Vaydns,
                };
            }
            "transport" => {
                if val.eq_ignore_ascii_case("doh") {
                    next.transport = DnsTransport::Doh;
                } else if val.eq_ignore_ascii_case("dot") {
                    next.transport = DnsTransport::Dot;
                } else if val.eq_ignore_ascii_case("tcp") {
                    next.transport = DnsTransport::Tcp;
                }
            }
            _ => {}
        }
    }

    if next.e2e_engine == DnsE2eEngine::Off {
        next.e2e_engine = DnsE2eEngine::DnsttCompat;
    }
    let count = resolvers.len();
    if count > 0 {
        next.custom_targets = resolvers.join("\n");
    }

    Ok(DnsImportSummary {
        settings: next,
        detected_format: "dns_uri".to_string(),
        resolvers_imported: count,
    })
}

fn import_cli_command(raw: &str, current: &DnsSettings) -> CoreResult<DnsImportSummary> {
    let tokens: Vec<String> = raw
        .split_whitespace()
        .map(|s| s.trim_matches(&['"', '\''][..]).to_string())
        .collect();
    if tokens.is_empty() {
        return Err(CoreError::InvalidConfig("empty CLI command".to_string()));
    }

    let mut next = current.clone();
    next.e2e_enabled = true;
    next.e2e_raw_config = raw.to_string();
    let lower = raw.to_ascii_lowercase();
    next.e2e_engine = if lower.contains("-dnstt-compat") || lower.contains("dnstt-client") {
        DnsE2eEngine::DnsttCompat
    } else if lower.contains("vaydns") {
        DnsE2eEngine::Vaydns
    } else if lower.contains("masterdns") {
        DnsE2eEngine::MasterDns
    } else {
        DnsE2eEngine::Custom
    };

    let mut idx = 0;
    let mut positional = Vec::new();
    while idx < tokens.len() {
        let tok = &tokens[idx];
        match tok.as_str() {
            "-udp" | "-tcp" | "-dot" | "-doh" | "--resolver" | "-r" => {
                if tok == "-tcp" {
                    next.transport = DnsTransport::Tcp;
                } else if tok == "-dot" {
                    next.transport = DnsTransport::Dot;
                } else if tok == "-doh" {
                    next.transport = DnsTransport::Doh;
                }
                if let Some(ep) = tokens.get(idx + 1) {
                    let ip_part = ep.split(':').next().unwrap_or(ep);
                    if ip_part.parse::<std::net::IpAddr>().is_ok() {
                        next.custom_targets = ip_part.to_string();
                    }
                    idx += 2;
                    continue;
                }
            }
            "-pubkey" | "--pubkey" => {
                if let Some(pk) = tokens.get(idx + 1) {
                    next.e2e_pubkey = pk.clone();
                    idx += 2;
                    continue;
                }
            }
            "-domain" | "--domain" | "-d" => {
                if let Some(d) = tokens.get(idx + 1) {
                    next.tunnel_domain = d.clone();
                    idx += 2;
                    continue;
                }
            }
            "-dnstt-compat" => {}
            other if !other.starts_with('-') && idx > 0 => {
                positional.push(other.to_string());
            }
            _ => {}
        }
        idx += 1;
    }

    if next.tunnel_domain.is_empty() {
        if let Some(domain_tok) = positional
            .iter()
            .find(|p| p.contains('.') && !p.contains(':') && p.parse::<std::net::IpAddr>().is_err())
        {
            next.tunnel_domain = domain_tok.clone();
        }
    }

    if next.e2e_engine == DnsE2eEngine::Custom
        && !tokens[0].contains("://")
        && (tokens[0].ends_with(".exe") || tokens[0].contains('/'))
    {
        next.e2e_custom_bin = tokens[0].clone();
    }

    let count = usize::from(!next.custom_targets.is_empty());
    Ok(DnsImportSummary {
        settings: next,
        detected_format: "cli_command".to_string(),
        resolvers_imported: count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_masterdns_toml_with_auth_and_resolvers() -> CoreResult<()> {
        let toml = r#"
DOMAIN = "t.example.org"
ENCRYPTION_KEY = "my-secret-key"
ENCRYPTION_METHOD = "aes-gcm"
SOCKS5_USER = "alice"
SOCKS5_PASS = "pass123"
RESOLVERS = [
  "1.1.1.1:53",
  "178.22.122.100:53",
]
"#;
        let res = import_dns_config(toml, &DnsSettings::default())?;
        assert_eq!(res.detected_format, "masterdns_toml");
        assert_eq!(res.settings.e2e_engine, DnsE2eEngine::MasterDns);
        assert_eq!(res.settings.tunnel_domain, "t.example.org");
        assert_eq!(res.settings.e2e_pubkey, "my-secret-key");
        assert_eq!(res.settings.e2e_encrypt_method, "aes-gcm");
        assert_eq!(res.settings.e2e_socks_user, "alice");
        assert_eq!(res.settings.e2e_socks_pass, "pass123");
        assert_eq!(res.resolvers_imported, 2);
        Ok(())
    }

    #[test]
    fn imports_vaydns_cli_and_slipnet_uri() -> CoreResult<()> {
        let cli = "vaydns-client -udp 8.8.8.8:53 -dnstt-compat -pubkey deadbeef1234 t.example.com 127.0.0.1:7000";
        let res = import_dns_config(cli, &DnsSettings::default())?;
        assert_eq!(res.detected_format, "cli_command");
        assert_eq!(res.settings.e2e_engine, DnsE2eEngine::DnsttCompat);
        assert_eq!(res.settings.tunnel_domain, "t.example.com");
        assert_eq!(res.settings.e2e_pubkey, "deadbeef1234");

        let uri =
            "slipnet://?domain=z.example.net&pubkey=abcd&mode=noizdns&resolver=1.1.1.1,9.9.9.9";
        let u = import_dns_config(uri, &DnsSettings::default())?;
        assert_eq!(u.detected_format, "dns_uri");
        assert_eq!(u.settings.e2e_engine, DnsE2eEngine::DnsttCompat);
        assert_eq!(u.resolvers_imported, 2);
        Ok(())
    }

    #[test]
    fn imports_masterdns_whitedns_profile_uri() -> CoreResult<()> {
        let uri = "masterdns://eyJzY2hlbWEiOiJ3aGl0ZWRucy5wcm9maWxlIiwidmVyc2lvbiI6MSwicHJvZmlsZSI6eyJuYW1lIjoiVGVzdCIsInNlcnZlciI6eyJkb21haW4iOiIzbW1qcm5rNzJ1cHIubS5vcGVuYWNjZXNzbm9kZS5jb20iLCJlbmNyeXB0aW9uX2tleSI6IjVlZjY2ZjFiMWQwMmIwMWE4ZGU5ZDQwMjBlNmRlZjQyIiwiZW5jcnlwdGlvbl9tZXRob2QiOjF9LCJyZXNvbHZlcnMiOlsiOC44LjguODo1MyIsIjEuMS4xLjE6NTMiXX19";
        let res = import_dns_config(uri, &DnsSettings::default())?;
        assert_eq!(res.detected_format, "masterdns_uri");
        assert_eq!(res.settings.e2e_engine, DnsE2eEngine::MasterDns);
        assert_eq!(
            res.settings.tunnel_domain,
            "3mmjrnk72upr.m.openaccessnode.com"
        );
        assert_eq!(res.settings.e2e_pubkey, "5ef66f1b1d02b01a8de9d4020e6def42");
        assert_eq!(res.settings.e2e_encrypt_method, "xor");
        assert_eq!(res.resolvers_imported, 2);
        assert!(res.settings.custom_targets.contains("8.8.8.8"));
        assert!(!res.settings.custom_targets.contains(":53"));
        Ok(())
    }

    #[test]
    fn imports_dnst_vaydns_socks_uri_with_percent_encoded_user() -> CoreResult<()> {
        let uri = "dnst://v.openaccessnode.com/vaydns/socks?pubkey=6d18ed4a&dnstt-compat=true&user=tg-167%40e878&password=pass123#Test";
        let res = import_dns_config(uri, &DnsSettings::default())?;
        assert_eq!(res.detected_format, "dns_uri");
        assert_eq!(res.settings.e2e_engine, DnsE2eEngine::DnsttCompat);
        assert_eq!(res.settings.e2e_local_proto, DnsLocalProto::Socks5);
        assert_eq!(res.settings.tunnel_domain, "v.openaccessnode.com");
        assert_eq!(res.settings.e2e_pubkey, "6d18ed4a");
        assert_eq!(res.settings.e2e_socks_user, "tg-167@e878");
        assert_eq!(res.settings.e2e_socks_pass, "pass123");
        assert!(res.settings.e2e_custom_bin.is_empty());
        Ok(())
    }
}
