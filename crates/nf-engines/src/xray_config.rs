use std::net::IpAddr;

use nf_config::{ProxyEndpoint, ProxyProtocol};
use nf_core::{CoreError, CoreResult, ProbeContext};
use serde_json::{json, Map, Value};

/// Single candidate slot mapped inside a pooled Xray-core JSON config.
#[derive(Debug, Clone)]
pub struct PoolSlot {
    pub index: usize,
    pub local_port: u16,
    pub ip: IpAddr,
    pub remote_port: u16,
}

/// Builds a single Xray-core config packing N local SOCKS5 inbounds routed 1:1 to N outbounds.
///
/// Preserves `patterniha/Xray-core` extensions (`finalmask`, `cipherSuites`, versioned `fp`,
/// and `dialMode`) across VLESS, VMess, and Trojan profiles.
pub fn build_pooled_config(
    template: &ProxyEndpoint,
    slots: &[PoolSlot],
    ctx: &ProbeContext,
) -> CoreResult<Value> {
    if slots.is_empty() {
        return Err(CoreError::Engine(
            "cannot build empty Xray pool config".to_string(),
        ));
    }

    let mut inbounds = Vec::with_capacity(slots.len());
    let mut outbounds = Vec::with_capacity(slots.len());
    let mut rules = Vec::with_capacity(slots.len());

    for slot in slots {
        let inbound_tag = format!("in-{}", slot.index);
        let outbound_tag = format!("out-{}", slot.index);
        let endpoint = template.with_endpoint(slot.ip, slot.remote_port);

        inbounds.push(json!({
            "tag": inbound_tag,
            "listen": "127.0.0.1",
            "port": slot.local_port,
            "protocol": "socks",
            "settings": { "udp": false }
        }));

        outbounds.push(build_outbound(&endpoint, &outbound_tag, ctx)?);

        rules.push(json!({
            "type": "field",
            "inboundTag": [inbound_tag],
            "outboundTag": outbound_tag
        }));
    }

    Ok(json!({
        "log": { "loglevel": "none" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules
        }
    }))
}

/// Extracts a single outbound object from either a raw outbound JSON or a full Xray config JSON.
pub fn extract_raw_outbound(input: &Value) -> CoreResult<Value> {
    if let Some(arr) = input.get("outbounds").and_then(Value::as_array) {
        let proxy = arr.iter().find(|item| {
            let proto = item
                .get("protocol")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            item.is_object()
                && !matches!(
                    proto.as_deref(),
                    Some("freedom" | "blackhole" | "dns" | "loopback")
                )
        });
        if let Some(found) = proxy.or_else(|| arr.iter().find(|item| item.is_object())) {
            return Ok(found.clone());
        }
    }
    if input.is_object() {
        return Ok(input.clone());
    }
    Err(CoreError::InvalidConfig(
        "raw outbound JSON must be an object or contain outbounds[0]".to_string(),
    ))
}

/// Builds a single pooled Xray-core config directly from a user-supplied raw outbound JSON.
///
/// Only `tag`, destination `address`, and `port` are patched per slot; every other field
/// (`decoy`, `finalmask`, `sockopt`, `xmux`, `mux`, future options) passes through verbatim.
pub fn build_pooled_config_from_raw(raw_input: &Value, slots: &[PoolSlot]) -> CoreResult<Value> {
    if slots.is_empty() {
        return Err(CoreError::Engine(
            "cannot build empty Xray pool config".to_string(),
        ));
    }
    let template = extract_raw_outbound(raw_input)?;
    let mut inbounds = Vec::with_capacity(slots.len());
    let mut outbounds = Vec::with_capacity(slots.len());
    let mut rules = Vec::with_capacity(slots.len());

    for slot in slots {
        let inbound_tag = format!("in-{}", slot.index);
        let outbound_tag = format!("out-{}", slot.index);
        let mut outbound = template.clone();
        patch_outbound_destination(&mut outbound, &outbound_tag, slot.ip, slot.remote_port)?;

        inbounds.push(json!({
            "tag": inbound_tag,
            "listen": "127.0.0.1",
            "port": slot.local_port,
            "protocol": "socks",
            "settings": { "udp": false }
        }));
        outbounds.push(outbound);
        rules.push(json!({
            "type": "field",
            "inboundTag": [inbound_tag],
            "outboundTag": outbound_tag
        }));
    }

    Ok(json!({
        "log": { "loglevel": "none" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules
        }
    }))
}

fn promote_domain_if_missing(outbound: &mut Map<String, Value>, domain: &str) {
    let Some(stream) = outbound
        .get_mut("streamSettings")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let set_if_empty = |obj: &mut Map<String, Value>, key: &str| {
        let empty = obj
            .get(key)
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty());
        if empty {
            obj.insert(key.to_string(), Value::String(domain.to_string()));
        }
    };
    for sec_key in ["tlsSettings", "realitySettings"] {
        if let Some(sec) = stream.get_mut(sec_key).and_then(Value::as_object_mut) {
            set_if_empty(sec, "serverName");
        }
    }
    if let Some(ws) = stream.get_mut("wsSettings").and_then(Value::as_object_mut) {
        let headers = ws
            .entry("headers".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(h) = headers.as_object_mut() {
            set_if_empty(h, "Host");
        }
    }
    for net_key in ["httpupgradeSettings", "xhttpSettings"] {
        if let Some(net) = stream.get_mut(net_key).and_then(Value::as_object_mut) {
            set_if_empty(net, "host");
        }
    }
}

fn take_domain(target: &Map<String, Value>, key: &str) -> Option<String> {
    let raw = target.get(key).and_then(Value::as_str)?.trim();
    (!raw.is_empty() && raw.parse::<IpAddr>().is_err()).then(|| raw.to_string())
}

fn patch_outbound_destination(
    outbound: &mut Value,
    tag: &str,
    ip: IpAddr,
    port: u16,
) -> CoreResult<()> {
    let obj = outbound
        .as_object_mut()
        .ok_or_else(|| CoreError::InvalidConfig("outbound must be a JSON object".to_string()))?;
    obj.insert("tag".to_string(), Value::String(tag.to_string()));

    let addr_val = Value::String(ip.to_string());
    let port_val = Value::from(port);
    let settings = obj
        .get_mut("settings")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| CoreError::InvalidConfig("raw outbound missing 'settings'".to_string()))?;

    let replaced_domain = if let Some(first) = settings
        .get_mut("vnext")
        .and_then(Value::as_array_mut)
        .and_then(|arr| arr.first_mut())
        .and_then(Value::as_object_mut)
    {
        let prev = take_domain(first, "address");
        first.insert("address".to_string(), addr_val);
        first.insert("port".to_string(), port_val);
        prev
    } else if let Some(first) = settings
        .get_mut("servers")
        .and_then(Value::as_array_mut)
        .and_then(|arr| arr.first_mut())
        .and_then(Value::as_object_mut)
    {
        let prev = take_domain(first, "address");
        first.insert("address".to_string(), addr_val);
        first.insert("port".to_string(), port_val);
        prev
    } else if settings.contains_key("address") {
        let prev = take_domain(settings, "address");
        settings.insert("address".to_string(), addr_val);
        settings.insert("port".to_string(), port_val);
        prev
    } else if let Some(first) = settings
        .get_mut("peers")
        .and_then(Value::as_array_mut)
        .and_then(|arr| arr.first_mut())
        .and_then(Value::as_object_mut)
    {
        let endpoint = match ip {
            IpAddr::V4(v4) => format!("{v4}:{port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        };
        first.insert("endpoint".to_string(), Value::String(endpoint));
        None
    } else {
        return Err(CoreError::InvalidConfig(
            "could not locate destination address inside raw outbound settings (expected vnext[0], servers[0], peers[0].endpoint, or address)".to_string(),
        ));
    };

    if let Some(domain) = replaced_domain {
        promote_domain_if_missing(obj, &domain);
    }
    Ok(())
}

/// Converts a parsed [`ProxyEndpoint`] into a standalone Xray outbound JSON object.
pub fn build_outbound(ep: &ProxyEndpoint, tag: &str, ctx: &ProbeContext) -> CoreResult<Value> {
    let (protocol, settings) = match ep.protocol {
        ProxyProtocol::Vless => ("vless", build_vless_settings(ep)),
        ProxyProtocol::Vmess => ("vmess", build_vmess_settings(ep)),
        ProxyProtocol::Trojan => ("trojan", build_trojan_settings(ep)),
    };

    Ok(json!({
        "tag": tag,
        "protocol": protocol,
        "settings": settings,
        "streamSettings": build_stream_settings(ep, ctx)?
    }))
}

// Xray-core v26.x uses simplified flat outbound settings (address/port/id|password).
fn build_vless_settings(ep: &ProxyEndpoint) -> Value {
    let mut settings = Map::new();
    settings.insert("address".to_string(), Value::String(ep.address.clone()));
    settings.insert("port".to_string(), Value::from(ep.port));
    settings.insert("id".to_string(), Value::String(ep.id.clone()));
    let enc = ep
        .extra_params
        .get("encryption")
        .map(String::as_str)
        .unwrap_or("none");
    settings.insert("encryption".to_string(), Value::String(enc.to_string()));
    if let Some(flow) = ep.extra_params.get("flow").filter(|f| !f.is_empty()) {
        settings.insert("flow".to_string(), Value::String(flow.clone()));
    }
    Value::Object(settings)
}

fn build_vmess_settings(ep: &ProxyEndpoint) -> Value {
    let security = ep
        .extra_json
        .get("scy")
        .and_then(Value::as_str)
        .unwrap_or("auto");

    // `alterId` was removed in Xray-core v26 (AEAD-only VMess).
    json!({
        "address": ep.address,
        "port": ep.port,
        "id": ep.id,
        "security": security
    })
}

fn build_trojan_settings(ep: &ProxyEndpoint) -> Value {
    json!({
        "address": ep.address,
        "port": ep.port,
        "password": ep.id
    })
}

fn build_stream_settings(ep: &ProxyEndpoint, ctx: &ProbeContext) -> CoreResult<Value> {
    let network = ep.network.as_deref().unwrap_or("tcp").to_ascii_lowercase();
    let security = ep
        .security
        .as_deref()
        .unwrap_or("none")
        .to_ascii_lowercase();

    let mut stream = Map::new();
    stream.insert("network".to_string(), Value::String(network.clone()));
    stream.insert("security".to_string(), Value::String(security.clone()));

    if security == "tls" {
        stream.insert("tlsSettings".to_string(), build_tls_settings(ep, ctx));
    } else if security == "reality" {
        stream.insert(
            "realitySettings".to_string(),
            build_reality_settings(ep, ctx),
        );
    }

    match network.as_str() {
        "ws" => {
            let mut ws = Map::new();
            if let Some(ref path) = ep.path {
                ws.insert("path".to_string(), Value::String(path.clone()));
            }
            let mut headers = Map::new();
            if let Some(raw_headers) = ep.extra_params.get("headers") {
                let mut parts = raw_headers.split('|');
                while let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    let key = k.trim();
                    if !key.is_empty() {
                        headers.insert(key.to_string(), Value::String(v.trim().to_string()));
                    }
                }
            }
            if let Some(ref host) = ep.host {
                headers.insert("Host".to_string(), Value::String(host.clone()));
            }
            if !headers.is_empty() {
                ws.insert("headers".to_string(), Value::Object(headers));
            }
            stream.insert("wsSettings".to_string(), Value::Object(ws));
        }
        "httpupgrade" => {
            let mut hu = Map::new();
            if let Some(ref path) = ep.path {
                hu.insert("path".to_string(), Value::String(path.clone()));
            }
            if let Some(ref host) = ep.host {
                hu.insert("host".to_string(), Value::String(host.clone()));
            }
            stream.insert("httpupgradeSettings".to_string(), Value::Object(hu));
        }
        "grpc" => {
            let mut grpc = Map::new();
            if let Some(service) = ep.extra_params.get("serviceName").or(ep.path.as_ref()) {
                grpc.insert("serviceName".to_string(), Value::String(service.clone()));
            }
            if let Some(authority) = ep.extra_params.get("authority") {
                grpc.insert("authority".to_string(), Value::String(authority.clone()));
            }
            if let Some(mode) = ep.extra_params.get("mode") {
                grpc.insert("multiMode".to_string(), Value::Bool(mode == "multi"));
            }
            stream.insert("grpcSettings".to_string(), Value::Object(grpc));
        }
        "xhttp" | "splithttp" => {
            let mut xh = Map::new();
            if let Some(ref path) = ep.path {
                xh.insert("path".to_string(), Value::String(path.clone()));
            }
            if let Some(ref host) = ep.host {
                xh.insert("host".to_string(), Value::String(host.clone()));
            }
            if let Some(mode) = ep.extra_params.get("mode") {
                xh.insert("mode".to_string(), Value::String(mode.clone()));
            }
            stream.insert("xhttpSettings".to_string(), Value::Object(xh));
        }
        _ => {}
    }

    // Preserve `patterniha/Xray-core` finalmask (raw JSON object or shorthand mask type like `merge`/`oob`).
    let finalmask_raw = ep
        .finalmask
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ctx.options.get("finalmask").map(String::as_str));
    if let Some(raw) = finalmask_raw.map(str::trim).filter(|s| !s.is_empty()) {
        stream.insert("finalmask".to_string(), parse_finalmask_value(raw)?);
    }

    if let Some(dial_mode) = ep.extra_params.get("dialMode").filter(|v| !v.is_empty()) {
        stream.insert("sockopt".to_string(), json!({ "dialMode": dial_mode }));
    }

    Ok(Value::Object(stream))
}

fn build_tls_settings(ep: &ProxyEndpoint, ctx: &ProbeContext) -> Value {
    let mut tls = Map::new();
    let sni = ep
        .sni
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(ctx.sni.as_deref());
    if let Some(name) = sni.filter(|s| !s.trim().is_empty()) {
        tls.insert("serverName".to_string(), Value::String(name.to_string()));
    }

    let fp = ep
        .fingerprint
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ctx.options.get("tls_fingerprint").map(String::as_str));
    if let Some(name) = fp.filter(|s| !s.trim().is_empty()) {
        tls.insert("fingerprint".to_string(), Value::String(name.to_string()));
    }

    let alpn_raw = ep
        .alpn
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ctx.options.get("alpn").map(String::as_str));
    if let Some(raw) = alpn_raw {
        let items: Vec<Value> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Value::String(s.to_string()))
            .collect();
        if !items.is_empty() {
            tls.insert("alpn".to_string(), Value::Array(items));
        }
    }

    let cs = ep
        .cipher_suites
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ctx.options.get("cipher_suites").map(String::as_str));
    if let Some(suites) = cs.filter(|s| !s.trim().is_empty()) {
        tls.insert(
            "cipherSuites".to_string(),
            Value::String(suites.to_string()),
        );
    }

    let allow_insecure = ctx
        .options
        .get("allow_insecure")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if allow_insecure {
        tls.insert("allowInsecure".to_string(), Value::Bool(true));
    }

    Value::Object(tls)
}

fn build_reality_settings(ep: &ProxyEndpoint, ctx: &ProbeContext) -> Value {
    let mut r = Map::new();
    let sni = ep
        .sni
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(ctx.sni.as_deref());
    if let Some(name) = sni.filter(|s| !s.trim().is_empty()) {
        r.insert("serverName".to_string(), Value::String(name.to_string()));
    }
    if let Some(ref fp) = ep.fingerprint {
        r.insert("fingerprint".to_string(), Value::String(fp.clone()));
    }
    for (uri_key, json_key) in [("pbk", "publicKey"), ("sid", "shortId"), ("spx", "spiderX")] {
        if let Some(val) = ep.extra_params.get(uri_key) {
            r.insert(json_key.to_string(), Value::String(val.clone()));
        }
    }
    Value::Object(r)
}

fn parse_finalmask_value(raw: &str) -> CoreResult<Value> {
    if raw.starts_with('{') {
        serde_json::from_str::<Value>(raw)
            .map_err(|e| CoreError::InvalidConfig(format!("invalid finalmask JSON: {e}")))
    } else {
        Ok(json!({ "tcp": [{ "type": raw }] }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn builds_pooled_vless_config_with_patterniha_extensions() -> CoreResult<()> {
        let uri = "vless://00000000-0000-0000-0000-000000000001@cdn.example.com:443?type=ws&security=tls&path=%2Fws&fp=hellochrome_120&cipherSuites=TLS_AES_128_GCM_SHA256&finalmask=merge&dialMode=oob.0#N";
        let ep = ProxyEndpoint::parse(uri)?;
        let slots = vec![
            PoolSlot {
                index: 0,
                local_port: 20001,
                ip: IpAddr::V4(Ipv4Addr::new(104, 16, 1, 1)),
                remote_port: 443,
            },
            PoolSlot {
                index: 1,
                local_port: 20002,
                ip: IpAddr::V4(Ipv4Addr::new(104, 16, 2, 2)),
                remote_port: 2053,
            },
        ];

        let cfg = build_pooled_config(&ep, &slots, &ProbeContext::default())?;
        assert_eq!(cfg["inbounds"].as_array().map(Vec::len), Some(2));
        assert_eq!(cfg["outbounds"].as_array().map(Vec::len), Some(2));
        let stream = &cfg["outbounds"][0]["streamSettings"];
        assert_eq!(stream["tlsSettings"]["serverName"], "cdn.example.com");
        assert_eq!(stream["tlsSettings"]["fingerprint"], "hellochrome_120");
        assert_eq!(
            stream["tlsSettings"]["cipherSuites"],
            "TLS_AES_128_GCM_SHA256"
        );
        assert_eq!(stream["finalmask"]["tcp"][0]["type"], "merge");
        assert_eq!(stream["sockopt"]["dialMode"], "oob.0");
        Ok(())
    }

    #[test]
    fn raw_outbound_preserves_decoy_and_nested_finalmask() -> CoreResult<()> {
        let raw = json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "cdn.example.com",
                    "port": 443,
                    "users": [{ "id": "00000000-0000-0000-0000-000000000001", "encryption": "none" }]
                }]
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "finalmask": { "tcp": [{ "type": "merge", "settings": { "decoy": "example.org" } }] },
                "customFutureField": { "enabled": true }
            }
        });
        let slots = [PoolSlot {
            index: 0,
            local_port: 25000,
            ip: IpAddr::V4(Ipv4Addr::new(104, 16, 33, 3)),
            remote_port: 2053,
        }];
        let cfg = build_pooled_config_from_raw(&raw, &slots)?;
        let out = &cfg["outbounds"][0];
        assert_eq!(out["settings"]["vnext"][0]["address"], "104.16.33.3");
        assert_eq!(out["settings"]["vnext"][0]["port"], 2053);
        assert_eq!(
            out["streamSettings"]["finalmask"]["tcp"][0]["settings"]["decoy"],
            "example.org"
        );
        assert_eq!(out["streamSettings"]["customFutureField"]["enabled"], true);
        Ok(())
    }

    #[test]
    fn builds_flat_trojan_v26_settings_and_pipe_headers() -> CoreResult<()> {
        let uri = "trojan://secret+key=@104.25.117.219:2053?security=tls&sni=sni.example.org&type=ws&host=host.example.org&path=%2Fws&headers=Cache-Control%7Cno-cache%7CPragma%7Cno-cache#T";
        let ep = ProxyEndpoint::parse(uri)?;
        let slots = [PoolSlot {
            index: 0,
            local_port: 26000,
            ip: IpAddr::V4(Ipv4Addr::new(104, 16, 33, 3)),
            remote_port: 2053,
        }];
        let cfg = build_pooled_config(&ep, &slots, &ProbeContext::default())?;
        let out = &cfg["outbounds"][0];
        assert_eq!(out["settings"]["address"], "104.16.33.3");
        assert_eq!(out["settings"]["port"], 2053);
        assert_eq!(out["settings"]["password"], "secret+key=");
        assert!(out["settings"].get("servers").is_none());
        assert_eq!(
            out["streamSettings"]["wsSettings"]["headers"]["Cache-Control"],
            "no-cache"
        );
        assert_eq!(
            out["streamSettings"]["wsSettings"]["headers"]["Host"],
            "host.example.org"
        );
        Ok(())
    }

    #[test]
    fn raw_config_skips_freedom_and_promotes_domain_sni() -> CoreResult<()> {
        let full = json!({
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" },
                {
                    "protocol": "vless",
                    "settings": { "address": "cdn.example.org", "port": 443, "id": "u1" },
                    "streamSettings": { "network": "ws", "security": "tls", "tlsSettings": {}, "wsSettings": {} }
                }
            ]
        });
        let slots = [PoolSlot {
            index: 0,
            local_port: 27000,
            ip: IpAddr::V4(Ipv4Addr::new(104, 16, 1, 5)),
            remote_port: 443,
        }];
        let cfg = build_pooled_config_from_raw(&full, &slots)?;
        let out = &cfg["outbounds"][0];
        assert_eq!(out["protocol"], "vless");
        assert_eq!(out["settings"]["address"], "104.16.1.5");
        assert_eq!(
            out["streamSettings"]["tlsSettings"]["serverName"],
            "cdn.example.org"
        );
        assert_eq!(
            out["streamSettings"]["wsSettings"]["headers"]["Host"],
            "cdn.example.org"
        );
        Ok(())
    }
}
