use std::collections::BTreeMap;
use std::net::IpAddr;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use nf_core::{CoreError, CoreResult};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

/// Supported share-link proxy protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    Vless,
    Vmess,
    Trojan,
}

/// Parsed share-link configuration that preserves advanced `patterniha/Xray-core` fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEndpoint {
    pub protocol: ProxyProtocol,
    pub address: String,
    pub port: u16,
    /// UUID for VLESS/VMess, or password for Trojan.
    pub id: String,
    pub remark: Option<String>,
    pub network: Option<String>,
    pub security: Option<String>,
    pub sni: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub alpn: Option<String>,
    pub fingerprint: Option<String>,
    pub cipher_suites: Option<String>,
    pub fragment: Option<String>,
    pub finalmask: Option<String>,
    /// Preserved extra query parameters so unknown/future core fields are never dropped.
    #[serde(default)]
    pub extra_params: BTreeMap<String, String>,
    /// Preserved raw VMess JSON extras (keeps numeric/boolean types intact on export).
    #[serde(default)]
    pub extra_json: BTreeMap<String, Value>,
}

impl ProxyEndpoint {
    /// Parses a `vless://`, `vmess://`, or `trojan://` URI.
    pub fn parse(raw: &str) -> CoreResult<Self> {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("vmess://") {
            return parse_vmess(rest);
        }
        if trimmed.starts_with("vless://") {
            return parse_url_based(trimmed, ProxyProtocol::Vless);
        }
        if trimmed.starts_with("trojan://") {
            return parse_url_based(trimmed, ProxyProtocol::Trojan);
        }
        Err(CoreError::InvalidUri(
            "unsupported scheme; expected vless://, vmess://, or trojan://".to_string(),
        ))
    }

    /// Clones this endpoint pointing to a candidate clean IP and port.
    ///
    /// If `self.address` was a domain name, it is promoted into `sni` (and `host` when empty)
    /// so replacing the destination with a raw IP preserves TLS SNI and CDN routing.
    pub fn with_endpoint(&self, ip: IpAddr, port: u16) -> Self {
        let mut updated = self.clone();
        let was_domain = self.address.parse::<IpAddr>().is_err() && !self.address.is_empty();
        if was_domain {
            if updated.sni.as_deref().is_none_or(str::is_empty) {
                updated.sni = Some(self.address.clone());
            }
            if updated.host.as_deref().is_none_or(str::is_empty) {
                updated.host = Some(self.address.clone());
            }
        }
        updated.address = ip.to_string();
        updated.port = port;
        updated
    }

    /// Serializes this endpoint back to a share URI, preserving all known and extra parameters.
    pub fn to_share_uri(&self) -> CoreResult<String> {
        match self.protocol {
            ProxyProtocol::Vmess => self.to_vmess_uri(),
            ProxyProtocol::Vless => self.to_url_uri("vless"),
            ProxyProtocol::Trojan => self.to_url_uri("trojan"),
        }
    }

    fn to_url_uri(&self, scheme: &str) -> CoreResult<String> {
        let host = if self.address.contains(':') && !self.address.starts_with('[') {
            format!("[{}]", self.address)
        } else {
            self.address.clone()
        };
        let encoded_id = percent_encode_userinfo(&self.id);
        let base = format!("{scheme}://{encoded_id}@{host}:{}", self.port);
        let mut url = Url::parse(&base)
            .map_err(|e| CoreError::InvalidUri(format!("failed to build {scheme} URI: {e}")))?;

        {
            let mut pairs = url.query_pairs_mut();
            push_opt(&mut pairs, "type", &self.network);
            push_opt(&mut pairs, "security", &self.security);
            push_opt(&mut pairs, "sni", &self.sni);
            push_opt(&mut pairs, "host", &self.host);
            push_opt(&mut pairs, "path", &self.path);
            push_opt(&mut pairs, "alpn", &self.alpn);
            push_opt(&mut pairs, "fp", &self.fingerprint);
            push_opt(&mut pairs, "cipherSuites", &self.cipher_suites);
            push_opt(&mut pairs, "fragment", &self.fragment);
            push_opt(&mut pairs, "finalmask", &self.finalmask);
            for (k, v) in &self.extra_params {
                pairs.append_pair(k, v);
            }
        }

        if let Some(ref remark) = self.remark {
            if !remark.is_empty() {
                url.set_fragment(Some(remark));
            }
        }
        Ok(url.to_string())
    }

    fn to_vmess_uri(&self) -> CoreResult<String> {
        let mut obj = Map::new();
        for (k, v) in &self.extra_json {
            obj.insert(k.clone(), v.clone());
        }
        if !obj.contains_key("v") {
            obj.insert("v".to_string(), Value::String("2".to_string()));
        }
        obj.insert("add".to_string(), Value::String(self.address.clone()));
        obj.insert("port".to_string(), Value::String(self.port.to_string()));
        obj.insert("id".to_string(), Value::String(self.id.clone()));

        insert_opt_str(&mut obj, "ps", &self.remark);
        insert_opt_str(&mut obj, "net", &self.network);
        insert_opt_str(&mut obj, "tls", &self.security);
        insert_opt_str(&mut obj, "sni", &self.sni);
        insert_opt_str(&mut obj, "host", &self.host);
        insert_opt_str(&mut obj, "path", &self.path);
        insert_opt_str(&mut obj, "alpn", &self.alpn);
        insert_opt_str(&mut obj, "fp", &self.fingerprint);
        insert_opt_str(&mut obj, "cipherSuites", &self.cipher_suites);
        insert_opt_str(&mut obj, "fragment", &self.fragment);
        insert_opt_str(&mut obj, "finalmask", &self.finalmask);

        for (k, v) in &self.extra_params {
            obj.insert(k.clone(), Value::String(v.clone()));
        }

        let json = serde_json::to_vec(&obj)
            .map_err(|e| CoreError::InvalidUri(format!("failed to serialize vmess JSON: {e}")))?;
        Ok(format!("vmess://{}", STANDARD.encode(json)))
    }
}

fn parse_url_based(raw: &str, protocol: ProxyProtocol) -> CoreResult<ProxyEndpoint> {
    let url = Url::parse(raw).map_err(|e| CoreError::InvalidUri(format!("malformed URI: {e}")))?;

    let id = percent_decode(url.username().trim());
    if id.is_empty() {
        return Err(CoreError::InvalidUri(
            "missing user ID / password before '@'".to_string(),
        ));
    }

    let raw_host = url
        .host_str()
        .ok_or_else(|| CoreError::InvalidUri("missing host".to_string()))?;
    let address = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();

    let port = url
        .port()
        .ok_or_else(|| CoreError::InvalidUri("missing explicit port".to_string()))?;

    let mut endpoint = ProxyEndpoint {
        protocol,
        address,
        port,
        id,
        remark: url.fragment().map(ToOwned::to_owned),
        network: None,
        security: None,
        sni: None,
        host: None,
        path: None,
        alpn: None,
        fingerprint: None,
        cipher_suites: None,
        fragment: None,
        finalmask: None,
        extra_params: BTreeMap::new(),
        extra_json: BTreeMap::new(),
    };

    for (key, value) in url.query_pairs() {
        let k = key.as_ref();
        let v = value.into_owned();
        match k {
            "type" => endpoint.network = Some(v),
            "security" => endpoint.security = Some(v),
            "sni" => endpoint.sni = Some(v),
            "host" => endpoint.host = Some(v),
            "path" => endpoint.path = Some(v),
            "alpn" => endpoint.alpn = Some(v),
            "fp" => endpoint.fingerprint = Some(v),
            "cipherSuites" | "ciphersuites" => endpoint.cipher_suites = Some(v),
            "fragment" => endpoint.fragment = Some(v),
            "finalmask" | "fm" => endpoint.finalmask = Some(v),
            _ => {
                endpoint.extra_params.insert(k.to_string(), v);
            }
        }
    }

    Ok(endpoint)
}

fn parse_vmess(encoded: &str) -> CoreResult<ProxyEndpoint> {
    let payload = encoded.split('#').next().unwrap_or(encoded).trim();
    let decoded = decode_base64_flexible(payload)
        .ok_or_else(|| CoreError::InvalidUri("invalid base64 payload in vmess://".to_string()))?;
    let mut obj: Map<String, Value> = serde_json::from_slice(&decoded)
        .map_err(|e| CoreError::InvalidUri(format!("invalid vmess JSON: {e}")))?;

    let address = take_str(&mut obj, "add")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::InvalidUri("vmess missing 'add' field".to_string()))?;
    let id = take_str(&mut obj, "id")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::InvalidUri("vmess missing 'id' field".to_string()))?;
    let port_raw = obj
        .remove("port")
        .ok_or_else(|| CoreError::InvalidUri("vmess missing 'port' field".to_string()))?;
    let port = parse_port_value(&port_raw)?;

    let mut endpoint = ProxyEndpoint {
        protocol: ProxyProtocol::Vmess,
        address,
        port,
        id,
        remark: take_str(&mut obj, "ps"),
        network: take_str(&mut obj, "net"),
        security: take_str(&mut obj, "tls"),
        sni: take_str(&mut obj, "sni"),
        host: take_str(&mut obj, "host"),
        path: take_str(&mut obj, "path"),
        alpn: take_str(&mut obj, "alpn"),
        fingerprint: take_str(&mut obj, "fp"),
        cipher_suites: take_str(&mut obj, "cipherSuites")
            .or_else(|| take_str(&mut obj, "ciphersuites")),
        fragment: take_str(&mut obj, "fragment"),
        finalmask: take_str(&mut obj, "finalmask"),
        extra_params: BTreeMap::new(),
        extra_json: obj.into_iter().collect(),
    };

    if endpoint.security.as_deref() == Some("") {
        endpoint.security = None;
    }
    Ok(endpoint)
}

/// Percent-encodes RFC 3986 userinfo characters so special passwords round-trip safely.
fn percent_encode_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        let sub_delim = matches!(
            b,
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
        );
        if unreserved || sub_delim {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decodes RFC 3986 `%XX` sequences while leaving literal `+` characters intact.
fn percent_decode(input: &str) -> String {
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

fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    STANDARD
        .decode(input)
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        .ok()
}

fn take_str(obj: &mut Map<String, Value>, key: &str) -> Option<String> {
    match obj.remove(key)? {
        Value::String(s) => Some(s),
        Value::Number(n) => Some(n.to_string()),
        other => {
            obj.insert(key.to_string(), other);
            None
        }
    }
}

fn parse_port_value(value: &Value) -> CoreResult<u16> {
    match value {
        Value::Number(n) => n
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| CoreError::InvalidUri("vmess port out of range".to_string())),
        Value::String(s) => s
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| CoreError::InvalidUri("vmess port is not a valid u16".to_string())),
        _ => Err(CoreError::InvalidUri(
            "vmess port must be a string or integer".to_string(),
        )),
    }
}

fn push_opt(
    pairs: &mut url::form_urlencoded::Serializer<'_, url::UrlQuery<'_>>,
    key: &str,
    value: &Option<String>,
) {
    if let Some(v) = value {
        if !v.is_empty() {
            pairs.append_pair(key, v);
        }
    }
}

fn insert_opt_str(obj: &mut Map<String, Value>, key: &str, value: &Option<String>) {
    if let Some(v) = value {
        if !v.is_empty() {
            obj.insert(key.to_string(), Value::String(v.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vless_roundtrip_preserves_advanced_fields() -> Result<(), Box<dyn std::error::Error>> {
        let raw = "vless://00000000-0000-0000-0000-000000000001@cdn.example.com:443?type=ws&security=tls&sni=cdn.example.com&host=cdn.example.com&path=%2Fws&fp=chrome&cipherSuites=TLS_AES_128_GCM_SHA256&finalmask=merge&encryption=none&customOpt=1#EdgeNode";
        let ep = ProxyEndpoint::parse(raw)?;
        assert_eq!(ep.protocol, ProxyProtocol::Vless);
        assert_eq!(ep.finalmask.as_deref(), Some("merge"));
        assert_eq!(ep.cipher_suites.as_deref(), Some("TLS_AES_128_GCM_SHA256"));
        assert_eq!(
            ep.extra_params.get("customOpt").map(String::as_str),
            Some("1")
        );

        let exported = ep.to_share_uri()?;
        let reparsed = ProxyEndpoint::parse(&exported)?;
        assert_eq!(ep, reparsed);
        Ok(())
    }

    #[test]
    fn vmess_unpadded_and_endpoint_replacement_preserves_domain(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let json = r#"{"v":"2","ps":"Test","add":"example.org","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"net":"ws","tls":"tls","path":"/v","finalmask":"oob"}"#;
        let uri = format!("vmess://{}", STANDARD_NO_PAD.encode(json));
        let ep = ProxyEndpoint::parse(&uri)?;
        let ipv6: IpAddr = "2606:4700::6810:85e5".parse()?;
        let replaced = ep.with_endpoint(ipv6, 2053);

        assert_eq!(replaced.address, "2606:4700::6810:85e5");
        assert_eq!(replaced.port, 2053);
        assert_eq!(replaced.sni.as_deref(), Some("example.org"));
        assert_eq!(replaced.host.as_deref(), Some("example.org"));
        assert_eq!(replaced.finalmask.as_deref(), Some("oob"));
        assert_eq!(replaced.extra_json.get("aid"), Some(&Value::from(0)));
        Ok(())
    }

    #[test]
    fn trojan_ipv6_host_parses_and_serializes() -> Result<(), Box<dyn std::error::Error>> {
        let raw = "trojan://secret-pass@[2606:4700::1]:8443?security=tls&sni=edge.example.net&type=grpc#T6";
        let ep = ProxyEndpoint::parse(raw)?;
        assert_eq!(ep.address, "2606:4700::1");
        assert_eq!(ep.port, 8443);
        let rebuilt = ep.to_share_uri()?;
        assert!(rebuilt.contains("[2606:4700::1]:8443"));
        Ok(())
    }

    #[test]
    fn trojan_special_chars_password_roundtrips() -> Result<(), Box<dyn std::error::Error>> {
        let raw = "trojan://p%40ss%2Fword%3F1%23x@edge.example.com:443?security=tls&sni=edge.example.com#Special";
        let ep = ProxyEndpoint::parse(raw)?;
        assert_eq!(ep.id, "p@ss/word?1#x");
        let rebuilt = ep.to_share_uri()?;
        let reparsed = ProxyEndpoint::parse(&rebuilt)?;
        assert_eq!(ep, reparsed);
        Ok(())
    }

    #[test]
    fn rejects_invalid_scheme_and_missing_port() {
        assert!(ProxyEndpoint::parse("ss://abc@1.1.1.1:443").is_err());
        assert!(ProxyEndpoint::parse("vless://id@example.com").is_err());
    }
}
