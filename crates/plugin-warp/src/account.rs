//! Pure-Rust X25519 key generation and Cloudflare WARP account registration.

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use nf_core::{CoreError, CoreResult};
use rand::{rngs::OsRng, Rng, RngCore};
use serde_json::{json, Value};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::models::{WarpAccount, CLOUDFLARE_WARP_SERVER_PUBKEY};

const CF_REG_URL: &str = "https://api.cloudflareclient.com/v0a2158/reg";
const USER_AGENT: &str = "okhttp/3.12.1";

/// Generates a fresh WireGuard/AmneziaWG X25519 `(private_key_b64, public_key_b64)` keypair.
pub fn generate_keypair() -> (String, String) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

/// Derives the base64 public key corresponding to an existing base64 private key.
pub fn derive_public_key(private_key_b64: &str) -> CoreResult<String> {
    let bytes = STANDARD
        .decode(private_key_b64.trim())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid private key base64: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        CoreError::InvalidConfig("private key must be exactly 32 bytes".to_string())
    })?;
    let secret = StaticSecret::from(arr);
    let public = PublicKey::from(&secret);
    Ok(STANDARD.encode(public.as_bytes()))
}

/// Parses `"a,b,c"` or base64 `client_id` into 3 WireGuard `reserved` header bytes.
pub fn parse_reserved_bytes(raw: &str) -> [u8; 3] {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return [0, 0, 0];
    }
    let parts: Vec<u8> = trimmed
        .split(',')
        .filter_map(|p| p.trim().parse::<u8>().ok())
        .collect();
    if parts.len() == 3 {
        return [parts[0], parts[1], parts[2]];
    }
    if let Ok(decoded) = STANDARD.decode(trimmed) {
        if decoded.len() >= 3 {
            return [decoded[0], decoded[1], decoded[2]];
        }
    }
    [0, 0, 0]
}

fn format_reserved(client_id_b64: &str) -> String {
    let bytes = parse_reserved_bytes(client_id_b64);
    format!("{},{},{}", bytes[0], bytes[1], bytes[2])
}

/// Registers a new free Cloudflare WARP account (optionally attaching a WARP+ license key).
pub async fn register_warp_account(license_key: Option<&str>) -> CoreResult<WarpAccount> {
    let (private_key, public_key) = generate_keypair();
    let install_id: String = {
        let mut rng = rand::thread_rng();
        (0..22)
            .map(|_| {
                const CHARS: &[u8] =
                    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
                CHARS[rng.gen_range(0..CHARS.len())] as char
            })
            .collect()
    };

    let payload = json!({
        "key": public_key,
        "install_id": install_id,
        "fcm_token": format!("{install_id}:APA91bProbeForge"),
        "tos": "2026-01-01T00:00:00.000+00:00",
        "model": "PC",
        "serial_number": install_id,
        "locale": "en_US"
    });

    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| CoreError::Network(format!("HTTP client init failed: {e}")))?;

    let mut resp: Value = client
        .post(CF_REG_URL)
        .header("CF-Client-Version", "a-6.11-2223")
        .json(&payload)
        .send()
        .await
        .map_err(|e| CoreError::Network(format!("WARP registration request failed: {e}")))?
        .error_for_status()
        .map_err(|e| CoreError::Network(format!("WARP registration rejected: {e}")))?
        .json()
        .await
        .map_err(|e| CoreError::Network(format!("invalid WARP registration JSON: {e}")))?;

    let device_id = resp
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let token = resp
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    // Optionally upgrade the newly created account with a WARP+ / Zero Trust license key.
    let applied_license = match license_key.map(str::trim).filter(|k| !k.is_empty()) {
        Some(key) if !device_id.is_empty() && !token.is_empty() => {
            let url = format!("{CF_REG_URL}/{device_id}/account");
            let body: Value = client
                .put(&url)
                .header("Authorization", format!("Bearer {token}"))
                .header("CF-Client-Version", "a-6.11-2223")
                .json(&json!({ "license": key }))
                .send()
                .await
                .map_err(|e| CoreError::Network(format!("WARP+ license request failed: {e}")))?
                .error_for_status()
                .map_err(|e| CoreError::Network(format!("WARP+ license rejected: {e}")))?
                .json()
                .await
                .map_err(|e| CoreError::Network(format!("invalid WARP+ license JSON: {e}")))?;
            resp["account"] = body;
            key.to_string()
        }
        _ => String::new(),
    };

    let cfg = resp.get("config");
    let client_id = cfg
        .and_then(|c| c.get("client_id"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let addr = cfg
        .and_then(|c| c.get("interface"))
        .and_then(|i| i.get("addresses"));
    let ipv4_address = addr
        .and_then(|a| a.get("v4"))
        .and_then(Value::as_str)
        .unwrap_or("172.16.0.2")
        .to_string();
    let ipv6_address = addr
        .and_then(|a| a.get("v6"))
        .and_then(Value::as_str)
        .unwrap_or("2606:4700:110:8a36:df92:102a:9602:fa18")
        .to_string();
    let server_public_key = cfg
        .and_then(|c| c.get("peers"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|p| p.get("public_key"))
        .and_then(Value::as_str)
        .unwrap_or(CLOUDFLARE_WARP_SERVER_PUBKEY)
        .to_string();

    Ok(WarpAccount {
        private_key,
        public_key,
        server_public_key,
        ipv4_address,
        ipv6_address,
        reserved: format_reserved(client_id),
        device_id,
        license_key: applied_license,
        dns: "1.1.1.1, 2606:4700:4700::1111".to_string(),
        mtu: 1280,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_derivation_roundtrips() -> CoreResult<()> {
        let (priv_k, pub_k) = generate_keypair();
        assert_eq!(derive_public_key(&priv_k)?, pub_k);
        Ok(())
    }

    #[test]
    fn parses_reserved_csv_and_base64() {
        assert_eq!(parse_reserved_bytes("12, 34, 56"), [12, 34, 56]);
        let b64 = STANDARD.encode([9u8, 8, 7]);
        assert_eq!(parse_reserved_bytes(&b64), [9, 8, 7]);
        assert_eq!(parse_reserved_bytes(""), [0, 0, 0]);
    }
}
