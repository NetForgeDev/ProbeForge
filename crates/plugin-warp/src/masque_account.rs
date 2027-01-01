//! Pure-Rust two-step Cloudflare WARP MASQUE (`secp256r1`) account enrollment compatible with
//! `Diniboy1123/usque` (`config.json`) and `MetaCubeX/mihomo` (`type: masque`).

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use nf_core::{CoreError, CoreResult};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::SecretKey;
use rand::rngs::OsRng;
use rand::Rng;
use serde_json::{json, Value};

use crate::account::generate_keypair;

const CF_MASQUE_REG_URL: &str = "https://api.cloudflareclient.com/v0a4471/reg";
const CF_CLIENT_VERSION: &str = "a-6.35-4471";

/// RFC 5280 SubjectPublicKeyInfo DER header for uncompressed `prime256v1` (P-256) public key.
const P256_SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Encodes a P-256 keypair into `(sec1_private_der_b64, pkix_public_der_b64)`.
pub fn generate_p256_masque_keypair() -> CoreResult<(String, String)> {
    let secret = SecretKey::random(&mut OsRng);
    let pub_point = secret.public_key().to_encoded_point(false);
    let pub_bytes = pub_point.as_bytes();
    if pub_bytes.len() != 65 {
        return Err(CoreError::Engine(
            "unexpected uncompressed P-256 public key length".to_string(),
        ));
    }
    let priv_bytes = secret.to_bytes();

    // RFC 5915 SEC1 ECPrivateKey DER (`SEQUENCE { version=1, privateKey, [0] prime256v1, [1] pubKey }`).
    let mut sec1 = Vec::with_capacity(121);
    sec1.extend_from_slice(&[0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20]);
    sec1.extend_from_slice(&priv_bytes);
    sec1.extend_from_slice(&[
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ]);
    sec1.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00]);
    sec1.extend_from_slice(pub_bytes);

    let mut spki = Vec::with_capacity(91);
    spki.extend_from_slice(P256_SPKI_PREFIX);
    spki.extend_from_slice(pub_bytes);

    Ok((STANDARD.encode(sec1), STANDARD.encode(spki)))
}

fn strip_pem_to_b64(raw: &str) -> String {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("")
}

/// Runs Cloudflare's two-step MASQUE enrollment and returns a ready-to-use `usque config.json`.
pub async fn register_masque_account(license_key: Option<&str>) -> CoreResult<Value> {
    let (_throwaway_wg_priv, throwaway_wg_pub) = generate_keypair();
    let (masque_priv_b64, masque_pub_b64) = generate_p256_masque_keypair()?;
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

    let client = reqwest::Client::builder()
        .user_agent("okhttp/3.12.1")
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| CoreError::Network(format!("HTTP client init failed: {e}")))?;

    let reg_resp: Value = client
        .post(CF_MASQUE_REG_URL)
        .header("CF-Client-Version", CF_CLIENT_VERSION)
        .json(&json!({
            "key": throwaway_wg_pub,
            "install_id": install_id,
            "fcm_token": format!("{install_id}:APA91bProbeForge"),
            "tos": "2026-01-01T00:00:00.000+00:00",
            "model": "PC",
            "serial_number": install_id,
            "locale": "en_US"
        }))
        .send()
        .await
        .map_err(|e| CoreError::Network(format!("MASQUE step-1 reg failed: {e}")))?
        .error_for_status()
        .map_err(|e| CoreError::Network(format!("MASQUE step-1 rejected: {e}")))?
        .json()
        .await
        .map_err(|e| CoreError::Network(format!("invalid MASQUE step-1 JSON: {e}")))?;

    let id = reg_resp
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::Network("MASQUE step-1 missing device id".to_string()))?
        .to_string();
    let token = reg_resp
        .get("token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::Network("MASQUE step-1 missing access token".to_string()))?
        .to_string();

    if let Some(key) = license_key.map(str::trim).filter(|k| !k.is_empty()) {
        client
            .put(format!("{CF_MASQUE_REG_URL}/{id}/account"))
            .header("Authorization", format!("Bearer {token}"))
            .header("CF-Client-Version", CF_CLIENT_VERSION)
            .json(&json!({ "license": key }))
            .send()
            .await
            .map_err(|e| CoreError::Network(format!("MASQUE license request failed: {e}")))?
            .error_for_status()
            .map_err(|e| CoreError::Network(format!("MASQUE license rejected: {e}")))?;
    }

    let enroll_resp: Value = client
        .patch(format!("{CF_MASQUE_REG_URL}/{id}"))
        .header("Authorization", format!("Bearer {token}"))
        .header("CF-Client-Version", CF_CLIENT_VERSION)
        .json(&json!({
            "key": masque_pub_b64,
            "key_type": "secp256r1",
            "tunnel_type": "masque"
        }))
        .send()
        .await
        .map_err(|e| CoreError::Network(format!("MASQUE step-2 enroll failed: {e}")))?
        .error_for_status()
        .map_err(|e| CoreError::Network(format!("MASQUE step-2 rejected: {e}")))?
        .json()
        .await
        .map_err(|e| CoreError::Network(format!("invalid MASQUE step-2 JSON: {e}")))?;

    let cfg = enroll_resp.get("config");
    let peer = cfg
        .and_then(|c| c.get("peers"))
        .and_then(Value::as_array)
        .and_then(|a| a.first());
    let ep = peer.and_then(|p| p.get("endpoint"));
    let addrs = cfg
        .and_then(|c| c.get("interface"))
        .and_then(|i| i.get("addresses"));

    let raw_pub = peer
        .and_then(|p| p.get("public_key"))
        .and_then(Value::as_str)
        .unwrap_or_default();

    let clean_ip = |val: Option<&str>, fallback: &str| -> String {
        val.map(|s| s.split(':').next().unwrap_or(s).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fallback.to_string())
    };

    Ok(json!({
        "private_key": masque_priv_b64,
        "endpoint_v4": clean_ip(ep.and_then(|e| e.get("v4")).and_then(Value::as_str), "162.159.198.1"),
        "endpoint_v6": clean_ip(ep.and_then(|e| e.get("v6")).and_then(Value::as_str), "2606:4700:103::1"),
        "endpoint_h2_v4": "",
        "endpoint_h2_v6": "",
        "endpoint_pub_key": strip_pem_to_b64(raw_pub),
        "id": id,
        "access_token": token,
        "ipv4": addrs.and_then(|a| a.get("v4")).and_then(Value::as_str).unwrap_or("172.16.0.2"),
        "ipv6": addrs.and_then(|a| a.get("v6")).and_then(Value::as_str).unwrap_or("2606:4700:110::2"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_sec1_and_spki_der_lengths() -> CoreResult<()> {
        let (priv_b64, pub_b64) = generate_p256_masque_keypair()?;
        let priv_der = STANDARD
            .decode(priv_b64)
            .map_err(|e| CoreError::Engine(e.to_string()))?;
        let pub_der = STANDARD
            .decode(pub_b64)
            .map_err(|e| CoreError::Engine(e.to_string()))?;
        assert_eq!(priv_der.len(), 121);
        assert_eq!(pub_der.len(), 91);
        assert_eq!(priv_der[0], 0x30);
        assert_eq!(priv_der[1], 0x77);
        assert_eq!(pub_der[0], 0x30);
        assert_eq!(pub_der[1], 0x59);
        Ok(())
    }

    #[test]
    fn strips_pem_headers_cleanly() {
        let pem = "-----BEGIN PUBLIC KEY-----\nABCD\nEFGH\n-----END PUBLIC KEY-----\n";
        assert_eq!(strip_pem_to_b64(pem), "ABCDEFGH");
    }
}
