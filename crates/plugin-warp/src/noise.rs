//! Pure-Rust WireGuard `Noise_IKpsk2` Handshake Initiation packet builder (RFC / WireGuard spec).
//!
//! Enables real, zero-false-positive cryptographic verification of both stock WireGuard and
//! AmneziaWG (`Jc/Jmin/Jmax/I1-I5`) endpoints directly against Cloudflare WARP without TUN/admin.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use blake2::digest::consts::U16;
use blake2::digest::Mac;
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::{Aead, KeyInit as AeadKeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use nf_core::{CoreError, CoreResult};
use rand::Rng;
use x25519_dalek::{PublicKey, StaticSecret};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const TAI64_EPOCH_OFFSET: u64 = 4_611_686_018_427_387_914; // 2^62 + 10

fn blake2s_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut padded = [0u8; 64];
    if key.len() > 64 {
        let h = blake2s_hash(&[key]);
        padded[..32].copy_from_slice(&h);
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }
    let inner = blake2s_hash(&[&ipad, data]);
    blake2s_hash(&[&opad, &inner])
}

fn kdf1(ck: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let temp = hmac_blake2s(ck, input);
    hmac_blake2s(&temp, &[0x01])
}

fn kdf2(ck: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac_blake2s(ck, input);
    let t1 = hmac_blake2s(&temp, &[0x01]);
    let mut t2_in = [0u8; 33];
    t2_in[..32].copy_from_slice(&t1);
    t2_in[32] = 0x02;
    let t2 = hmac_blake2s(&temp, &t2_in);
    (t1, t2)
}

fn mac16(key: &[u8; 32], input: &[u8]) -> CoreResult<[u8; 16]> {
    let mut mac = <Blake2sMac<U16> as Mac>::new_from_slice(key)
        .map_err(|e| CoreError::Engine(format!("blake2s mac init failed: {e}")))?;
    mac.update(input);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn aead_encrypt(key: &[u8; 32], counter: u64, plaintext: &[u8], aad: &[u8]) -> CoreResult<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::Engine("ChaCha20-Poly1305 encrypt failed".to_string()))
}

fn tai64n_now() -> [u8; 12] {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = TAI64_EPOCH_OFFSET.wrapping_add(dur.as_secs());
    let nanos = dur.subsec_nanos();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

fn decode_key_32(raw_b64: &str, label: &str) -> CoreResult<[u8; 32]> {
    let decoded = STANDARD
        .decode(raw_b64.trim())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid {label} base64: {e}")))?;
    decoded
        .try_into()
        .map_err(|_| CoreError::InvalidConfig(format!("{label} must be exactly 32 bytes")))
}

/// Builds a cryptographically valid 148-byte WireGuard Handshake Initiation packet (`type = 1`).
///
/// Cloudflare WARP responds with a 92-byte Handshake Response (`type = 2`) or 64-byte Cookie Reply
/// (`type = 3`) when and only when the packet bypasses DPI and reaches a real WARP server.
pub fn build_wg_handshake_initiation(
    client_private_b64: &str,
    server_public_b64: &str,
    reserved: [u8; 3],
    sender_index: u32,
) -> CoreResult<[u8; 148]> {
    let static_priv_bytes = decode_key_32(client_private_b64, "client private key")?;
    let responder_pub_bytes = decode_key_32(server_public_b64, "server public key")?;
    let mut eph_bytes = [0u8; 32];
    rand::thread_rng().fill(&mut eph_bytes);
    build_wg_handshake_initiation_raw(
        static_priv_bytes,
        responder_pub_bytes,
        eph_bytes,
        reserved,
        sender_index,
        tai64n_now(),
    )
}

fn build_wg_handshake_initiation_raw(
    static_priv_bytes: [u8; 32],
    responder_pub_bytes: [u8; 32],
    eph_bytes: [u8; 32],
    reserved: [u8; 3],
    sender_index: u32,
    timestamp: [u8; 12],
) -> CoreResult<[u8; 148]> {
    let static_priv = StaticSecret::from(static_priv_bytes);
    let static_pub = PublicKey::from(&static_priv);
    let responder_pub = PublicKey::from(responder_pub_bytes);
    let eph_priv = StaticSecret::from(eph_bytes);
    let eph_pub = PublicKey::from(&eph_priv);

    let mut ck = blake2s_hash(&[CONSTRUCTION]);
    let mut h = blake2s_hash(&[&ck, IDENTIFIER]);
    h = blake2s_hash(&[&h, responder_pub.as_bytes()]);

    let mut msg = [0u8; 148];
    msg[0] = 0x01;
    msg[1..4].copy_from_slice(&reserved);
    msg[4..8].copy_from_slice(&sender_index.to_le_bytes());

    msg[8..40].copy_from_slice(eph_pub.as_bytes());
    ck = kdf1(&ck, eph_pub.as_bytes());
    h = blake2s_hash(&[&h, eph_pub.as_bytes()]);

    let dh_es = eph_priv.diffie_hellman(&responder_pub);
    let (ck2, key1) = kdf2(&ck, dh_es.as_bytes());
    ck = ck2;
    let enc_static = aead_encrypt(&key1, 0, static_pub.as_bytes(), &h)?;
    msg[40..88].copy_from_slice(&enc_static);
    h = blake2s_hash(&[&h, &enc_static]);

    let dh_ss = static_priv.diffie_hellman(&responder_pub);
    let (_ck3, key2) = kdf2(&ck, dh_ss.as_bytes());
    let enc_ts = aead_encrypt(&key2, 0, &timestamp, &h)?;
    msg[88..116].copy_from_slice(&enc_ts);

    let mac1_key = blake2s_hash(&[LABEL_MAC1, &responder_pub_bytes]);
    let m1 = mac16(&mac1_key, &msg[..116])?;
    msg[116..132].copy_from_slice(&m1);
    // mac2 stays zero when no cookie has been received yet.
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::generate_keypair;

    #[test]
    fn builds_valid_148_byte_initiation_with_mac1() -> CoreResult<()> {
        let (c_priv, _) = generate_keypair();
        let (_, s_pub) = generate_keypair();
        let pkt = build_wg_handshake_initiation(&c_priv, &s_pub, [12, 34, 56], 0x1122_3344)?;
        assert_eq!(pkt.len(), 148);
        assert_eq!(&pkt[0..4], &[1, 12, 34, 56]);
        assert_eq!(&pkt[4..8], &0x1122_3344u32.to_le_bytes());
        let s_pub_bytes = decode_key_32(&s_pub, "s_pub")?;
        let mac_key = blake2s_hash(&[LABEL_MAC1, &s_pub_bytes]);
        let expected_mac = mac16(&mac_key, &pkt[..116])?;
        assert_eq!(&pkt[116..132], &expected_mac);
        assert_eq!(&pkt[132..148], &[0u8; 16]);
        Ok(())
    }

    #[test]
    fn responder_decrypts_initiation_static_key_and_timestamp() -> CoreResult<()> {
        let (c_priv, c_pub) = generate_keypair();
        let (s_priv, s_pub) = generate_keypair();
        let c_priv_bytes = decode_key_32(&c_priv, "c_priv")?;
        let c_pub_bytes = decode_key_32(&c_pub, "c_pub")?;
        let s_priv_bytes = decode_key_32(&s_priv, "s_priv")?;
        let s_pub_bytes = decode_key_32(&s_pub, "s_pub")?;
        let eph_bytes = [7u8; 32];
        let ts = [0x40, 0x00, 0x00, 0x00, 0x67, 0x00, 0x00, 0x01, 0, 0, 0, 9];

        let msg = build_wg_handshake_initiation_raw(
            c_priv_bytes,
            s_pub_bytes,
            eph_bytes,
            [1, 2, 3],
            42,
            ts,
        )?;

        // Simulate responder side (Noise_IKpsk2 receiver) to mathematically verify wire compatibility.
        let s_priv_secret = StaticSecret::from(s_priv_bytes);
        let mut ck = blake2s_hash(&[CONSTRUCTION]);
        let mut h = blake2s_hash(&[&ck, IDENTIFIER]);
        h = blake2s_hash(&[&h, &s_pub_bytes]);
        let mut eph_pub_bytes = [0u8; 32];
        eph_pub_bytes.copy_from_slice(&msg[8..40]);
        ck = kdf1(&ck, &eph_pub_bytes);
        h = blake2s_hash(&[&h, &eph_pub_bytes]);
        let dh_es = s_priv_secret.diffie_hellman(&PublicKey::from(eph_pub_bytes));
        let (ck2, key1) = kdf2(&ck, dh_es.as_bytes());
        let dec_static = ChaCha20Poly1305::new(Key::from_slice(&key1))
            .decrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload {
                    msg: &msg[40..88],
                    aad: &h,
                },
            )
            .map_err(|_| CoreError::Engine("responder static decrypt failed".to_string()))?;
        assert_eq!(dec_static.as_slice(), &c_pub_bytes);
        h = blake2s_hash(&[&h, &msg[40..88]]);
        let dh_ss = s_priv_secret.diffie_hellman(&PublicKey::from(c_pub_bytes));
        let (_ck3, key2) = kdf2(&ck2, dh_ss.as_bytes());
        let dec_ts = ChaCha20Poly1305::new(Key::from_slice(&key2))
            .decrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload {
                    msg: &msg[88..116],
                    aad: &h,
                },
            )
            .map_err(|_| CoreError::Engine("responder timestamp decrypt failed".to_string()))?;
        assert_eq!(dec_ts.as_slice(), &ts);
        Ok(())
    }
}
