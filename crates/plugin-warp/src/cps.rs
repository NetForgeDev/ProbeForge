//! AmneziaWG CPS (`I1-I5`) decoy packet builder, preset generator, and server parameter generator.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::Rng;

use crate::models::{AmneziaConfig, AmneziaVersion, NoisePreset};

/// Minimal built-in DNS query for `cloudflare.com` (Type A) used inside `dns_cloudflare` CPS.
const DNS_CF_HEX: &str = "0x1a2b010000010000000000000a636c6f7564666c61726503636f6d0000010001";
/// Minimal built-in DNS query for `google.com` (Type A) used inside `dns_google` CPS.
const DNS_GOOGLE_HEX: &str = "0x2c3d0100000100000000000006676f6f676c6503636f6d0000010001";
/// Minimal STUN Binding Request (RFC 5389 magic cookie `2112A442`).
const STUN_BINDING_HEX: &str = "0x000100002112a4420102030405060708090a0b0c";
/// Minimal QUIC v1 Initial-like header prefix (long header, fixed bit, version 1).
const QUIC_PREFIX_HEX: &str = "0xc00000000108";
/// Minimal SIP OPTIONS header bytes mimicking VoIP signaling traffic.
const SIP_OPTIONS_HEX: &str =
    "0x4f5054494f4e53207369703a656467652e636c6f7564666c6172652e636f6d205349502f322e300d0a";

/// Minimal DTLS 1.2 ClientHello header prefix (`0x16` handshake, `0xfefd` DTLS 1.2).
const DTLS_HELLO_HEX: &str = "0x16fefd0000000000000001000040010000340000000000000034fefd";
/// Source Engine `A2S_INFO` query header (`0xffffffff` + `"TSource Engine Query\0"`).
const SOURCE_A2S_HEX: &str = "0xffffffff54536f7572636520456e67696e6520517565727900";

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Encodes an RFC 1035 DNS query packet for `domain` (`qtype`: 1=A, 28=AAAA, 65=HTTPS).
pub fn encode_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0x1a, 0x2b]); // TXID
    pkt.extend_from_slice(&[0x01, 0x00]); // Standard recursive query (RD=1)
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR = 0
    for label in domain.trim().trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            continue;
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0x00); // Root label terminator
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
    pkt
}

/// Encodes a minimal TLS ClientHello handshake prefix carrying the exact SNI `domain`.
pub fn encode_tls_client_hello_sni(domain: &str) -> Vec<u8> {
    let host = domain.trim().as_bytes();
    let sni_entry_len = 3 + host.len();
    let sni_ext_len = 2 + sni_entry_len;
    let exts_len = 4 + sni_ext_len;
    let mut body = Vec::with_capacity(64 + host.len());
    body.extend_from_slice(&[0x03, 0x03]); // Legacy version TLS 1.2
    body.extend_from_slice(&[0x42; 32]); // Random placeholder (replaced by entropy in CPS when desired)
    body.push(0x00); // Session ID length
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // Compression: null
    body.extend_from_slice(&(exts_len as u16).to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]); // Extension: server_name
    body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    body.push(0x00); // name_type: host_name
    body.extend_from_slice(&(host.len() as u16).to_be_bytes());
    body.extend_from_slice(host);

    let hs_len = body.len();
    let mut record = Vec::with_capacity(9 + hs_len);
    record.extend_from_slice(&[0x16, 0x03, 0x01]); // TLS Handshake record
    record.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
    record.push(0x01); // Handshake: ClientHello
    record.push(((hs_len >> 16) & 0xff) as u8);
    record.extend_from_slice(&((hs_len & 0xffff) as u16).to_be_bytes());
    record.extend_from_slice(&body);
    record
}

/// Removes `<c>` tags incompatible with Go-based AmneziaWG clients (`amneziawg-go` / Throne).
pub fn sanitize_for_go_clients(template: &str) -> String {
    template.replace("<c>", "")
}

/// Returns `(Jc, Jmin, Jmax, [I1, I2, I3, I4, I5])` for `preset` and optional `cover_domain`.
pub fn preset_profile_full(
    preset: NoisePreset,
    cover_domain: &str,
) -> (u16, u16, u16, [String; 5]) {
    let empty = || {
        [
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ]
    };
    let domain = cover_domain.trim();

    match preset {
        NoisePreset::Off => (0, 0, 0, empty()),
        NoisePreset::JunkLight => (3, 24, 48, empty()),
        NoisePreset::JunkBalanced => (4, 36, 72, empty()),
        NoisePreset::JunkHeavy => (6, 64, 180, empty()),
        NoisePreset::XrayRandom => (
            4,
            40,
            120,
            [
                "<r 64>".to_string(),
                "<r 32>".to_string(),
                String::new(),
                String::new(),
                String::new(),
            ],
        ),
        NoisePreset::Quic => {
            let i1 = if !domain.is_empty() {
                let ch_hex = encode_hex(&encode_tls_client_hello_sni(domain));
                format!("<b {QUIC_PREFIX_HEX}><r 8><b 0x08><r 8><b 0x0000><b {ch_hex}><r 48>")
            } else {
                format!("<b {QUIC_PREFIX_HEX}><r 8><b 0x08><r 8><b 0x0040><r 128>")
            };
            (
                3,
                30,
                80,
                [
                    i1,
                    "<r 48>".to_string(),
                    String::new(),
                    String::new(),
                    String::new(),
                ],
            )
        }
        NoisePreset::QuicMimic => {
            let i1 = if !domain.is_empty() {
                let ch_hex = encode_hex(&encode_tls_client_hello_sni(domain));
                format!("<b {QUIC_PREFIX_HEX}><r 8><b 0x08><r 8><t><b {ch_hex}><r 64>")
            } else {
                format!("<b {QUIC_PREFIX_HEX}><r 8><b 0x08><r 8><t><r 240>")
            };
            let i2 = format!("<b {QUIC_PREFIX_HEX}><r 8><b 0x00><r 96>");
            (
                4,
                36,
                96,
                [i1, i2, String::new(), String::new(), String::new()],
            )
        }
        NoisePreset::QuicMultiCycle => {
            let i1 = if !domain.is_empty() {
                let ch_hex = encode_hex(&encode_tls_client_hello_sni(domain));
                format!("<b {QUIC_PREFIX_HEX}><r 8><b 0x08><r 8><b {ch_hex}><r 40>")
            } else {
                format!("<b {QUIC_PREFIX_HEX}><r 8><b 0x08><r 8><t><r 160>")
            };
            let i2 = format!("<b {QUIC_PREFIX_HEX}><r 8><b 0x08><r 8><r 96>");
            let i3 = "<t><r 64>".to_string();
            (3, 32, 88, [i1, i2, i3, String::new(), String::new()])
        }
        NoisePreset::DnsCloudflare => {
            let (i1, i2) = if !domain.is_empty() {
                (
                    format!("<b {}>", encode_hex(&encode_dns_query(domain, 1))),
                    format!("<b {}>", encode_hex(&encode_dns_query(domain, 65))),
                )
            } else {
                (
                    format!("<b {DNS_CF_HEX}>"),
                    format!("<b {DNS_CF_HEX}><r 16>"),
                )
            };
            (
                3,
                32,
                72,
                [i1, i2, String::new(), String::new(), String::new()],
            )
        }
        NoisePreset::DnsGoogle => {
            let (i1, i2) = if !domain.is_empty() {
                (
                    format!("<b {}>", encode_hex(&encode_dns_query(domain, 1))),
                    format!("<b {}>", encode_hex(&encode_dns_query(domain, 28))),
                )
            } else {
                (
                    format!("<b {DNS_GOOGLE_HEX}>"),
                    format!("<b {DNS_GOOGLE_HEX}><r 16>"),
                )
            };
            (
                3,
                32,
                72,
                [i1, i2, String::new(), String::new(), String::new()],
            )
        }
        NoisePreset::Stun => (
            3,
            24,
            64,
            [
                format!("<b {STUN_BINDING_HEX}>"),
                format!("<b {STUN_BINDING_HEX}><r 24>"),
                "<r 40>".to_string(),
                String::new(),
                String::new(),
            ],
        ),
        NoisePreset::Sip => (
            3,
            40,
            96,
            [
                format!("<b {SIP_OPTIONS_HEX}><rc 6><rd 4><r 48>"),
                "<r 64>".to_string(),
                String::new(),
                String::new(),
                String::new(),
            ],
        ),
        NoisePreset::DtlsDiscord => (
            3,
            32,
            84,
            [
                format!("<b {DTLS_HELLO_HEX}><r 48>"),
                "<r 72>".to_string(),
                String::new(),
                String::new(),
                String::new(),
            ],
        ),
        NoisePreset::GamingSource => (
            3,
            28,
            76,
            [
                format!("<b {SOURCE_A2S_HEX}><r 32>"),
                "<r 56>".to_string(),
                String::new(),
                String::new(),
                String::new(),
            ],
        ),
        NoisePreset::FullMimicChain => {
            let q = if !domain.is_empty() {
                format!(
                    "<b {QUIC_PREFIX_HEX}><r 8><b 0x08><r 8><b {}>",
                    encode_hex(&encode_tls_client_hello_sni(domain))
                )
            } else {
                format!("<b {QUIC_PREFIX_HEX}><r 8><b 0x08><r 8><r 128>")
            };
            let d = if !domain.is_empty() {
                format!("<b {}>", encode_hex(&encode_dns_query(domain, 1)))
            } else {
                format!("<b {DNS_CF_HEX}>")
            };
            (
                4,
                36,
                96,
                [
                    q,
                    d,
                    format!("<b {STUN_BINDING_HEX}>"),
                    format!("<b {DTLS_HELLO_HEX}><r 32>"),
                    "<t><r 64>".to_string(),
                ],
            )
        }
        NoisePreset::Custom => (4, 40, 120, empty()),
    }
}

/// Estimates average decoy + junk byte overhead added per handshake for Auto-Tuner ranking.
pub fn estimate_overhead_bytes(cfg: &AmneziaConfig) -> usize {
    build_decoy_packets(cfg, 1).iter().map(Vec::len).sum()
}

/// Applies `preset` onto `cfg`, updating `jc/jmin/jmax` and `i1..i5` (preserves user strings for `Custom`).
pub fn apply_noise_preset(cfg: &mut AmneziaConfig, preset: NoisePreset) {
    cfg.noise_preset = preset;
    if preset == NoisePreset::Custom {
        return;
    }
    let (jc, jmin, jmax, [i1, i2, i3, i4, i5]) = preset_profile_full(preset, &cfg.cover_domain);
    cfg.jc = jc;
    cfg.jmin = jmin;
    cfg.jmax = jmax;
    // Strip kernel-only `<c>` tags so generated configs load cleanly in amneziawg-go / Throne.
    cfg.i1 = sanitize_for_go_clients(&i1);
    cfg.i2 = sanitize_for_go_clients(&i2);
    cfg.i3 = sanitize_for_go_clients(&i3);
    cfg.i4 = sanitize_for_go_clients(&i4);
    cfg.i5 = sanitize_for_go_clients(&i5);
}

/// Generates a full, valid [`AmneziaConfig`] matching the requested dialect.
pub fn generate_amnezia_config(version: AmneziaVersion, preset: NoisePreset) -> AmneziaConfig {
    generate_amnezia_config_with_domain(version, preset, "")
}

/// Generates a full [`AmneziaConfig`] embedding an optional allowlisted `cover_domain` inside `I1-I2`.
pub fn generate_amnezia_config_with_domain(
    version: AmneziaVersion,
    preset: NoisePreset,
    cover_domain: &str,
) -> AmneziaConfig {
    let mut cfg = AmneziaConfig {
        version,
        cover_domain: cover_domain.trim().to_string(),
        ..AmneziaConfig::default()
    };
    apply_noise_preset(&mut cfg, preset);

    if matches!(version, AmneziaVersion::WarpCompatible) {
        return cfg;
    }

    let mut rng = rand::thread_rng();
    let s1 = rng.gen_range(15u16..=150u16);
    let mut s2 = rng.gen_range(15u16..=150u16);
    if s2 == s1.saturating_add(56) {
        s2 = s2.saturating_add(1);
    }
    cfg.s1 = s1;
    cfg.s2 = s2;

    if matches!(version, AmneziaVersion::SelfHostedV20) {
        cfg.s3 = rng.gen_range(15u16..=120u16);
        cfg.s4 = rng.gen_range(15u16..=120u16);
        // Non-overlapping ascending 32-bit header ranges required by AWG 2.0/3.x.
        let mut cursor = rng.gen_range(100_000u32..1_000_000u32);
        let span = 50_000u32;
        let ranges: Vec<String> = (0..4)
            .map(|_| {
                let start = cursor;
                let end = cursor.saturating_add(rng.gen_range(1_000..span));
                cursor = end.saturating_add(rng.gen_range(1_000..span));
                format!("{start}-{end}")
            })
            .collect();
        cfg.h1 = ranges[0].clone();
        cfg.h2 = ranges[1].clone();
        cfg.h3 = ranges[2].clone();
        cfg.h4 = ranges[3].clone();
        let mut key = [0u8; 32];
        rng.fill(&mut key);
        cfg.header_protection_key = Some(STANDARD.encode(key));
        cfg.random_trailers = true;
    } else {
        let mut rng_h = rand::thread_rng();
        let mut vals = Vec::with_capacity(4);
        while vals.len() < 4 {
            let candidate = rng_h.gen_range(100_000u32..2_000_000_000u32);
            if !vals.contains(&candidate) {
                vals.push(candidate);
            }
        }
        cfg.h1 = vals[0].to_string();
        cfg.h2 = vals[1].to_string();
        cfg.h3 = vals[2].to_string();
        cfg.h4 = vals[3].to_string();
    }

    cfg
}

/// Renders an AmneziaWG CPS template (supporting `<b 0x...>`, `<r N>`, `<c>`, `<t>`, `<rc N>`, `<rd N>`).
pub fn render_cps_packet(template: &str, counter: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rng = rand::thread_rng();
    let mut rest = template.trim();

    while let Some(start) = rest.find('<') {
        let Some(rel_end) = rest[start..].find('>') else {
            break;
        };
        let token = rest[start + 1..start + rel_end].trim();
        rest = &rest[start + rel_end + 1..];

        if let Some(hex_raw) = token.strip_prefix("b ") {
            out.extend(decode_hex_bytes(hex_raw.trim()));
        } else if let Some(len_str) = token.strip_prefix("r ") {
            if let Ok(len) = len_str.trim().parse::<usize>() {
                let capped = len.min(1400);
                let mut buf = vec![0u8; capped];
                rng.fill(buf.as_mut_slice());
                out.extend_from_slice(&buf);
            }
        } else if let Some(len_str) = token.strip_prefix("rc ") {
            if let Ok(len) = len_str.trim().parse::<usize>() {
                for _ in 0..len.min(512) {
                    let ch = rng.gen_range(b'a'..=b'z');
                    out.push(ch);
                }
            }
        } else if let Some(len_str) = token.strip_prefix("rd ") {
            if let Ok(len) = len_str.trim().parse::<usize>() {
                for _ in 0..len.min(512) {
                    let ch = rng.gen_range(b'0'..=b'9');
                    out.push(ch);
                }
            }
        } else if token == "c" {
            out.extend_from_slice(&counter.to_be_bytes());
        } else if token == "t" {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            out.extend_from_slice(&now.to_be_bytes());
        }
    }

    out
}

/// Builds the full sequence of decoy UDP packets (`I1-I5` CPS + `Jc` random junk) sent before WG initiation.
pub fn build_decoy_packets(cfg: &AmneziaConfig, counter: u32) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    for template in [&cfg.i1, &cfg.i2, &cfg.i3, &cfg.i4, &cfg.i5] {
        let trimmed = template.trim();
        if !trimmed.is_empty() {
            let rendered = render_cps_packet(trimmed, counter);
            if !rendered.is_empty() {
                packets.push(rendered);
            }
        }
    }

    if cfg.jc > 0 && cfg.jmax > 0 {
        let mut rng = rand::thread_rng();
        let min_len = cfg.jmin.min(cfg.jmax).min(1200) as usize;
        let max_len = cfg.jmax.max(cfg.jmin).min(1200) as usize;
        for _ in 0..cfg.jc.min(16) {
            let len = if min_len == max_len {
                min_len
            } else {
                rng.gen_range(min_len..=max_len)
            };
            if len > 0 {
                let mut buf = vec![0u8; len];
                rng.fill(buf.as_mut_slice());
                packets.push(buf);
            }
        }
    }

    packets
}

fn decode_hex_bytes(input: &str) -> Vec<u8> {
    let clean = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input);
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i]), hex_nibble(bytes[i + 1])) {
            out.push((hi << 4) | lo);
            i += 2;
        } else {
            break;
        }
    }
    out
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_cps_tags_and_builds_decoy_packets() {
        let raw = render_cps_packet("<b 0xc000><r 16><c><t><rc 4><rd 3>", 7);
        assert_eq!(raw[0], 0xc0);
        assert_eq!(raw[1], 0x00);
        assert_eq!(raw.len(), 2 + 16 + 4 + 4 + 4 + 3);

        let cfg = generate_amnezia_config(AmneziaVersion::WarpCompatible, NoisePreset::Quic);
        let packets = build_decoy_packets(&cfg, 1);
        assert!(packets.len() >= cfg.jc as usize + 2);
    }

    #[test]
    fn self_hosted_v20_satisfies_s2_invariant_and_ranged_headers() {
        let cfg = generate_amnezia_config(AmneziaVersion::SelfHostedV20, NoisePreset::Stun);
        assert_ne!(cfg.s2, cfg.s1.saturating_add(56));
        assert!(cfg.h1.contains('-'));
        assert!(cfg.header_protection_key.is_some());
        assert!(cfg.random_trailers);
    }

    #[test]
    fn encodes_custom_domain_into_dns_and_quic_cps() {
        let dns = encode_dns_query("speed.example.org", 1);
        assert!(dns.windows(5).any(|w| w == b"speed"));
        assert!(dns.windows(7).any(|w| w == b"example"));

        let tls = encode_tls_client_hello_sni("edge.example.org");
        assert!(tls.windows(16).any(|w| w == b"edge.example.org"));

        let cfg = generate_amnezia_config_with_domain(
            AmneziaVersion::WarpCompatible,
            NoisePreset::DnsCloudflare,
            "edge.example.org",
        );
        assert!(cfg.i1.starts_with("<b 0x"));
        assert!(!cfg.i1.contains("<c>"));
    }

    #[test]
    fn all_presets_generate_go_safe_profiles() {
        for &preset in NoisePreset::search_order() {
            let cfg = generate_amnezia_config_with_domain(
                AmneziaVersion::WarpCompatible,
                preset,
                "cdn.example.org",
            );
            assert!(!cfg.i1.contains("<c>"));
            assert!(estimate_overhead_bytes(&cfg) > 0);
        }
        let off = generate_amnezia_config(AmneziaVersion::WarpCompatible, NoisePreset::Off);
        assert_eq!(estimate_overhead_bytes(&off), 0);
    }

    #[test]
    fn all_cps_hex_tokens_include_0x_prefix_for_go_clients() {
        for &preset in NoisePreset::search_order() {
            for domain in ["", "cdn.example.org"] {
                let cfg = generate_amnezia_config_with_domain(
                    AmneziaVersion::WarpCompatible,
                    preset,
                    domain,
                );
                for tpl in [&cfg.i1, &cfg.i2, &cfg.i3, &cfg.i4, &cfg.i5] {
                    let mut rest = tpl.as_str();
                    while let Some(pos) = rest.find("<b ") {
                        let after = &rest[pos + 3..];
                        assert!(
                            after.starts_with("0x"),
                            "preset {preset:?} missing 0x prefix in '{tpl}'"
                        );
                        rest = after;
                    }
                }
            }
        }
    }
}
