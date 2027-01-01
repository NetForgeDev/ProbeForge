//! Pure-Rust RFC 1035 & EDNS0 (RFC 6891) DNS wire-format encoder/decoder.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rand::Rng;

pub const CLASS_IN: u16 = 1;
pub const CLASS_CH: u16 = 3;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_NS: u16 = 2;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_NULL: u16 = 10;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_OPT: u16 = 41;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

const MAX_DNS_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
const MAX_COMPRESSION_JUMPS: usize = 16;

/// Known Iranian DNS poisoning / blockpage redirect IPv4 addresses.
const KNOWN_POISON_IPV4S: &[Ipv4Addr] = &[
    Ipv4Addr::new(10, 10, 34, 34),
    Ipv4Addr::new(10, 10, 34, 35),
    Ipv4Addr::new(10, 10, 34, 36),
];

/// Parsed resource record extracted from a DNS answer section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// Decoded DNS response header, echoed question name, answers, and EDNS0 metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub rcode: u8,
    pub question_name: String,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
    pub answers: Vec<DnsAnswer>,
    pub edns_udp_size: Option<u16>,
}

impl DnsResponse {
    /// Returns all parsed IPv4/IPv6 addresses from `A` and `AAAA` answer records.
    pub fn answer_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for ans in &self.answers {
            if ans.rtype == QTYPE_A && ans.rdata.len() == 4 {
                out.push(IpAddr::V4(Ipv4Addr::new(
                    ans.rdata[0],
                    ans.rdata[1],
                    ans.rdata[2],
                    ans.rdata[3],
                )));
            } else if ans.rtype == QTYPE_AAAA && ans.rdata.len() == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&ans.rdata);
                out.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        out
    }

    /// Extracts concatenated UTF-8 text chunks from `TXT` answers (best effort).
    pub fn txt_strings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for ans in &self.answers {
            if ans.rtype != QTYPE_TXT {
                continue;
            }
            let mut pos = 0;
            let mut combined = Vec::new();
            while pos < ans.rdata.len() {
                let len = ans.rdata[pos] as usize;
                pos += 1;
                if pos + len > ans.rdata.len() {
                    break;
                }
                combined.extend_from_slice(&ans.rdata[pos..pos + len]);
                pos += len;
            }
            if !combined.is_empty() {
                out.push(String::from_utf8_lossy(&combined).into_owned());
            }
        }
        out
    }
}

/// Encodes a standard recursive DNS query with optional EDNS0 OPT pseudo-record.
pub fn build_query(
    id: u16,
    domain: &str,
    qtype: u16,
    qclass: u16,
    edns_udp_size: Option<u16>,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64 + domain.len());
    pkt.extend_from_slice(&id.to_be_bytes());
    // Standard query with RD=1 (0x0100).
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    let arcount: u16 = if edns_udp_size.is_some() { 1 } else { 0 };
    pkt.extend_from_slice(&arcount.to_be_bytes());

    encode_qname(domain, &mut pkt);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&qclass.to_be_bytes());

    if let Some(udp_size) = edns_udp_size {
        pkt.push(0x00); // Root owner name
        pkt.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        pkt.extend_from_slice(&udp_size.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes()); // extended RCODE / version / Z
        pkt.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0
    }

    pkt
}

/// Encodes a dotted domain name into RFC 1035 wire labels.
fn encode_qname(domain: &str, out: &mut Vec<u8>) {
    let trimmed = domain.trim().trim_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return;
    }
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() {
            continue;
        }
        let len = bytes.len().min(MAX_LABEL_LEN);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
}

/// Reads an RFC 1035 name supporting compression pointers with loop protection.
fn decode_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut next_pos = start;
    let mut jumped = false;
    let mut jumps = 0;

    loop {
        if pos >= buf.len() {
            return None;
        }
        let len = buf[pos];
        if len == 0 {
            if !jumped {
                next_pos = pos + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= buf.len() || jumps >= MAX_COMPRESSION_JUMPS {
                return None;
            }
            let offset = (((len & 0x3f) as usize) << 8) | (buf[pos + 1] as usize);
            if !jumped {
                next_pos = pos + 2;
                jumped = true;
            }
            pos = offset;
            jumps += 1;
            continue;
        }
        let label_len = len as usize;
        if pos + 1 + label_len > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..pos + 1 + label_len]).into_owned());
        pos += 1 + label_len;
        if !jumped {
            next_pos = pos;
        }
    }

    Some((labels.join("."), next_pos))
}

/// Parses an RFC 1035 response buffer safely (bounds-checked, no panics).
pub fn parse_response(buf: &[u8]) -> Option<DnsResponse> {
    if buf.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let is_response = (flags & 0x8000) != 0;
    let opcode = ((flags >> 11) & 0x0f) as u8;
    let aa = (flags & 0x0400) != 0;
    let tc = (flags & 0x0200) != 0;
    let rd = (flags & 0x0100) != 0;
    let ra = (flags & 0x0080) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    let nscount = u16::from_be_bytes([buf[8], buf[9]]);
    let arcount = u16::from_be_bytes([buf[10], buf[11]]);

    let mut pos = 12usize;
    let mut question_name = String::new();
    for q_idx in 0..qdcount {
        let (qname, after) = decode_name(buf, pos)?;
        if q_idx == 0 {
            question_name = qname;
        }
        pos = after.checked_add(4)?;
        if pos > buf.len() {
            return None;
        }
    }

    let mut answers = Vec::with_capacity(ancount.min(32) as usize);
    for _ in 0..ancount {
        let (_, after) = decode_name(buf, pos)?;
        if after + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[after], buf[after + 1]]);
        let ttl = u32::from_be_bytes([
            buf[after + 4],
            buf[after + 5],
            buf[after + 6],
            buf[after + 7],
        ]);
        let rdlen = u16::from_be_bytes([buf[after + 8], buf[after + 9]]) as usize;
        let rdata_start = after + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > buf.len() {
            break;
        }
        answers.push(DnsAnswer {
            rtype,
            ttl,
            rdata: buf[rdata_start..rdata_end].to_vec(),
        });
        pos = rdata_end;
    }

    // Skip authority records to locate any EDNS0 OPT record in the additional section.
    for _ in 0..nscount {
        let Ok((_, after)) = decode_name(buf, pos).ok_or(()) else {
            break;
        };
        if after + 10 > buf.len() {
            pos = buf.len();
            break;
        }
        let rdlen = u16::from_be_bytes([buf[after + 8], buf[after + 9]]) as usize;
        pos = after.saturating_add(10 + rdlen).min(buf.len());
    }

    let mut edns_udp_size = None;
    for _ in 0..arcount {
        let Some((_, after)) = decode_name(buf, pos) else {
            break;
        };
        if after + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[after], buf[after + 1]]);
        let rclass = u16::from_be_bytes([buf[after + 2], buf[after + 3]]);
        let rdlen = u16::from_be_bytes([buf[after + 8], buf[after + 9]]) as usize;
        if rtype == QTYPE_OPT {
            edns_udp_size = Some(rclass);
        }
        pos = after.saturating_add(10 + rdlen).min(buf.len());
    }

    Some(DnsResponse {
        id,
        is_response,
        opcode,
        aa,
        tc,
        rd,
        ra,
        rcode,
        question_name,
        ancount,
        nscount,
        arcount,
        answers,
        edns_udp_size,
    })
}

/// Returns `true` when `ip` matches known censorship/blockpage redirect addresses.
pub fn is_censorship_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            KNOWN_POISON_IPV4S.contains(&v4)
                || v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

/// Generates a high-entropy Base32-alphabet subdomain under `base_domain` targeting `target_len`.
///
/// Splits long prefixes cleanly into RFC 1035 labels (<= 63 chars each, total <= 253 chars).
pub fn generate_random_qname(base_domain: &str, target_len: usize) -> String {
    const BASE32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let base = base_domain.trim().trim_matches('.');
    let clamped_total = target_len.min(MAX_DNS_NAME_LEN);
    let prefix_budget = if base.is_empty() {
        clamped_total
    } else {
        clamped_total.saturating_sub(base.len() + 1)
    };
    if prefix_budget == 0 {
        return base.to_string();
    }

    let mut rng = rand::thread_rng();
    let mut labels = Vec::new();
    let mut remaining = prefix_budget;
    while remaining > 0 {
        let label_len = remaining.min(50).min(MAX_LABEL_LEN);
        let label: String = (0..label_len)
            .map(|_| BASE32[rng.gen_range(0..BASE32.len())] as char)
            .collect();
        labels.push(label);
        if remaining <= label_len + 1 {
            break;
        }
        remaining -= label_len + 1; // account for separating dot
    }

    if base.is_empty() {
        labels.join(".")
    } else {
        format!("{}.{base}", labels.join("."))
    }
}

/// Applies deterministic alternating casing for RFC `0x20` case-preservation checks.
pub fn mix_case_domain(domain: &str) -> String {
    let mut upper = false;
    domain
        .chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                upper = !upper;
                if upper {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            } else {
                c
            }
        })
        .collect()
}

/// Maps a DNS `QTYPE` code to its short display name.
pub const fn qtype_label(qtype: u16) -> &'static str {
    match qtype {
        QTYPE_A => "A",
        QTYPE_NS => "NS",
        QTYPE_CNAME => "CNAME",
        QTYPE_NULL => "NULL",
        QTYPE_MX => "MX",
        QTYPE_TXT => "TXT",
        QTYPE_AAAA => "AAAA",
        _ => "OTHER",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_query_with_edns0_and_parses_header() {
        let q = build_query(0x1234, "example.com", QTYPE_TXT, CLASS_IN, Some(1232));
        assert!(q.len() > 28);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[10..12], &[0x00, 0x01]); // ARCOUNT = 1 (OPT)

        let resp = parse_response(&q);
        assert!(resp.is_some());
        if let Some(parsed) = resp {
            assert_eq!(parsed.id, 0x1234);
            assert_eq!(parsed.question_name, "example.com");
            assert_eq!(parsed.edns_udp_size, Some(1232));
        }
    }

    #[test]
    fn decodes_compressed_names_and_rejects_pointer_loops() {
        // Malicious self-referencing compression pointer at offset 12.
        let mut loop_pkt = vec![0u8; 16];
        loop_pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        loop_pkt[12] = 0xc0;
        loop_pkt[13] = 0x0c;
        assert!(parse_response(&loop_pkt).is_none());

        // Valid response with 1 A answer pointing back to offset 12.
        let mut pkt = build_query(0x55aa, "a.ir", QTYPE_A, CLASS_IN, None);
        pkt[2] = 0x81; // QR=1, RD=1
        pkt[3] = 0x80; // RA=1, NOERROR
        pkt[7] = 0x01; // ANCOUNT=1
        pkt.extend_from_slice(&[0xc0, 0x0c]); // name ptr -> offset 12
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[10, 10, 34, 34]);
        let parsed = parse_response(&pkt);
        assert!(parsed.is_some());
        if let Some(resp) = parsed {
            assert!(resp.is_response);
            assert!(resp.ra);
            let ips = resp.answer_ips();
            assert_eq!(ips.len(), 1);
            assert!(is_censorship_ip(ips[0]));
        }
    }

    #[test]
    fn random_qname_respects_label_and_total_bounds() {
        let q = generate_random_qname("t.example.org", 180);
        assert!(q.ends_with(".t.example.org"));
        assert!(q.len() <= 180);
        assert!(q.split('.').all(|lbl| !lbl.is_empty() && lbl.len() <= 63));
    }

    #[test]
    fn mix_case_alternates_letters_only() {
        assert_eq!(mix_case_domain("ab.cd-1"), "Ab.Cd-1");
    }
}
