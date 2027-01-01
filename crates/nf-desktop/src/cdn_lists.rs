use std::time::Duration;

use serde::Deserialize;

const USER_AGENT: &str = concat!("ProbeForge/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Deserialize)]
struct FastlyIpList {
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    ipv6_addresses: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GcoreIpList {
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    addresses_v6: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CloudFrontIpList {
    #[serde(rename = "CLOUDFRONT_GLOBAL_IP_LIST", default)]
    global: Vec<String>,
    #[serde(rename = "CLOUDFRONT_REGIONAL_EDGE_IP_LIST", default)]
    regional: Vec<String>,
}

/// Fetches the latest official public IP/CIDR list for a supported CDN provider.
pub async fn fetch_cdn_ranges(provider: &str) -> Result<Vec<String>, String> {
    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    match provider.trim().to_ascii_lowercase().as_str() {
        "cloudflare" => {
            let v4_text = client
                .get("https://www.cloudflare.com/ips-v4")
                .send()
                .await
                .map_err(|e| format!("Cloudflare IPv4 fetch failed: {e}"))?
                .error_for_status()
                .map_err(|e| format!("Cloudflare HTTP error: {e}"))?
                .text()
                .await
                .map_err(|e| format!("failed reading Cloudflare IPv4 list: {e}"))?;
            let mut out: Vec<String> = v4_text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            out.extend(
                nf_targets::CLOUDFLARE_IPV6_ACTIVE_PREFIXES
                    .iter()
                    .map(|s| (*s).to_string()),
            );
            Ok(out)
        }
        "fastly" => {
            let list: FastlyIpList = client
                .get("https://api.fastly.com/public-ip-list")
                .send()
                .await
                .map_err(|e| format!("Fastly fetch failed: {e}"))?
                .error_for_status()
                .map_err(|e| format!("Fastly HTTP error: {e}"))?
                .json()
                .await
                .map_err(|e| format!("invalid Fastly JSON: {e}"))?;
            let mut out = list.addresses;
            out.extend(list.ipv6_addresses);
            Ok(out)
        }
        "gcore" => {
            let list: GcoreIpList = client
                .get("https://api.gcore.com/cdn/public-ip-list")
                .send()
                .await
                .map_err(|e| format!("Gcore fetch failed: {e}"))?
                .error_for_status()
                .map_err(|e| format!("Gcore HTTP error: {e}"))?
                .json()
                .await
                .map_err(|e| format!("invalid Gcore JSON: {e}"))?;
            let mut out = list.addresses;
            out.extend(list.addresses_v6);
            Ok(out)
        }
        "cloudfront" => {
            let list: CloudFrontIpList = client
                .get("https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips")
                .send()
                .await
                .map_err(|e| format!("CloudFront fetch failed: {e}"))?
                .error_for_status()
                .map_err(|e| format!("CloudFront HTTP error: {e}"))?
                .json()
                .await
                .map_err(|e| format!("invalid CloudFront JSON: {e}"))?;
            let mut out = list.global;
            out.extend(list.regional);
            Ok(out)
        }
        "ir-resolvers" => {
            let text = client
                .get("https://raw.githubusercontent.com/net2share/ir-resolvers/main/resolvers.txt")
                .send()
                .await
                .map_err(|e| format!("ir-resolvers fetch failed: {e}"))?
                .error_for_status()
                .map_err(|e| format!("ir-resolvers HTTP error: {e}"))?
                .text()
                .await
                .map_err(|e| format!("failed reading ir-resolvers list: {e}"))?;
            let out: Vec<String> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(ToOwned::to_owned)
                .collect();
            if out.is_empty() {
                return Err("ir-resolvers returned an empty list".to_string());
            }
            Ok(out)
        }
        "akamai" => {
            let mut out = Vec::new();
            for url in [
                "https://techdocs.akamai.com/property-manager/pdfs/akamai_ipv4_CIDRs.txt",
                "https://techdocs.akamai.com/property-manager/pdfs/akamai_ipv6_CIDRs.txt",
            ] {
                if let Ok(resp) = client.get(url).send().await {
                    if let Ok(ok_resp) = resp.error_for_status() {
                        if let Ok(text) = ok_resp.text().await {
                            out.extend(
                                text.lines()
                                    .map(str::trim)
                                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                                    .map(ToOwned::to_owned),
                            );
                        }
                    }
                }
            }
            if out.is_empty() {
                // Official consolidated Akamai Stable Edge IPv4 CIDRs (July 2025+).
                out = [
                    "2.16.0.0/13",
                    "23.0.0.0/12",
                    "23.32.0.0/11",
                    "23.192.0.0/11",
                    "95.100.0.0/15",
                    "184.24.0.0/13",
                ]
                .into_iter()
                .map(ToOwned::to_owned)
                .collect();
            }
            Ok(out)
        }
        other => Err(format!("unsupported CDN provider: '{other}'")),
    }
}
