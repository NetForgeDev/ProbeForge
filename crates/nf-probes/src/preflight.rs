use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::tls_util::build_tls_config;

/// Result of pre-flight SNI/domain auto-selection.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectedDomain {
    pub domain: String,
    pub rtt_ms: f64,
}

/// Probes candidate test domains concurrently over TLS 443 and returns the fastest reachable one.
pub async fn select_best_domain(
    candidates: &[String],
    timeout: Duration,
    allow_insecure: bool,
    cancel: CancellationToken,
) -> Option<SelectedDomain> {
    let unique: Vec<String> = {
        let mut list = Vec::new();
        for raw in candidates {
            let d = raw.trim();
            if !d.is_empty()
                && !list
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(d))
            {
                list.push(d.to_string());
            }
        }
        list
    };

    if unique.is_empty() {
        return None;
    }

    let Ok(tls_cfg) = build_tls_config(&["h2", "http/1.1"], allow_insecure) else {
        return None;
    };

    let mut set: JoinSet<Option<SelectedDomain>> = JoinSet::new();
    for domain in unique {
        let cfg = tls_cfg.clone();
        let token = cancel.clone();
        set.spawn(async move {
            if token.is_cancelled() {
                return None;
            }
            let started = Instant::now();
            let addrs = tokio::select! {
                _ = token.cancelled() => return None,
                res = tokio::time::timeout(timeout, tokio::net::lookup_host((domain.as_str(), 443))) => {
                    res.ok()?.ok()?
                }
            };
            let mut tcp = None;
            for addr in addrs.into_iter().take(4) {
                if token.is_cancelled() {
                    return None;
                }
                let attempt = tokio::select! {
                    _ = token.cancelled() => return None,
                    res = tokio::time::timeout(timeout, TcpStream::connect(addr)) => res,
                };
                if let Ok(Ok(stream)) = attempt {
                    tcp = Some(stream);
                    break;
                }
            }
            let tcp = tcp?;
            let sni = ServerName::try_from(domain.clone()).ok()?;
            let tls_res = tokio::select! {
                _ = token.cancelled() => return None,
                res = tokio::time::timeout(timeout, TlsConnector::from(cfg).connect(sni, tcp)) => res,
            };
            if matches!(tls_res, Ok(Ok(_))) {
                Some(SelectedDomain {
                    domain,
                    rtt_ms: started.elapsed().as_secs_f64() * 1000.0,
                })
            } else {
                None
            }
        });
    }

    let mut best: Option<SelectedDomain> = None;
    while let Some(joined) = tokio::select! {
        _ = cancel.cancelled() => {
            set.abort_all();
            None
        }
        next = set.join_next() => next,
    } {
        if let Ok(Some(found)) = joined {
            let is_faster = best.as_ref().is_none_or(|cur| found.rtt_ms < cur.rtt_ms);
            if is_faster {
                best = Some(found);
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn empty_candidates_returns_none() {
        let res = select_best_domain(
            &[],
            Duration::from_millis(200),
            false,
            CancellationToken::new(),
        )
        .await;
        assert!(res.is_none());
    }
}
