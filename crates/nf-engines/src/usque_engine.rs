//! Real-tunnel `Diniboy1123/usque` (Cloudflare WARP MASQUE H3/H2) verification adapter.

use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use nf_core::{CoreError, CoreResult, ProbeContext, ProxyEngine, ScanResult};
use serde_json::Value;
use tokio::process::Command;
use tokio::task::JoinSet;

use crate::checksum::verify_sha256;
use crate::xray_pool::{
    probe_through_socks, reserve_local_ports, wait_for_ports, write_private_file, TempConfigGuard,
};

const STARTUP_DEADLINE: Duration = Duration::from_secs(12);
const DEFAULT_PARALLEL_TUNNELS: usize = 4;

/// Verifies MASQUE H3/H2 candidates end-to-end through `Diniboy1123/usque` SOCKS5 tunnels.
pub struct UsqueMasqueEngine {
    binary_path: PathBuf,
    expected_sha256: Option<String>,
    base_config: Value,
    sni: String,
    test_url_204: String,
    parallel_tunnels: usize,
}

impl UsqueMasqueEngine {
    pub fn new(
        binary_path: impl Into<PathBuf>,
        expected_sha256: Option<String>,
        base_config: Value,
        sni: impl Into<String>,
        test_url_204: impl Into<String>,
    ) -> Self {
        Self {
            binary_path: binary_path.into(),
            expected_sha256,
            base_config,
            sni: sni.into(),
            test_url_204: test_url_204.into(),
            parallel_tunnels: DEFAULT_PARALLEL_TUNNELS,
        }
    }

    async fn preflight_binary(&self) -> CoreResult<()> {
        if !self.binary_path.is_file() {
            return Err(CoreError::Engine(format!(
                "usque binary not found at '{}'",
                self.binary_path.display()
            )));
        }
        if let Some(ref digest) = self.expected_sha256 {
            if !digest.trim().is_empty() {
                verify_sha256(&self.binary_path, digest).await?;
            }
        }
        Ok(())
    }
}

fn patch_usque_config(base: &Value, ip: IpAddr, use_http2: bool) -> CoreResult<Value> {
    let mut cfg = base.clone();
    let obj = cfg.as_object_mut().ok_or_else(|| {
        CoreError::InvalidConfig("usque config must be a JSON object".to_string())
    })?;
    let ip_val = Value::String(ip.to_string());
    match (use_http2, ip.is_ipv6()) {
        (true, true) => {
            obj.insert("endpoint_h2_v6".to_string(), ip_val);
        }
        (true, false) => {
            obj.insert("endpoint_h2_v4".to_string(), ip_val);
        }
        (false, true) => {
            obj.insert("endpoint_v6".to_string(), ip_val);
        }
        (false, false) => {
            obj.insert("endpoint_v4".to_string(), ip_val);
        }
    }
    Ok(cfg)
}

fn unique_usque_config_path(idx: usize) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "probeforge-usque-{}-{idx}-{nanos}.json",
        std::process::id()
    ))
}

async fn verify_one_usque(
    binary_path: PathBuf,
    base_config: Value,
    default_sni: String,
    test_url_204: String,
    idx: usize,
    candidate: ScanResult,
    ctx: ProbeContext,
) -> (usize, CoreResult<crate::xray_pool::TunnelMetrics>) {
    let proto = candidate
        .metrics
        .edge
        .as_ref()
        .and_then(|e| e.extra.get("proto"))
        .map(String::as_str)
        .unwrap_or("masque_h3");
    let use_http2 = proto == "masque_h2";
    let sni = candidate
        .metrics
        .edge
        .as_ref()
        .and_then(|e| e.extra.get("sni"))
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or(default_sni);

    let local_port = match reserve_local_ports(1).await {
        Ok(list) if !list.is_empty() => list[0],
        Ok(_) => {
            return (
                idx,
                Err(CoreError::Engine("failed reserving local port".to_string())),
            );
        }
        Err(err) => return (idx, Err(err)),
    };

    let patched = match patch_usque_config(&base_config, candidate.candidate.ip, use_http2) {
        Ok(v) => v,
        Err(err) => return (idx, Err(err)),
    };
    let bytes = match serde_json::to_vec(&patched) {
        Ok(b) => b,
        Err(e) => {
            return (
                idx,
                Err(CoreError::Engine(format!(
                    "failed encoding usque config: {e}"
                ))),
            );
        }
    };
    let cfg_path = unique_usque_config_path(idx);
    let _guard = TempConfigGuard(cfg_path.clone());
    if let Err(err) = write_private_file(&cfg_path, &bytes).await {
        return (idx, Err(err));
    }

    let mut cmd = Command::new(&binary_path);
    cmd.args(["socks", "-c"])
        .arg(&cfg_path)
        .args([
            "-b",
            "127.0.0.1",
            "-p",
            &local_port.to_string(),
            "-P",
            &candidate.candidate.port.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if !sni.trim().is_empty() {
        cmd.args(["-s", sni.trim()]);
    }
    if use_http2 {
        cmd.arg("--http2");
    }
    if candidate.candidate.ip.is_ipv6() {
        cmd.arg("-6");
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return (
                idx,
                Err(CoreError::Engine(format!("failed to launch usque: {e}"))),
            );
        }
    };

    if let Err(err) =
        wait_for_ports(&mut child, &[local_port], STARTUP_DEADLINE, &ctx, "usque").await
    {
        let _ = child.kill().await;
        return (idx, Err(err));
    }

    let probe_res = probe_through_socks(local_port, &test_url_204, &ctx).await;
    let _ = child.kill().await;
    let _ = child.wait().await;
    (idx, probe_res)
}

#[async_trait]
impl ProxyEngine for UsqueMasqueEngine {
    fn engine_id(&self) -> &str {
        "usque"
    }

    async fn verify_batch(
        &self,
        candidates: &mut [ScanResult],
        ctx: &ProbeContext,
    ) -> CoreResult<()> {
        if candidates.is_empty() {
            return Ok(());
        }
        self.preflight_binary().await?;

        for chunk in candidates.chunks_mut(self.parallel_tunnels.max(1)) {
            if ctx.cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            let mut set = JoinSet::new();
            for (idx, item) in chunk.iter().enumerate() {
                set.spawn(verify_one_usque(
                    self.binary_path.clone(),
                    self.base_config.clone(),
                    self.sni.clone(),
                    self.test_url_204.clone(),
                    idx,
                    item.clone(),
                    ctx.clone(),
                ));
            }
            while let Some(joined) = tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    set.abort_all();
                    return Err(CoreError::Cancelled);
                }
                next = set.join_next() => next,
            } {
                if let Ok((idx, outcome)) = joined {
                    if let Some(target) = chunk.get_mut(idx) {
                        match outcome {
                            Ok(m) => {
                                target.verified_by_core = true;
                                target.metrics.core_ttfb_ms = Some(m.ttfb_ms);
                                target.metrics.core_download_mbps = m.download_mbps;
                                target.metrics.core_upload_mbps = m.upload_mbps;
                                if let Some(edge) = m.edge {
                                    let te =
                                        target.metrics.edge.get_or_insert_with(Default::default);
                                    if edge.pop_code.is_some() {
                                        te.pop_code = edge.pop_code;
                                    }
                                    if edge.country.is_some() {
                                        te.country = edge.country;
                                    }
                                }
                            }
                            Err(CoreError::Cancelled) => {
                                set.abort_all();
                                return Err(CoreError::Cancelled);
                            }
                            Err(err) => {
                                target.verified_by_core = false;
                                target.failure_reason = Some(format!("usque verify failed: {err}"));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn patches_usque_h3_and_h2_endpoints_accurately() -> CoreResult<()> {
        let base = json!({
            "endpoint_v4": "162.159.198.1",
            "endpoint_v6": "2606:4700:103::1",
            "endpoint_h2_v4": "162.159.198.2",
            "endpoint_h2_v6": ""
        });
        let h3_v4 = patch_usque_config(&base, IpAddr::V4(Ipv4Addr::new(162, 159, 198, 7)), false)?;
        assert_eq!(h3_v4["endpoint_v4"], "162.159.198.7");

        let h2_v6 = patch_usque_config(
            &base,
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x103, 0, 0, 0, 0, 9)),
            true,
        )?;
        assert_eq!(h2_v6["endpoint_h2_v6"], "2606:4700:103::9");
        Ok(())
    }
}
