use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use nf_config::ProxyEndpoint;
use nf_core::{CoreError, CoreResult, ProbeContext};
use serde_json::{json, Value};
use tokio::process::Command;

use crate::xray_config::{build_outbound, extract_raw_outbound};

/// Converts a share URI (`vless://`, `vmess://`, `trojan://`) into pretty editable Xray outbound JSON.
pub fn preview_outbound_from_uri(raw_uri: &str, ctx: &ProbeContext) -> CoreResult<String> {
    let ep = ProxyEndpoint::parse(raw_uri)?;
    let outbound = build_outbound(&ep, "proxy", ctx)?;
    serde_json::to_string_pretty(&outbound)
        .map_err(|e| CoreError::Engine(format!("failed to format outbound JSON: {e}")))
}

/// Validates a raw outbound JSON (or full config) directly with `xray run -test -c <tmp>`.
pub async fn validate_xray_config(binary_path: &Path, raw_json: &str) -> CoreResult<String> {
    if !binary_path.is_file() {
        return Err(CoreError::Engine(format!(
            "Xray binary not found at '{}'",
            binary_path.display()
        )));
    }
    let parsed: Value = serde_json::from_str(raw_json)
        .map_err(|e| CoreError::InvalidConfig(format!("invalid JSON syntax: {e}")))?;
    let outbound = extract_raw_outbound(&parsed)?;
    let config = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "tag": "test-in",
            "listen": "127.0.0.1",
            "port": 10808,
            "protocol": "socks",
            "settings": { "udp": false }
        }],
        "outbounds": [outbound]
    });

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!(
        "probeforge-validate-{}-{nanos}.json",
        std::process::id()
    ));
    let bytes = serde_json::to_vec(&config)
        .map_err(|e| CoreError::Engine(format!("failed to encode validation config: {e}")))?;
    tokio::fs::write(&tmp, bytes).await?;

    let mut cmd = Command::new(binary_path);
    cmd.args(["run", "-test", "-c"]).arg(&tmp);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let output = cmd.output().await;
    let _ = tokio::fs::remove_file(&tmp).await;

    let output = output.map_err(|e| CoreError::Engine(format!("failed to run Xray -test: {e}")))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}").trim().to_string();

    if output.status.success() {
        Ok(if combined.is_empty() {
            "Configuration OK.".to_string()
        } else {
            combined
        })
    } else {
        Err(CoreError::InvalidConfig(if combined.is_empty() {
            format!("Xray exited with status {}", output.status)
        } else {
            combined
        }))
    }
}
