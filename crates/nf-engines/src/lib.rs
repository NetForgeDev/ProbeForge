//! External proxy core adapters implementing [`nf_core::ProxyEngine`].

pub mod checksum;
pub mod updater;
pub mod validator;
pub mod xray_config;
pub mod xray_pool;

pub use checksum::{sha256_file, verify_sha256};
pub use updater::{download_xray_core, parse_dgst_sha256, xray_asset_name, InstalledCore};
pub use validator::{preview_outbound_from_uri, validate_xray_config};
pub use xray_config::{build_pooled_config, PoolSlot};
pub use xray_config::{build_pooled_config_from_raw, extract_raw_outbound};
pub use xray_pool::{OutboundTemplate, XrayPatternihaEngine};
