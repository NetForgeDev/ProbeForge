//! Configuration schemas, presets, and validation for ProbeForge.

pub mod settings;
pub mod uri;

pub use settings::{CoreOptions, IpVersionMode, ScanMode, ScanPreset, ScanSettings, TlsOptions};
pub use uri::{ProxyEndpoint, ProxyProtocol};
