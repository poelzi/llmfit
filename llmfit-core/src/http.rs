//! Shared HTTP client configuration for llmfit's outbound calls.
//!
//! All in-process HTTPS work (HuggingFace search, repo listing, GGUF
//! download, OpenAI-compatible inference probes, leaderboard/benchmarks
//! upload) goes through [`client()`] so root-certificate behaviour is
//! controlled in one place by the build's feature flags.
//!
//! ## Trust store
//!
//! By default `client()` returns ureq's stock agent, which validates
//! server certificates against the Mozilla roots bundled into the
//! `webpki-roots` crate (ureq's `rustls-webpki-roots` default).
//!
//! When the optional `system-pki` feature is enabled, the agent instead
//! uses `RootCerts::PlatformVerifier`, which on Linux defers to
//! `rustls-platform-verifier` / `rustls-native-certs` and therefore reads
//! the system trust store (`/etc/ssl/certs`, `$SSL_CERT_FILE`,
//! `$NIX_SSL_CERT_FILE`). This is what lets llmfit run behind a
//! TLS-intercepting proxy whose CA is provisioned into the host trust
//! store — for example a corporate egress proxy, or the Tixim `tix-proxy`
//! used to inject HuggingFace auth on llmfit's downloads.
//!
//! Standard proxy env vars (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`) are
//! honored either way; this module only changes which roots are trusted
//! for the TLS handshake.

/// Returns a configured [`ureq::Agent`] for outbound HTTPS calls.
///
/// Cheap to call repeatedly; the underlying agent owns a connection pool
/// per agent instance.
pub fn client() -> ureq::Agent {
    #[cfg(feature = "system-pki")]
    {
        use ureq::tls::{RootCerts, TlsConfig};
        ureq::Agent::config_builder()
            .tls_config(
                TlsConfig::builder()
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .new_agent()
    }
    #[cfg(not(feature = "system-pki"))]
    {
        ureq::Agent::new_with_defaults()
    }
}
