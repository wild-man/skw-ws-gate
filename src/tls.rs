use ntex::tls::{server::TlsServerConfig, x509::Identity};
use skw_lib_shared::prelude::consts::{TLS_CERT_PATH, TLS_KEY_PATH};
use skw_lib_shared::{APP, AppError};

/// Loads the gate's cert chain and PKCS#8 key. Needs the process-default rustls
/// `CryptoProvider`, so `main` installs it first.
pub(crate) fn build_tls_config() -> Result<TlsServerConfig, AppError> {
    let cert_path = APP.config.expect_string(TLS_CERT_PATH);
    let key_path = APP.config.expect_string(TLS_KEY_PATH);

    let cert = std::fs::read(&cert_path).map_err(|e| AppError::Custom(format!("reading cert file {cert_path}: {e}")))?;
    let key = std::fs::read(&key_path).map_err(|e| AppError::Custom(format!("reading key file {key_path}: {e}")))?;

    let identity = Identity::from_pem(&cert, &key).map_err(|e| {
        AppError::Custom(format!(
            "loading TLS identity {cert_path} / {key_path}: {e}"
        ))
    })?;

    // ALPN is left empty: `bind_tls` then offers "h2" and "http/1.1"
    Ok(TlsServerConfig::new(identity))
}
