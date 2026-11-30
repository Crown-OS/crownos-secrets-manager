/// Why a redaction failed. On each of these errors the caller sends nothing: no text and no
/// picture of the window. A redaction never falls back to the raw data.
#[derive(Debug, thiserror::Error)]
pub enum RedactError {
    /// The vault is locked, so the vault match cannot run.
    #[error("Redaction unavailable: unlock Secrets")]
    Locked,
    /// The secrets daemon does not answer, or it refused the call.
    #[error("Redaction unavailable: the secrets daemon cannot match secrets ({0})")]
    Unavailable(String),
    /// The pixel buffer does not fit the width, height and stride.
    #[error("the picture does not fit its size: {0}")]
    InvalidImage(&'static str),
}
