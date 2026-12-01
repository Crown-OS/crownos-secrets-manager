use crownos_ipc::RemoteError;
use secrets_core::{CoreError, SecretName};
use secrets_protocol::error_code;
use secrets_protocol::matching::{MAX_MATCH_BYTES, MAX_MATCH_TEXTS, MAX_MATCHES};
use secrets_protocol::transfer::TransferError;
use secrets_vault::VaultError;

/// Why a call failed. No variant carries a value.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("only the crownos-secrets CLI and the Settings app may do this")]
    NotAdmin,
    #[error("not available yet: this arrives in a later milestone")]
    Unavailable,
    #[error("the vault is locked; unlock it with `crownos-secrets unlock`")]
    Locked,
    #[error("no secret is named {0}")]
    UnknownSecret(SecretName),
    #[error(transparent)]
    Invalid(#[from] CoreError),
    #[error("{0:?} is not an app key such as exe:/usr/bin/program")]
    InvalidAgent(String),
    #[error("too many calls; try again later")]
    RateLimited,
    #[error("too many open requests; wait until the user answers them")]
    TooManyRequests,
    #[error("vault: {0}")]
    Vault(VaultError),
    #[error("value transfer: {0}")]
    Transfer(#[from] TransferError),
    #[error("proxy: {0}")]
    Proxy(String),
    #[error("sandbox: {0}")]
    Sandbox(String),
    #[error("only the context engine, computer use and Suja may match secrets")]
    NotRedactionCaller,
    #[error(
        "too much text: at most {MAX_MATCH_TEXTS} texts and {MAX_MATCH_BYTES} bytes in one call"
    )]
    TooLarge,
    #[error("more than {MAX_MATCHES} matches in one call")]
    TooManyMatches,
    #[error("value matcher: {0}")]
    Matcher(String),
}

impl From<VaultError> for ServiceError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::Locked => Self::Locked,
            other => Self::Vault(other),
        }
    }
}

impl From<ServiceError> for RemoteError {
    fn from(error: ServiceError) -> Self {
        let code = match &error {
            ServiceError::NotAdmin | ServiceError::NotRedactionCaller => error_code::UNAUTHORIZED,
            ServiceError::Unavailable => error_code::UNAVAILABLE,
            ServiceError::Locked => error_code::LOCKED,
            ServiceError::UnknownSecret(_) => error_code::UNKNOWN_SECRET,
            ServiceError::Invalid(_)
            | ServiceError::InvalidAgent(_)
            | ServiceError::Transfer(_)
            | ServiceError::TooLarge => error_code::INVALID_ARGUMENT,
            ServiceError::TooManyMatches => error_code::TOO_MANY_MATCHES,
            ServiceError::RateLimited | ServiceError::TooManyRequests => error_code::RATE_LIMITED,
            ServiceError::Vault(_)
            | ServiceError::Proxy(_)
            | ServiceError::Sandbox(_)
            | ServiceError::Matcher(_) => error_code::VAULT,
        };
        Self::new(code, error.to_string())
    }
}
