//! What `match_secrets` sends back.

use secrets_core::SecretName;
use serde::{Deserialize, Serialize};

/// A stored secret value in one text of a `match_secrets` call. It has the name of the secret
/// and the place of the value. It never has the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMatch {
    /// The position of the text in the call.
    pub text_index: usize,
    /// The byte range of the value in that text.
    pub start: usize,
    pub end: usize,
    pub name: SecretName,
}
