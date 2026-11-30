//! What `match_secrets` sends back, and its limits.

use secrets_core::{MAX_VALUE_BYTES, SecretName};
use serde::{Deserialize, Serialize};

/// The daemon does not look for a stored value shorter than this. A short value, such as a PIN
/// or `admin`, occurs in ordinary text by chance: its matches would hide ordinary words, and
/// each match would tell the caller that a guess of a few characters is a stored value.
pub const MIN_MATCHED_VALUE_BYTES: usize = 6;
/// The most texts in one call.
pub const MAX_MATCH_TEXTS: usize = 4096;
/// The most bytes in all the texts of one call, so that the call fits in one IPC frame.
pub const MAX_MATCH_BYTES: usize = 512 * 1024;
/// The most matches in one reply, so that the reply fits in one IPC frame. A call with more
/// matches fails.
pub const MAX_MATCHES: usize = 4096;
/// A client that cuts a long text into parts makes the parts overlap by this much, so that a
/// value on the cut is in one part in full.
pub const MATCH_PART_OVERLAP_BYTES: usize = MAX_VALUE_BYTES;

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
