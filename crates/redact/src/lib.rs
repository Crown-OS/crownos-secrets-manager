//! The one redaction filter of CrownOS. The context engine, computer use and Suja send every
//! screen text through it before an agent or a model gets the text.
//!
//! - [`find_secrets`] finds secret values by their form or by the name in front of them.
//! - [`redact_text`] replaces each value with `<secret>`. The name before `=` and the rest of
//!   the line stay.
//! - [`redact_text_with_names`] writes `<secret:NAME>` where the vault knows the value.
//! - [`secret_names`] and [`is_secret_document`] keep only the names of a file that holds
//!   secrets, such as a `.env` file.

mod detect;
mod text;
mod util;

pub use detect::{SecretKind, SecretMatch, find_secrets, is_secret_document, secret_names};
pub use secrets_protocol::VaultMatch;
pub use text::{SECRET_PLACEHOLDER, redact_text, redact_text_with_names};
