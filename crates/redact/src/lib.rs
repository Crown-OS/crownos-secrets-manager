//! The one redaction filter of CrownOS. The context engine, computer use and Suja send every
//! screen text and every picture through it before an agent or a model gets it.
//!
//! - [`find_secrets`] finds secret values by their form or by the name in front of them.
//! - [`redact_text`] replaces each value with `<secret>`. The name before `=` and the rest of
//!   the line stay.
//! - [`redact_text_with_names`] writes `<secret:NAME>` where the vault knows the value.
//! - [`redact_image`] fills the boxes of secrets with an opaque colour.
//! - [`SecretsMatcher`] asks the secrets daemon where its stored values are in texts, by name
//!   and never by value.
//! - [`Redactor`] runs the detectors and the vault match together and fails closed.
//! - [`secret_names`] and [`is_secret_document`] keep only the names of a file that holds
//!   secrets, such as a `.env` file.

mod detect;
mod error;
mod image;
mod matcher;
mod redactor;
mod text;
mod util;

pub use detect::{SecretKind, SecretMatch, find_secrets, is_secret_document, secret_names};
pub use error::RedactError;
pub use image::{FILL_MARGIN, FILL_RGB, PixelBox, PixelFormat, redact_image};
pub use matcher::SecretsMatcher;
pub use redactor::{Finding, Redactor};
pub use secrets_core::SecretName;
pub use secrets_protocol::VaultMatch;
pub use text::{SECRET_PLACEHOLDER, redact_text, redact_text_with_names};
