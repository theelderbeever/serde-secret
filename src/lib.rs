//! Serde types for loading secrets from config files.
//!
//! A [`Secret`] field accepts a plaintext literal, or a reference to an
//! environment variable, a file, or a command whose stdout is the secret.
//! The value is resolved during deserialization and stored as a
//! [`secrecy::SecretString`].
//!
//! ```toml
//! password = "hunter2"
//! password = { env = "DB_PASSWORD" }
//! password = { file = "/run/secrets/db" }
//! password = { command = "pass show db" }          # via `sh -c`
//! password = { command = ["pass", "show", "db"] }  # direct exec
//! ```
//!
//! Use [`SecretSource`] directly if you want to defer resolution.

mod error;
mod secret;
mod source;

pub use error::ResolveError;
pub use secret::Secret;
pub use source::{CommandSpec, SecretSource, TaggedSecret};

pub use secrecy::{self, ExposeSecret, SecretString};
