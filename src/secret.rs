use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, de::Error as _};

use crate::SecretSource;

/// A secret that is resolved while deserializing.
///
/// Accepts any [`SecretSource`] shape and immediately resolves it (reading the
/// env var, file, or running the command). Resolution failures surface as
/// deserialization errors.
///
/// ```
/// use serde::Deserialize;
/// use serde_secret::{ExposeSecret, Secret};
///
/// #[derive(Deserialize)]
/// struct Config {
///     password: Secret,
/// }
///
/// let cfg: Config = serde_json::from_str(r#"{ "password": "hunter2" }"#).unwrap();
/// assert_eq!(cfg.password.expose_secret(), "hunter2");
/// ```
#[derive(Debug, Clone)]
pub struct Secret(SecretString);

impl Secret {
    /// Unwrap into the underlying [`SecretString`].
    pub fn into_inner(self) -> SecretString {
        self.0
    }
}

impl ExposeSecret<str> for Secret {
    fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

impl From<SecretString> for Secret {
    fn from(s: SecretString) -> Self {
        Self(s)
    }
}

impl From<Secret> for SecretString {
    fn from(s: Secret) -> Self {
        s.0
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        SecretSource::deserialize(deserializer)?
            .resolve()
            .map(Self)
            .map_err(D::Error::custom)
    }
}
