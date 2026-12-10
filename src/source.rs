use std::fmt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use secrecy::SecretString;
use secrecy::zeroize::Zeroizing;
use serde::de::value::{EnumAccessDeserializer, MapAccessDeserializer};
use serde::de::{self, EnumAccess, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::ResolveError;

/// Where a secret value comes from.
///
/// A bare string is taken literally; a single-key map selects a [`TaggedSecret`]:
///
/// ```toml
/// a = "hunter2"
/// b = { env = "DB_PASSWORD" }
/// c = { file = "/run/secrets/db" }
/// d = { command = "pass show db" }
/// e = { command = ["pass", "show", "db"] }
/// ```
///
/// `Deserialize` is implemented by hand rather than with `#[serde(untagged)]`
/// so that literal values are copied straight into an exact-size
/// [`SecretString`] (or a zeroizing buffer) instead of passing through serde's
/// internal, non-zeroizing `Content` buffer.
#[derive(Debug)]
pub enum SecretSource {
    /// The secret value itself, given inline.
    Literal(SecretString),
    /// A reference to where the secret should be loaded from.
    Tagged(TaggedSecret),
}

impl<'de> Deserialize<'de> for SecretSource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(SecretSourceVisitor)
    }
}

struct SecretSourceVisitor;

impl<'de> Visitor<'de> for SecretSourceVisitor {
    type Value = SecretSource;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a secret string, or a map with one of `env`, `file`, or `command`")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        // `From<&str>` allocates exactly `v.len()`, so no reallocation leaves
        // an unwiped copy behind.
        Ok(SecretSource::Literal(SecretString::from(v)))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        // The owned buffer may have spare capacity; copy out of it and wipe it.
        let v = Zeroizing::new(v);
        self.visit_str(&v)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        TaggedSecret::deserialize(MapAccessDeserializer::new(map)).map(SecretSource::Tagged)
    }

    // Formats with native enum syntax (e.g. YAML `!env DB_PASSWORD`).
    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        TaggedSecret::deserialize(EnumAccessDeserializer::new(data)).map(SecretSource::Tagged)
    }
}

/// A secret that must be fetched from somewhere other than the config itself.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaggedSecret {
    /// Read from an environment variable.
    Env(String),
    /// Read from a file. A single trailing newline is stripped.
    File(PathBuf),
    /// Run a command and use its stdout. A single trailing newline is stripped.
    Command(CommandSpec),
}

/// How to run a command.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum CommandSpec {
    /// Executed directly, without a shell: `["pass", "show", "db"]`.
    Argv(Vec<String>),
    /// Executed via `sh -c` (or `cmd /C` on Windows): `"pass show db"`.
    Shell(String),
}

impl SecretSource {
    /// Resolve this source into its final secret value.
    pub fn resolve(self) -> Result<SecretString, ResolveError> {
        match self {
            SecretSource::Literal(s) => Ok(s),
            SecretSource::Tagged(t) => t.resolve(),
        }
    }
}

impl TaggedSecret {
    /// Resolve this source into its final secret value.
    pub fn resolve(&self) -> Result<SecretString, ResolveError> {
        match self {
            TaggedSecret::Env(name) => std::env::var(name)
                .map(|v| SecretString::from(Zeroizing::new(v).as_str()))
                .map_err(|source| ResolveError::EnvVar {
                    name: name.clone(),
                    source,
                }),
            TaggedSecret::File(path) => {
                let contents = Zeroizing::new(std::fs::read_to_string(path).map_err(|source| {
                    ResolveError::File {
                        path: path.clone(),
                        source,
                    }
                })?);
                Ok(SecretString::from(trim_newline(&contents)))
            }
            TaggedSecret::Command(spec) => spec.run(),
        }
    }
}

impl CommandSpec {
    fn to_command(&self) -> Result<(Command, String), ResolveError> {
        match self {
            CommandSpec::Argv(argv) => {
                let (program, args) = argv.split_first().ok_or(ResolveError::EmptyArgv)?;
                let mut cmd = Command::new(program);
                cmd.args(args);
                Ok((cmd, program.clone()))
            }
            CommandSpec::Shell(script) => {
                let (shell, flag) = if cfg!(windows) {
                    ("cmd", "/C")
                } else {
                    ("sh", "-c")
                };
                let mut cmd = Command::new(shell);
                cmd.arg(flag).arg(script);
                Ok((cmd, shell.to_owned()))
            }
        }
    }

    /// Run the command and return its trimmed stdout as a secret.
    pub fn run(&self) -> Result<SecretString, ResolveError> {
        let (mut cmd, program) = self.to_command()?;
        let output = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|source| ResolveError::Spawn { program, source })?;
        let stdout = Zeroizing::new(output.stdout);

        if !output.status.success() {
            return Err(ResolveError::CommandFailed {
                status: output.status,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }

        let text = std::str::from_utf8(&stdout).map_err(|_| ResolveError::NotUtf8)?;
        Ok(SecretString::from(trim_newline(text)))
    }
}

/// Strip a single trailing `\n` or `\r\n`.
fn trim_newline(s: &str) -> &str {
    s.strip_suffix('\n')
        .map(|s| s.strip_suffix('\r').unwrap_or(s))
        .unwrap_or(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn trims_single_newline() {
        assert_eq!(trim_newline("a\n"), "a");
        assert_eq!(trim_newline("a\r\n"), "a");
        assert_eq!(trim_newline("a\n\n"), "a\n");
        assert_eq!(trim_newline(" a "), " a ");
        assert_eq!(trim_newline(""), "");
    }

    #[test]
    fn argv_command() {
        let s = CommandSpec::Argv(vec!["echo".into(), "hi".into()])
            .run()
            .unwrap();
        assert_eq!(s.expose_secret(), "hi");
    }

    #[cfg(unix)]
    #[test]
    fn shell_command() {
        let s = CommandSpec::Shell("printf 'x\\n' && true".into())
            .run()
            .unwrap();
        assert_eq!(s.expose_secret(), "x");
    }

    #[cfg(unix)]
    #[test]
    fn failing_command() {
        let err = CommandSpec::Shell("echo oops >&2; exit 3".into())
            .run()
            .unwrap_err();
        match err {
            ResolveError::CommandFailed { status, stderr } => {
                assert_eq!(status.code(), Some(3));
                assert_eq!(stderr, "oops");
            }
            e => panic!("unexpected error: {e:?}"),
        }
    }

    #[test]
    fn empty_argv() {
        assert!(matches!(
            CommandSpec::Argv(vec![]).run(),
            Err(ResolveError::EmptyArgv)
        ));
    }

    #[test]
    fn missing_program() {
        assert!(matches!(
            CommandSpec::Argv(vec!["serde-secret-no-such-program".into()]).run(),
            Err(ResolveError::Spawn { .. })
        ));
    }

    #[test]
    fn missing_env() {
        assert!(matches!(
            TaggedSecret::Env("SERDE_SECRET_TEST_DEFINITELY_UNSET".into()).resolve(),
            Err(ResolveError::EnvVar { .. })
        ));
    }

    #[test]
    fn missing_file() {
        assert!(matches!(
            TaggedSecret::File("/nonexistent/serde-secret".into()).resolve(),
            Err(ResolveError::File { .. })
        ));
    }
}
