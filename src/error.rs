use std::path::PathBuf;
use std::process::ExitStatus;

/// Errors that can occur while resolving a [`SecretSource`](crate::SecretSource).
///
/// Messages never include secret material.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("failed to read environment variable `{name}`")]
    EnvVar {
        name: String,
        #[source]
        source: std::env::VarError,
    },

    #[error("failed to read secret file `{}`", path.display())]
    File {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("command argv must not be empty")]
    EmptyArgv,

    #[error("failed to spawn command `{program}`")]
    Spawn {
        program: String,
        #[source]
        source: std::io::Error,
    },

    #[error("command exited with {status}: {stderr}")]
    CommandFailed { status: ExitStatus, stderr: String },

    #[error("command output is not valid UTF-8")]
    NotUtf8,
}
