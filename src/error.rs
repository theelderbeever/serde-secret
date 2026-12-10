use std::path::PathBuf;
use std::process::ExitStatus;

/// Errors that can occur while resolving a [`SecretSource`](crate::SecretSource).
///
/// Messages never include secret material.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("failed to read environment variable `{name}`")]
    /// The environment variable was unset or not valid unicode.
    EnvVar {
        /// Name of the variable.
        name: String,
        /// Underlying error.
        #[source]
        source: std::env::VarError,
    },

    #[error("failed to read secret file `{}`", path.display())]
    /// The secret file could not be read.
    File {
        /// Path that was read.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },

    #[error("command argv must not be empty")]
    /// A `command` was given as an empty array.
    EmptyArgv,

    #[error("failed to spawn command `{program}`")]
    /// The command could not be started.
    Spawn {
        /// Program that was spawned.
        program: String,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },

    #[error("command exited with {status}: {stderr}")]
    /// The command exited unsuccessfully.
    CommandFailed {
        /// Exit status of the command.
        status: ExitStatus,
        /// Trimmed stderr output, for diagnostics.
        stderr: String,
    },

    #[error("command output is not valid UTF-8")]
    /// The command wrote non-UTF-8 bytes to stdout.
    NotUtf8,
}
