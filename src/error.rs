use std::{path::PathBuf, process::ExitStatus};

/// Errors that can occur while resolving a [`SecretSource`](crate::SecretSource).
///
/// Messages never include secret material.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("environment variable `{name}` is not set")]
    /// The environment variable was unset.
    EnvVarMissing {
        /// Name of the variable.
        name: String,
    },

    #[error("environment variable `{name}` is not valid UTF-8")]
    /// The environment variable's value was not valid UTF-8.
    ///
    /// Unlike [`std::env::VarError::NotUnicode`], the raw value is not kept.
    EnvVarNotUtf8 {
        /// Name of the variable.
        name: String,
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

    #[error("cannot expand `~` in secret file path: home directory is unknown")]
    /// A `file` path starts with `~`, but the home directory could not be
    /// determined.
    HomeDirMissing,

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

    #[error("failed to read stdout of command `{program}`")]
    /// Reading the command's stdout failed.
    Read {
        /// Program that was spawned.
        program: String,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },

    #[error("command `{program}` exited with {status}")]
    /// The command exited unsuccessfully.
    ///
    /// The command's stderr is passed through to this process's stderr rather
    /// than captured, since it may contain secret material.
    CommandFailed {
        /// Program that was spawned.
        program: String,
        /// Exit status of the command.
        status: ExitStatus,
    },

    #[error("command output is not valid UTF-8")]
    /// The command wrote non-UTF-8 bytes to stdout.
    NotUtf8,
}
