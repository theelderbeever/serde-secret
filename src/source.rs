use std::{
    borrow::Cow,
    ffi::OsString,
    fmt,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use secrecy::{SecretString, zeroize::Zeroizing};
use serde::{
    Deserialize, Deserializer,
    de::{
        self, EnumAccess, MapAccess, Visitor,
        value::{EnumAccessDeserializer, MapAccessDeserializer},
    },
};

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
#[derive(Clone, Debug)]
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

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        // Don't use `invalid_value`/`Unexpected::Bytes`: it would echo the secret.
        std::str::from_utf8(v)
            .map_err(|_| E::custom("secret bytes are not valid UTF-8"))
            .and_then(|s| self.visit_str(s))
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        let v = Zeroizing::new(v);
        self.visit_bytes(&v)
    }

    // Unquoted numbers and booleans are rejected rather than stringified: the
    // parser has already normalized them (e.g. YAML `0x1F` -> 31, `1.50` ->
    // 1.5), so the original text is lost. serde's default `invalid_type` error
    // would also echo the value, so give a message that doesn't.
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Err(non_string_literal("boolean"))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Err(non_string_literal("integer"))
    }

    fn visit_i128<E: de::Error>(self, _: i128) -> Result<Self::Value, E> {
        Err(non_string_literal("integer"))
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Err(non_string_literal("integer"))
    }

    fn visit_u128<E: de::Error>(self, _: u128) -> Result<Self::Value, E> {
        Err(non_string_literal("integer"))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Err(non_string_literal("float"))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        TaggedSecret::deserialize(MapAccessDeserializer::new(map)).map(SecretSource::Tagged)
    }

    // Formats with native enum syntax (e.g. YAML `!env DB_PASSWORD`).
    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        TaggedSecret::deserialize(EnumAccessDeserializer::new(data)).map(SecretSource::Tagged)
    }
}

fn non_string_literal<E: de::Error>(kind: &str) -> E {
    E::custom(format_args!(
        "expected a secret string, found an unquoted {kind}; quote it so the \
         parser doesn't reinterpret it"
    ))
}

/// A secret that must be fetched from somewhere other than the config itself.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaggedSecret {
    /// Read from an environment variable.
    Env(String),
    /// Read from a file. A single trailing newline is stripped.
    ///
    /// A leading `~` or `~/` is expanded to the current user's home directory
    /// (`~user` is not supported). Other relative paths are resolved against the process's current working
    /// directory by [`resolve`](TaggedSecret::resolve), or against a given
    /// directory by [`resolve_relative_to`](TaggedSecret::resolve_relative_to).
    File(PathBuf),
    /// Run a command and use its stdout. A single trailing newline is stripped.
    Command(CommandSpec),
}

/// How to run a command.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum CommandSpec {
    /// Executed directly, without a shell: `["pass", "show", "db"]`.
    Argv(Vec<String>),
    /// Executed via `sh -c` (or `cmd /C` on Windows): `"pass show db"`.
    Shell(String),
}

impl SecretSource {
    /// Resolve this source into its final secret value.
    ///
    /// Relative `file` paths are resolved against the current working
    /// directory.
    pub fn resolve(self) -> Result<SecretString, ResolveError> {
        self.resolve_with(None)
    }

    /// Like [`resolve`](Self::resolve), but relative `file` paths are resolved
    /// against `base` instead of the current working directory.
    ///
    /// Typically `base` is the directory containing the config file:
    ///
    /// ```no_run
    /// # use std::path::Path;
    /// # use serde::Deserialize;
    /// # use serde_secret::SecretSource;
    /// #[derive(Deserialize)]
    /// struct Config {
    ///     password: SecretSource,
    /// }
    ///
    /// let path = Path::new("/etc/app/config.json");
    /// let cfg: Config = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    /// let password = cfg.password.resolve_relative_to(path.parent().unwrap())?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn resolve_relative_to(self, base: &Path) -> Result<SecretString, ResolveError> {
        self.resolve_with(Some(base))
    }

    fn resolve_with(self, base: Option<&Path>) -> Result<SecretString, ResolveError> {
        match self {
            SecretSource::Literal(s) => Ok(s),
            SecretSource::Tagged(t) => t.resolve_with(base),
        }
    }
}

impl TaggedSecret {
    /// Resolve this source into its final secret value.
    ///
    /// Relative `file` paths are resolved against the current working
    /// directory.
    pub fn resolve(&self) -> Result<SecretString, ResolveError> {
        self.resolve_with(None)
    }

    /// Like [`resolve`](Self::resolve), but relative `file` paths are resolved
    /// against `base` instead of the current working directory.
    pub fn resolve_relative_to(&self, base: &Path) -> Result<SecretString, ResolveError> {
        self.resolve_with(Some(base))
    }

    fn resolve_with(&self, base: Option<&Path>) -> Result<SecretString, ResolveError> {
        match self {
            TaggedSecret::Env(name) => match std::env::var_os(name) {
                Some(value) => env_value(name, value),
                None => Err(ResolveError::EnvVarMissing { name: name.clone() }),
            },
            TaggedSecret::File(path) => {
                let path = expand_home(path, std::env::home_dir)?;
                // `join` returns `path` unchanged when it is absolute.
                let path = match base {
                    Some(base) => &base.join(&path),
                    None => &*path,
                };
                let contents = Zeroizing::new(std::fs::read_to_string(path).map_err(|source| {
                    ResolveError::File {
                        path: path.to_owned(),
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
    ///
    /// The command's stderr is inherited from this process, not captured.
    pub fn run(&self) -> Result<SecretString, ResolveError> {
        let (mut cmd, program) = self.to_command()?;
        let mut child = match cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(child) => child,
            Err(source) => return Err(ResolveError::Spawn { program, source }),
        };

        let mut stdout = child.stdout.take().expect("stdout is piped");
        let read = read_zeroizing(&mut stdout);
        drop(stdout);
        if read.is_err() {
            let _ = child.kill();
        }
        let status = child.wait();

        let buf = read.map_err(|source| ResolveError::Read {
            program: program.clone(),
            source,
        })?;
        let status = status.map_err(|source| ResolveError::Read {
            program: program.clone(),
            source,
        })?;
        if !status.success() {
            return Err(ResolveError::CommandFailed { program, status });
        }

        let text = std::str::from_utf8(&buf).map_err(|_| ResolveError::NotUtf8)?;
        Ok(SecretString::from(trim_newline(text)))
    }
}

/// Expand a leading `~` path component (`~` or `~/...`) to the home directory
/// returned by `home`. Other paths, including `~user/...`, are returned as is.
fn expand_home(
    path: &Path,
    home: impl FnOnce() -> Option<PathBuf>,
) -> Result<Cow<'_, Path>, ResolveError> {
    // `strip_prefix` matches whole components, so `~foo` is not stripped.
    let Ok(rest) = path.strip_prefix("~") else {
        return Ok(Cow::Borrowed(path));
    };
    let home = home()
        .filter(|h| !h.as_os_str().is_empty())
        .ok_or(ResolveError::HomeDirMissing)?;
    Ok(Cow::Owned(if rest.as_os_str().is_empty() {
        home
    } else {
        home.join(rest)
    }))
}

/// Convert an env var's value to a secret without keeping a non-wiped copy,
/// and without putting the value in the error if it isn't UTF-8.
fn env_value(name: &str, value: OsString) -> Result<SecretString, ResolveError> {
    let bytes = Zeroizing::new(value.into_encoded_bytes());
    std::str::from_utf8(&bytes)
        .map(SecretString::from)
        .map_err(|_| ResolveError::EnvVarNotUtf8 {
            name: name.to_owned(),
        })
}

/// Read `r` to EOF into a buffer, wiping every intermediate allocation.
///
/// `Read::read_to_end` grows its `Vec` by reallocation, which frees old
/// buffers without zeroing them; this grows into a fresh zeroizing buffer
/// instead so the previous one is wiped on drop.
fn read_zeroizing(r: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(256));
    let mut chunk = Zeroizing::new([0u8; 1024]);
    loop {
        let n = match r.read(&mut chunk[..]) {
            Ok(0) => return Ok(buf),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.len() + n > buf.capacity() {
            let cap = (buf.len() + n).max(buf.capacity() * 2);
            let mut bigger = Zeroizing::new(Vec::with_capacity(cap));
            bigger.extend_from_slice(&buf);
            buf = bigger;
        }
        buf.extend_from_slice(&chunk[..n]);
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
        let err = CommandSpec::Shell("echo hunter2 >&2; exit 3".into())
            .run()
            .unwrap_err();
        assert!(!format!("{err} {err:?}").contains("hunter2"));
        match err {
            ResolveError::CommandFailed { program, status } => {
                assert_eq!(program, "sh");
                assert_eq!(status.code(), Some(3));
            }
            e => panic!("unexpected error: {e:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn large_command_output() {
        let s = CommandSpec::Shell("head -c 100000 /dev/zero | tr '\\0' x".into())
            .run()
            .unwrap();
        assert_eq!(s.expose_secret().len(), 100_000);
        assert!(s.expose_secret().bytes().all(|b| b == b'x'));
    }

    #[test]
    fn read_zeroizing_grows() {
        let data: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        let buf = read_zeroizing(&mut &data[..]).unwrap();
        assert_eq!(&buf[..], &data[..]);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_env_not_leaked() {
        use std::os::unix::ffi::OsStringExt;
        let value = OsString::from_vec(b"\xffhunter2".to_vec());
        let err = env_value("X", value).unwrap_err();
        assert!(matches!(err, ResolveError::EnvVarNotUtf8 { .. }));
        assert!(!format!("{err} {err:?}").contains("hunter2"));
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
            Err(ResolveError::EnvVarMissing { .. })
        ));
    }

    #[test]
    fn expands_home() {
        let home = || Some(PathBuf::from("/home/u"));
        let expand = |p: &str| expand_home(Path::new(p), home).unwrap().into_owned();
        assert_eq!(expand("~"), Path::new("/home/u"));
        assert_eq!(expand("~/"), Path::new("/home/u"));
        assert_eq!(expand("~/a/b"), Path::new("/home/u/a/b"));
        // Only a whole leading `~` component is expanded.
        assert_eq!(expand("~user/a"), Path::new("~user/a"));
        assert_eq!(expand("a/~/b"), Path::new("a/~/b"));
        assert_eq!(expand("/abs/~"), Path::new("/abs/~"));
        assert_eq!(expand("rel"), Path::new("rel"));
    }

    #[test]
    fn home_unknown() {
        for home in [None, Some(PathBuf::new())] {
            assert!(matches!(
                expand_home(Path::new("~/a"), || home),
                Err(ResolveError::HomeDirMissing)
            ));
        }
        // Paths without `~` don't need a home directory.
        assert!(expand_home(Path::new("a"), || None).is_ok());
    }

    #[test]
    fn missing_file() {
        assert!(matches!(
            TaggedSecret::File("/nonexistent/serde-secret".into()).resolve(),
            Err(ResolveError::File { .. })
        ));
    }
}
