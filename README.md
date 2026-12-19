# serde-secret

Load secrets in config files from a literal, an env var, a file, or a command. The value is resolved during deserialization and stored as a [`secrecy::SecretString`](https://docs.rs/secrecy).

```rust
use serde::Deserialize;
use serde_secret::{ExposeSecret, Secret};

#[derive(Deserialize)]
struct Config {
    password: Secret,
}

let cfg: Config = toml::from_str(r#"password = { env = "DB_PASSWORD" }"#)?;
cfg.password.expose_secret();
```

See [`examples/config.rs`](examples/config.rs) (`cargo run --example config`).

## Sources

```toml
password = "hunter2"                             # literal
password = { env = "DB_PASSWORD" }               # environment variable
password = { file = "/run/secrets/db" }          # file contents
password = { command = "pass show db" }          # sh -c (cmd /C on Windows)
password = { command = ["pass", "show", "db"] }  # exec directly, no shell
```

YAML tags work too: `password: !env DB_PASSWORD`.

A single trailing `\n` / `\r\n` is stripped from file and command output. Commands get no stdin, and their stderr is passed through to the parent process's stderr (it isn't captured into errors, since it may contain secrets); a non-zero exit is an error.

A leading `~` or `~/` in a `file` path expands to the current user's home directory (`~user` isn't supported). Other relative `file` paths are resolved against the process's current working directory, not the config file's directory. To resolve them against the config file's directory instead, see [Deferred resolution](#deferred-resolution).

Literals must be strings. Unquoted numbers and booleans (`password: 0x1F`) are rejected, because the parser has already normalized them (YAML turns `0x1F` into `31` and `1.50` into `1.5`).

## Recipes

Most secret managers have a CLI that prints a secret to stdout, so they work through `command`:

```toml
# macOS Keychain
password = { command = ["security", "find-generic-password", "-s", "db", "-w"] }

# Linux Secret Service (GNOME Keyring / KWallet)
password = { command = ["secret-tool", "lookup", "service", "db"] }

# systemd credentials (LoadCredential= / SetCredentialEncrypted=)
password = { command = ["systemd-creds", "cat", "db"] }

# 1Password
password = { command = ["op", "read", "op://Private/db/password"] }

# Bitwarden, via rbw (the official `bw` CLI needs BW_SESSION set)
password = { command = ["rbw", "get", "db"] }

# HashiCorp Vault
password = { command = ["vault", "kv", "get", "-field=password", "secret/db"] }
```

Commands get no stdin, so the tool must be able to unlock without reading a password from it. Tools that unlock through a GUI or an agent (Keychain dialogs, 1Password app integration, `rbw-agent`, `gpg-agent`) work; tools that prompt on stdin don't. In headless environments (systemd units, SSH sessions, containers) GUI prompts aren't available either, so use the tool's non-interactive auth, such as a 1Password service account token.

## Deferred resolution

Use `SecretSource` instead of `Secret` and call `.resolve()` when you need the value.

To resolve relative `file` paths against the config file's directory rather than the working directory, call `.resolve_relative_to(dir)` instead:

```rust
let path = Path::new("/etc/app/config.toml");
let cfg: Config = toml::from_str(&std::fs::read_to_string(path)?)?;
let password = cfg.password.resolve_relative_to(path.parent().unwrap())?;
```

## Zeroization

The final `SecretString` is zeroized on drop, and intermediate buffers this crate creates are wiped. Buffers held by the format parser itself (e.g. `toml`, `serde_json`) are outside this crate's control.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this crate by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
