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

A single trailing `\n` / `\r\n` is stripped from file and command output. Commands get no stdin; a non-zero exit is an error that includes stderr.

## Deferred resolution

Use `SecretSource` instead of `Secret` and call `.resolve()` when you need the value.

## Zeroization

The final `SecretString` is zeroized on drop, and intermediate buffers this crate creates are wiped. Buffers held by the format parser itself (e.g. `toml`, `serde_json`) are outside this crate's control.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this crate by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
