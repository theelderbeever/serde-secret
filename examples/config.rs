//! Load a config with secrets from several sources.
//!
//! ```sh
//! cargo run --example config
//! cargo run --example config -- path/to/config.toml
//! ```

use serde::Deserialize;
use serde_secret::{ExposeSecret, Secret, SecretSource};

const DEFAULT_CONFIG: &str = r#"
[database]
host = "localhost"
password = "hunter2"

[api]
# Any env var works; USER is set in most shells.
token = { env = "USER" }

[signing]
key = { command = ["echo", "pretend-this-came-from-a-vault"] }

[backup]
# Resolved only when needed, so a slow or interactive command doesn't run at startup.
passphrase = { command = "echo deferred" }
"#;

#[derive(Debug, Deserialize)]
struct Config {
    database: Database,
    api: Api,
    signing: Signing,
    backup: Backup,
}

#[derive(Debug, Deserialize)]
struct Database {
    host: String,
    password: Secret,
}

#[derive(Debug, Deserialize)]
struct Api {
    token: Secret,
}

#[derive(Debug, Deserialize)]
struct Signing {
    key: Secret,
}

#[derive(Debug, Deserialize)]
struct Backup {
    passphrase: SecretSource,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let text = match std::env::args().nth(1) {
        Some(path) => std::fs::read_to_string(path)?,
        None => DEFAULT_CONFIG.to_owned(),
    };

    // Env vars are read and commands run here; failures are parse errors.
    let config: Config = toml::from_str(&text)?;

    // Debug output redacts every secret.
    println!("{config:#?}\n");

    println!("database.host     = {}", config.database.host);
    println!(
        "database.password = {}",
        config.database.password.expose_secret()
    );
    println!("api.token         = {}", config.api.token.expose_secret());
    println!("signing.key       = {}", config.signing.key.expose_secret());

    let passphrase = config.backup.passphrase.resolve()?;
    println!("backup.passphrase = {}", passphrase.expose_secret());

    Ok(())
}
