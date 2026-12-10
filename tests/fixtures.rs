//! Loads every fixture in `tests/fixtures/` and checks that all variants resolve.
//!
//! `SERDE_SECRET_FIXTURE_ENV` is set in `.cargo/config.toml`, and the `file`
//! paths are relative to the crate root, which is cargo's cwd for tests.

use std::path::Path;

use serde::Deserialize;
use serde_secret::{ExposeSecret, Secret};

#[derive(Deserialize)]
struct Config {
    literal: Secret,
    env: Secret,
    file: Secret,
    command_shell: Secret,
    command_argv: Secret,
}

fn load(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn check(cfg: Config) {
    assert_eq!(cfg.literal.expose_secret(), "from-literal");
    assert_eq!(cfg.env.expose_secret(), "from-env");
    assert_eq!(cfg.file.expose_secret(), "from-file");
    assert_eq!(cfg.command_shell.expose_secret(), "from-shell");
    assert_eq!(cfg.command_argv.expose_secret(), "from-argv");
}

#[test]
fn json() {
    check(serde_json::from_str(&load("config.json")).unwrap());
}

#[test]
fn toml() {
    check(toml::from_str(&load("config.toml")).unwrap());
}

#[test]
fn yaml() {
    check(serde_yaml_ng::from_str(&load("config.yaml")).unwrap());
}

#[test]
fn yaml_tagged() {
    check(serde_yaml_ng::from_str(&load("config.tagged.yaml")).unwrap());
}
