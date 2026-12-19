use std::io::Write;

use serde::Deserialize;
use serde_secret::{ExposeSecret, Secret, SecretSource};

#[derive(Deserialize)]
struct Config {
    password: Secret,
}

fn toml_cfg(value: &str) -> Result<Config, toml::de::Error> {
    toml::from_str(&format!("password = {value}"))
}

#[test]
fn literal() {
    let cfg = toml_cfg(r#""hunter2""#).unwrap();
    assert_eq!(cfg.password.expose_secret(), "hunter2");

    let cfg: Config = serde_json::from_str(r#"{"password":"hunter2"}"#).unwrap();
    assert_eq!(cfg.password.expose_secret(), "hunter2");
}

#[test]
fn env() {
    // Set in `.cargo/config.toml`.
    let cfg = toml_cfg(r#"{ env = "SERDE_SECRET_TEST_ENV" }"#).unwrap();
    assert_eq!(cfg.password.expose_secret(), "from-env");
}

#[test]
fn missing_env_is_deserialize_error() {
    let err = toml_cfg(r#"{ env = "SERDE_SECRET_TEST_UNSET" }"#)
        .err()
        .expect("should fail");
    assert!(err.to_string().contains("SERDE_SECRET_TEST_UNSET"), "{err}");
}

#[test]
fn file() {
    let path = std::env::temp_dir().join(format!("serde-secret-test-{}", std::process::id()));
    std::fs::File::create(&path)
        .unwrap()
        .write_all(b"from-file\r\n")
        .unwrap();
    let cfg: Config = serde_json::from_value(serde_json::json!({
        "password": { "file": path }
    }))
    .unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(cfg.password.expose_secret(), "from-file");
}

#[test]
fn command_argv() {
    let cfg = toml_cfg(r#"{ command = ["echo", "from-argv"] }"#).unwrap();
    assert_eq!(cfg.password.expose_secret(), "from-argv");
}

#[cfg(unix)]
#[test]
fn command_shell() {
    let cfg = toml_cfg(r#"{ command = "echo from-shell | tr a-z A-Z" }"#).unwrap();
    assert_eq!(cfg.password.expose_secret(), "FROM-SHELL");
}

#[test]
fn unknown_tag_rejected() {
    assert!(toml_cfg(r#"{ vault = "x" }"#).is_err());
}

#[test]
fn debug_is_redacted() {
    let cfg = toml_cfg(r#""hunter2""#).unwrap();
    assert!(!format!("{:?}", cfg.password).contains("hunter2"));

    let src: SecretSource = serde_json::from_str(r#""hunter2""#).unwrap();
    assert!(!format!("{src:?}").contains("hunter2"));
}

#[test]
fn deferred_resolution() {
    let src: SecretSource = serde_json::from_str(r#"{"command":["echo","later"]}"#).unwrap();
    assert_eq!(src.resolve().unwrap().expose_secret(), "later");
}

#[test]
fn unknown_tag_error_names_valid_tags() {
    let err = toml_cfg(r#"{ vault = "x" }"#).err().expect("should fail");
    let msg = err.to_string();
    assert!(msg.contains("vault") && msg.contains("env"), "{msg}");
}

#[test]
fn wrong_type_error_is_descriptive() {
    let err = toml_cfg("[1]").err().expect("should fail");
    assert!(err.to_string().contains("a secret string"), "{err}");
}

#[test]
fn unquoted_scalars_rejected_without_echoing_value() {
    // JSON rather than TOML: `toml` errors quote the offending source line,
    // which is outside this crate's control.
    for v in ["123456", "true", "1.5"] {
        let err = serde_json::from_str::<Config>(&format!(r#"{{"password":{v}}}"#))
            .err()
            .expect("should fail");
        let msg = err.to_string();
        assert!(msg.contains("quote it"), "{msg}");
        assert!(!msg.contains(v), "{msg}");
    }

    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct Y {
        password: Secret,
    }
    let err = serde_yaml_ng::from_str::<Y>("password: 0x1F").unwrap_err();
    assert!(err.to_string().contains("quote it"), "{err}");
}

#[test]
fn owned_and_borrowed_literals() {
    // serde_json hands out a borrowed str when there are no escapes...
    let a: SecretSource = serde_json::from_str(r#""plain""#).unwrap();
    // ...and an owned String when it has to unescape.
    let b: SecretSource = serde_json::from_str(r#""esc\"aped""#).unwrap();
    assert_eq!(a.resolve().unwrap().expose_secret(), "plain");
    assert_eq!(b.resolve().unwrap().expose_secret(), "esc\"aped");
}

#[test]
fn multiple_tags_rejected() {
    assert!(toml_cfg(r#"{ env = "A", file = "/b" }"#).is_err());
}

#[test]
fn resolve_relative_to_base_dir() {
    let dir = std::env::temp_dir().join(format!("serde-secret-rel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("db"), "from-base\n").unwrap();

    let src: SecretSource = serde_json::from_str(r#"{"file":"db"}"#).unwrap();
    let rel = src.resolve_relative_to(&dir);

    // Absolute paths ignore the base.
    let abs: SecretSource =
        serde_json::from_value(serde_json::json!({ "file": dir.join("db") })).unwrap();
    let abs = abs.resolve_relative_to(std::path::Path::new("/nonexistent"));

    // Without a base, the same relative path is looked up in the cwd.
    let cwd: SecretSource = serde_json::from_str(r#"{"file":"db"}"#).unwrap();
    let cwd = cwd.resolve();

    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(rel.unwrap().expose_secret(), "from-base");
    assert_eq!(abs.unwrap().expose_secret(), "from-base");
    assert!(cwd.is_err());
}

#[test]
fn file_tilde_expands_to_home() {
    let home = std::env::home_dir().expect("home dir");
    let name = format!("serde-secret-no-such-file-{}", std::process::id());

    // `~/...` is absolute after expansion, so a base dir doesn't apply.
    let src: SecretSource =
        serde_json::from_value(serde_json::json!({ "file": format!("~/{name}") })).unwrap();
    match src.resolve_relative_to(std::path::Path::new("/nonexistent")) {
        Err(serde_secret::ResolveError::File { path, .. }) => assert_eq!(path, home.join(&name)),
        other => panic!("unexpected result: {other:?}"),
    }
}
