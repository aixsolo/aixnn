//! Verify a Tauri updater payload against its detached Minisign signature.
//!
//! This release-only binary consumes the Base64 wrappers used by Tauri's updater
//! configuration and generated `.sig` files, then verifies the exact payload
//! bytes with the same Minisign-compatible crate used by the updater runtime.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use minisign_verify::{PublicKey, Signature};
use serde_json::Value;
use std::{env, fs, path::Path};

type VerificationResult<T> = Result<T, String>;

fn usage(program: &str) -> ! {
    eprintln!("Usage: {program} <payload> <signature.sig> <tauri.conf.json>");
    std::process::exit(2);
}

fn decode_base64_utf8(value: &str, label: &str) -> VerificationResult<String> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| format!("{label} is not valid Base64"))?;
    String::from_utf8(decoded).map_err(|_| format!("{label} is not valid UTF-8"))
}

fn configured_public_key(config: &[u8]) -> VerificationResult<PublicKey> {
    let config: Value = serde_json::from_slice(config)
        .map_err(|error| format!("Tauri config is not valid JSON: {error}"))?;
    let wrapped_key = config
        .pointer("/plugins/updater/pubkey")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty())
        .ok_or_else(|| "Tauri config updater public key is missing".to_owned())?;
    let public_key = decode_base64_utf8(wrapped_key, "Tauri updater public key")?;
    PublicKey::decode(&public_key)
        .map_err(|error| format!("Tauri updater public key is invalid: {error}"))
}

fn configured_signature(wrapped_signature: &str) -> VerificationResult<Signature> {
    let wrapped_signature: String = wrapped_signature
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    if wrapped_signature.is_empty() {
        return Err("updater signature is empty".to_owned());
    }
    let signature = decode_base64_utf8(&wrapped_signature, "updater signature")?;
    Signature::decode(&signature).map_err(|error| format!("updater signature is invalid: {error}"))
}

fn verify(payload: &[u8], config: &[u8], wrapped_signature: &str) -> VerificationResult<()> {
    let public_key = configured_public_key(config)?;
    let signature = configured_signature(wrapped_signature)?;
    public_key
        .verify(payload, &signature, true)
        .map_err(|error| format!("updater signature verification failed: {error}"))
}

fn read_regular_file(path: &Path, label: &str) -> VerificationResult<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {label} {}: {error}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{label} must be a regular file: {}",
            path.display()
        ));
    }
    fs::read(path).map_err(|error| format!("cannot read {label} {}: {error}", path.display()))
}

fn run(payload: &Path, signature: &Path, config: &Path) -> VerificationResult<()> {
    let payload = read_regular_file(payload, "payload")?;
    let signature = read_regular_file(signature, "signature")?;
    let config = read_regular_file(config, "Tauri config")?;
    let signature = String::from_utf8(signature)
        .map_err(|_| "updater signature is not valid UTF-8".to_owned())?;
    verify(&payload, &config, &signature)
}

fn main() {
    let mut arguments = env::args_os();
    let program = arguments
        .next()
        .and_then(|argument| argument.into_string().ok())
        .unwrap_or_else(|| "verify_updater_signature".to_owned());
    let (Some(payload), Some(signature), Some(config), None) = (
        arguments.next(),
        arguments.next(),
        arguments.next(),
        arguments.next(),
    ) else {
        usage(&program);
    };

    if let Err(error) = run(
        Path::new(&payload),
        Path::new(&signature),
        Path::new(&config),
    ) {
        eprintln!("updater signature verification failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAYLOAD: &[u8] = b"test";
    const PUBLIC_KEY_DOCUMENT: &str = "untrusted comment: minisign public key E7620F1842B4E81F\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const SIGNATURE_DOCUMENT: &str = "untrusted comment: signature from minisign secret key\nRWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=\ntrusted comment: timestamp:1555779966\tfile:test\nQtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==";

    fn config(public_key_document: &str) -> Vec<u8> {
        serde_json::json!({
            "plugins": {
                "updater": {
                    "pubkey": STANDARD.encode(public_key_document),
                }
            }
        })
        .to_string()
        .into_bytes()
    }

    fn wrapped_signature(document: &str) -> String {
        STANDARD.encode(document)
    }

    #[test]
    fn verifies_known_valid_tauri_wrapped_signature() {
        verify(
            PAYLOAD,
            &config(PUBLIC_KEY_DOCUMENT),
            &wrapped_signature(SIGNATURE_DOCUMENT),
        )
        .expect("known nonproduction vector must verify");
    }

    #[test]
    fn rejects_changed_payload() {
        assert!(verify(
            b"Test",
            &config(PUBLIC_KEY_DOCUMENT),
            &wrapped_signature(SIGNATURE_DOCUMENT),
        )
        .is_err());
    }

    #[test]
    fn rejects_changed_signature() {
        let changed_signature = SIGNATURE_DOCUMENT.replacen(
            "QtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==",
            "AtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==",
            1,
        );
        assert!(verify(
            PAYLOAD,
            &config(PUBLIC_KEY_DOCUMENT),
            &wrapped_signature(&changed_signature),
        )
        .is_err());
    }

    #[test]
    fn rejects_changed_trusted_comment() {
        let changed_signature = SIGNATURE_DOCUMENT.replacen(
            "trusted comment: timestamp:1555779966\tfile:test",
            "trusted comment: timestamp:1555779967\tfile:test",
            1,
        );
        assert!(verify(
            PAYLOAD,
            &config(PUBLIC_KEY_DOCUMENT),
            &wrapped_signature(&changed_signature),
        )
        .is_err());
    }

    #[test]
    fn rejects_wrong_public_key() {
        let mut public_key = STANDARD
            .decode("RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3")
            .expect("test public key must decode");
        let final_byte = public_key
            .last_mut()
            .expect("test public key must not be empty");
        *final_byte ^= 1;
        let wrong_public_key = format!(
            "untrusted comment: purpose-made wrong test key\n{}",
            STANDARD.encode(public_key)
        );
        assert!(verify(
            PAYLOAD,
            &config(&wrong_public_key),
            &wrapped_signature(SIGNATURE_DOCUMENT),
        )
        .is_err());
    }

    #[test]
    fn rejects_malformed_base64_wrapper() {
        assert!(verify(PAYLOAD, &config(PUBLIC_KEY_DOCUMENT), "not Base64!").is_err());
    }

    #[test]
    fn rejects_malformed_embedded_minisign_data() {
        assert!(verify(
            PAYLOAD,
            &config("not a Minisign public key"),
            &wrapped_signature(SIGNATURE_DOCUMENT),
        )
        .is_err());
    }

    #[test]
    fn rejects_missing_updater_public_key() {
        let config = br#"{"plugins":{"updater":{}}}"#;
        assert!(verify(PAYLOAD, config, &wrapped_signature(SIGNATURE_DOCUMENT)).is_err());
    }
}
