use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

fn compute_signature_v2(auth_token: &str, uri: &str, nonce: &str) -> String {
    let parsed = url::Url::parse(uri).expect("invalid URL");
    let path = parsed.path();
    let path = if path == "/" && !uri.ends_with('/') {
        ""
    } else {
        path
    };
    let host = match parsed.port() {
        Some(port) => format!("{}:{}", parsed.host_str().unwrap_or(""), port),
        None => parsed.host_str().unwrap_or("").to_string(),
    };
    let message = format!("{}://{}{}{}",
        parsed.scheme(),
        host,
        path,
        nonce
    );
    let mut mac =
        HmacSha256::new_from_slice(auth_token.as_bytes()).expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

fn validate_signature_v2(uri: &str, nonce: &str, signature: &str, auth_token: &str) -> bool {
    let computed = compute_signature_v2(auth_token, uri, nonce);
    computed.as_bytes().ct_eq(signature.as_bytes()).into()
}

#[test]
fn test_basic_v2_signature() {
    let uri = "https://answer.url";
    let nonce = "12345";
    let auth_token = "my_auth_token";
    let expected = "ehV3IKhLysWBxC1sy8INm0qGoQYdYsHwuoKjsX7FsXc=";

    let computed = compute_signature_v2(auth_token, uri, nonce);
    assert_eq!(computed, expected);
    assert!(validate_signature_v2(uri, nonce, expected, auth_token));
}

#[test]
fn test_with_path() {
    let uri = "https://example.com/receive_sms";
    let nonce = "abc123";
    let auth_token = "my_auth_token";

    let sig = compute_signature_v2(auth_token, uri, nonce);
    assert!(validate_signature_v2(uri, nonce, &sig, auth_token));
}

#[test]
fn test_invalid_signature() {
    let uri = "https://answer.url";
    let nonce = "12345";
    let auth_token = "my_auth_token";
    assert!(!validate_signature_v2(uri, nonce, "wrong_signature", auth_token));
}

#[test]
fn test_trailing_slash() {
    let uri_no_slash = "https://example.com";
    let uri_slash = "https://example.com/";
    let nonce = "12345";
    let auth_token = "token";

    let sig1 = compute_signature_v2(auth_token, uri_no_slash, nonce);
    let sig2 = compute_signature_v2(auth_token, uri_slash, nonce);
    assert_ne!(sig1, sig2);
}

#[test]
fn test_port_in_host() {
    let uri_no_port = "https://example.com/path";
    let uri_with_port = "https://example.com:8080/path";
    let nonce = "12345";
    let auth_token = "token";

    let sig1 = compute_signature_v2(auth_token, uri_no_port, nonce);
    let sig2 = compute_signature_v2(auth_token, uri_with_port, nonce);
    // Port must be included — different URLs, different signatures
    assert_ne!(sig1, sig2);
}
