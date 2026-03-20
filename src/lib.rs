use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use wasm_bindgen::JsValue;
use worker::*;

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
        nonce,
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

#[event(fetch)]
async fn fetch(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    if req.path() != "/receive_sms" {
        return Response::error("Not found", 404);
    }
    if req.method() != Method::Post {
        return Response::error("Method not allowed", 405);
    }

    let auth_token = env.secret("PLIVO_AUTH_TOKEN")?.to_string();

    let host = req.headers().get("host")?.unwrap_or_default();
    let original_url = format!("https://{}{}", host, req.path());
    let signature = req.headers().get("X-Plivo-Signature-V2")?.unwrap_or_default();
    let nonce = req.headers().get("X-Plivo-Signature-V2-Nonce")?.unwrap_or_default();

    if !validate_signature_v2(&original_url, &nonce, &signature, &auth_token) {
        return Response::error("Unauthorized", 401);
    }

    let form = req.form_data().await?;

    let extract = |key: &str| -> Option<String> {
        form.get(key).and_then(|v| match v {
            FormEntry::Field(s) => Some(s),
            _ => None,
        })
    };

    let (Some(message_uuid), Some(from), Some(to), Some(text)) =
        (extract("MessageUUID"), extract("From"), extract("To"), extract("Text"))
    else {
        return Response::error("Missing required fields", 400);
    };

    let received_at = js_sys::Date::new_0().to_iso_string().as_string().unwrap_or_default();

    let db = env.d1("DB")?;
    db.prepare("INSERT INTO messages (id, from_number, to_number, text, received_at) VALUES (?, ?, ?, ?, ?)")
        .bind(&[
            JsValue::from_str(&message_uuid),
            JsValue::from_str(&from),
            JsValue::from_str(&to),
            JsValue::from_str(&text),
            JsValue::from_str(&received_at),
        ])?
        .run()
        .await?;

    Response::ok("Message received")
}
