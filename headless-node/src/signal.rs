//! Rendezvous direct-offer consent receipt signing shared with `aixnn-cli serve`.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use uuid::Uuid;

/// Signs a native consent receipt (`direct_offer_ack` or `direct_offer_reject`) bound
/// to the device installation proof, session ID, and decision.
pub fn offer_decision(proof: &str, session: Uuid, reason: Option<&'static str>) -> Value {
    let (kind, decision) = if reason.is_none() {
        ("direct_offer_ack", "allow")
    } else {
        ("direct_offer_reject", "reject")
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(proof.as_bytes())
        .expect("HMAC accepts keys of arbitrary size");
    mac.update(format!("aixnn-consent-v1\n{session}\n{decision}").as_bytes());
    json!({
        "type": kind,
        "direct_session_id": session,
        "consent_receipt": URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()),
        "reason": reason,
    })
}
