//! insecure crypto", and ~14:4x "please dude i was clear".
//!
//! The law: two endpoints of the house agree their keys by ML-KEM-1024 alone (FIPS 203, its highest parameter set, category 5; TLS 1.3 code point
//! 0x0202), on every path, home and away. No elliptic curve, no hybrid, no classical fallback between the house's peers, and nothing that weakens it.
//!
//! How, on iroh 1.3: the endpoint's one rustls provider is also its relay link's TLS (iroh-1.3.0 src/endpoint.rs:259-262 hands `crypto_provider` to
//! `CaTlsConfig::client_config`, iroh-relay-1.3.0 src/tls.rs:204), and iroh offers no seam to give the relay link a provider of its own. A provider holding
//! ML-KEM-1024 alone would cut the relay link wherever a relay's TLS front does not offer it. So `provider()` lists ML-KEM-1024 FIRST, and after it the
//! aws-lc-rs groups a relay's TLS front may need, for the relay link alone; and `KeysGate`, on every endpoint of the house, closes every peer connection,
//! incoming and outgoing, whose handshake agreed anything but ML-KEM-1024, before any door, stream or datagram sees it. Two endpoints of the house always
//! agree ML-KEM-1024: the dialer sends its share first, and every door lists it first.
//!
//! What a connection agreed is read off its own handshake: iroh `Connection::handshake_data()` (iroh-1.3.0 src/endpoint/connection.rs:1080) downcast to
//! noq-proto's `HandshakeData`, whose `negotiated_key_exchange_group` is rustls's (noq-proto-1.3.0 src/crypto/rustls.rs:54-69, :269).

use std::sync::Arc;

use iroh::endpoint::{AfterHandshakeOutcome, Connection, EndpointHooks};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::NamedGroup;
use serde_json::{json, Value};

/// The house's key exchange: ML-KEM-1024 alone.
pub const THE_GROUP: NamedGroup = NamedGroup::MLKEM1024;
/// Its name in the words every line says.
pub const THE_NAME: &str = "ML-KEM-1024";
/// The QUIC application close code of a peer connection refused for its key exchange (beside the gates' NOT_A_PEER and the road's AWAY).
pub const KEYS_REFUSED: u32 = 0x4b45;
/// How every refusal's words begin (a dialer's hold recognises them by it as well as by the code).
pub const REFUSED_PREFIX: &str = "key exchange refused";

/// THE one provider of every iroh endpoint of the house: rustls's aws-lc-rs, ML-KEM-1024 first, then the provider's own groups, which only the relay
/// link's TLS may agree (between the house's peers `KeysGate` refuses them). Its ciphers and signature algorithms are the provider's own (the same three
/// TLS 1.3 suites as ring's). Nothing else in the house constructs a provider for an endpoint.
pub fn provider() -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    let mut groups: Vec<&'static dyn SupportedKxGroup> = vec![aws_lc_rs::kx_group::MLKEM1024];
    groups.extend(p.kx_groups.iter().copied().filter(|g| g.name() != THE_GROUP));
    p.kx_groups = groups;
    Arc::new(p)
}

/// The group this connection's handshake agreed, read off its handshake data; None before the handshake completed.
pub fn agreed(conn: &Connection) -> Option<NamedGroup> {
    conn.handshake_data()?.downcast::<noq_proto::crypto::rustls::HandshakeData>().ok()?.negotiated_key_exchange_group
}

/// Whether an agreed group is the house's law.
pub fn is_the_law(g: Option<NamedGroup>) -> bool { g == Some(THE_GROUP) }

/// The words for an agreed group, as every connection's line says them.
pub fn words_of(g: Option<NamedGroup>) -> String {
    match g {
        Some(g) if g == THE_GROUP => format!("keys: {THE_NAME} (post-quantum)"),
        Some(g) => format!("keys: {g:?} (refused: not the house's post-quantum key exchange)"),
        None => "keys: not read (no handshake data)".into(),
    }
}

/// The words for this connection.
pub fn word(conn: &Connection) -> String { words_of(agreed(conn)) }

/// The refusal's words, the close reason a far program reads: what was agreed, and what to do.
pub fn refusal(g: Option<NamedGroup>) -> String {
    let g = g.map(|g| format!("{g:?}")).unwrap_or_else(|| "no group".into());
    format!("{REFUSED_PREFIX}: {g} agreed; the house takes {THE_NAME} only. The far program runs a build without the house's post-quantum key exchange: it must take the current release")
}

/// The same, said by a dialer whose own gate refused the connection (the far door agreed something else): iroh hands the dialer no reason then.
pub fn refusal_here() -> String {
    format!("{REFUSED_PREFIX}: the far door did not agree {THE_NAME}. It runs a build without the house's post-quantum key exchange: it must take the current release")
}

/// What a door says of its keys at its start and in its word on the Nest.
pub fn offer_line() -> String { format!("{THE_NAME} only (post-quantum); a peer on any other key exchange is refused") }
pub fn offer_word() -> Value { json!({ "agrees": THE_NAME, "others": "refused" }) }

/// How a refusal is said: a program's own once-a-key line (harmony-iroh's `say_once`); None: to stderr.
pub type Say = fn(&str, &str);

/// The law at the handshake, on every endpoint of the house, both ways: a peer connection that agreed anything but ML-KEM-1024 is closed with
/// KEYS_REFUSED and the words of `refusal`, before any door or dialer sees it. It is installed FIRST, so no gate after it says such a peer admitted.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeysGate { pub say: Option<Say> }
impl KeysGate {
    pub fn saying(say: Say) -> Self { Self { say: Some(say) } }
}
impl EndpointHooks for KeysGate {
    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        let g = agreed(conn);
        if is_the_law(g) { return AfterHandshakeOutcome::accept(); }
        let why = refusal(g);
        let line = format!("refused {} on {}: {why}", conn.remote_id().fmt_short(), String::from_utf8_lossy(conn.alpn()));
        match self.say { Some(say) => say(&format!("keys refused {}", conn.remote_id()), &line), None => eprintln!("{line}") }
        AfterHandshakeOutcome::Reject { error_code: KEYS_REFUSED.into(), reason: why.into_bytes() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_provider_lists_ml_kem_1024_first_and_its_ciphers_are_rings() {
        let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names[0], NamedGroup::MLKEM1024);
        assert_eq!(names.iter().filter(|n| **n == NamedGroup::MLKEM1024).count(), 1);
        let tls13 = |p: &CryptoProvider| p.cipher_suites.iter().filter(|s| s.tls13().is_some()).map(|s| s.suite()).collect::<Vec<_>>();
        assert_eq!(tls13(&provider()), tls13(&rustls::crypto::ring::default_provider()));
    }
    #[test]
    fn only_ml_kem_1024_is_the_law() {
        assert!(is_the_law(Some(NamedGroup::MLKEM1024)));
        for g in [NamedGroup::X25519, NamedGroup::X25519MLKEM768, NamedGroup::MLKEM768, NamedGroup::secp256r1] { assert!(!is_the_law(Some(g)), "{g:?}"); }
        assert!(!is_the_law(None));
    }
    #[test]
    fn the_words_say_what_was_agreed_and_what_to_do() {
        assert_eq!(words_of(Some(NamedGroup::MLKEM1024)), "keys: ML-KEM-1024 (post-quantum)");
        assert!(words_of(Some(NamedGroup::X25519)).contains("refused"));
        let r = refusal(Some(NamedGroup::X25519MLKEM768));
        assert!(r.starts_with("key exchange refused: X25519MLKEM768 agreed; the house takes ML-KEM-1024 only.") && r.ends_with("it must take the current release"), "{r}");
        assert!(refusal_here().starts_with(REFUSED_PREFIX));
        assert_eq!(offer_line(), "ML-KEM-1024 only (post-quantum); a peer on any other key exchange is refused");
        assert_eq!(offer_word()["agrees"], "ML-KEM-1024");
    }
}
