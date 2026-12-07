//! Where Psiphon's network lives, and the keys that prove a server list came
//! from it.
//!
//! A Psiphon client owns no servers. It downloads a published list and accepts
//! it only if the signatures verify. Two keys are involved and they are not
//! interchangeable:
//!
//! * the list key (RSA 4096) signs the downloaded envelope — the bytes of the
//!   `data` field of `{"data", "signature", "signingPublicKeyDigest"}`;
//! * the entry key (Ed25519) signs each server entry inside that envelope, and
//!   the first eight bytes of every entry's signature are
//!   `SHA-256(entry key)[..8]`, which is how an entry names the key that signed
//!   it.
//!
//! Both are constants of the network, not secrets of a user, and a client that
//! uses the wrong one never connects — in a way that looks exactly like being
//! censored. So they are pinned here with their sources instead of guessed, and
//! never fetched from the same network they are meant to authenticate.
//!
//! Cross-checked 2026-12-07 against the live list and two published client
//! configs (`bia-pain-bache/BPB-VPN`, `rezakhosh78/SIMORGH`), which agree byte
//! for byte: the list key decodes to a 548-byte DER `SubjectPublicKeyInfo`
//! holding an RSA 4096-bit modulus, and the entry key's key id matches the
//! prefix of every one of the 423 entries in the list published that day.
//!
//! What the wire format looks like, because none of it is obvious: the body at
//! [`REMOTE_SERVER_LIST_URL`] is zlib-compressed (not gzip, and with no
//! `Content-Encoding` header), and inflating it gives the JSON envelope above.
//! Its `data` field is hex, and hex-decoding that gives 423 entries laid end to
//! end, each preceded by the literal marker `0 0 0 0 ` and followed by a JSON
//! object. [`crate::tactics::decode_server_list`] does not yet unwrap that
//! envelope, so this module pins the values while the parser catches up.

/// Where the network publishes its out-of-band server list. The doubled slash
/// is Psiphon's, and is kept byte for byte because the URL is used as given.
pub const REMOTE_SERVER_LIST_URL: &str =
    "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";

/// The base64 DER `SubjectPublicKeyInfo` (RSA 4096) that signs the downloaded
/// list envelope. Psiphon calls this `RemoteServerListSignaturePublicKey`.
pub const REMOTE_SERVER_LIST_SIGNATURE_PUBLIC_KEY: &str = concat!(
    "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH",
    "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5",
    "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot",
    "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6",
    "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G",
    "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O",
    "geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8",
    "u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz",
    "31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal",
    "KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
);

/// The base64 Ed25519 public key (32 bytes) that signs each server entry.
/// Psiphon calls this `ServerEntrySignaturePublicKey`.
pub const SERVER_ENTRY_SIGNATURE_PUBLIC_KEY: &str = "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=";

/// The eight-byte key id every entry's signature starts with, i.e.
/// `SHA-256(SERVER_ENTRY_SIGNATURE_PUBLIC_KEY)[..8]` in hex. Pinning it turns a
/// wrong entry key into a test failure here instead of a network that silently
/// never connects.
pub const SERVER_ENTRY_KEY_ID: &str = "4cc2d819b0177f51";

/// The handshake's `PropagationChannelId`: Psiphon's own value for a client
/// that is not distributed by a partner.
pub const PROPAGATION_CHANNEL_ID: &str = "FFFFFFFFFFFFFFFF";

/// The handshake's `SponsorId`; the placeholder means "no sponsor".
pub const SPONSOR_ID: &str = "FFFFFFFFFFFFFFFF";

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// The list URL is the network's own S3 path. A typo here is a client that
    /// silently never finds a server, so pin the shape, not just the text.
    #[test]
    fn the_list_url_is_the_networks_s3_path() {
        assert!(REMOTE_SERVER_LIST_URL.starts_with("https://s3.amazonaws.com//psiphon/"));
        assert!(REMOTE_SERVER_LIST_URL.ends_with("/server_list_compressed"));
    }

    /// The list key must decode as a DER SubjectPublicKeyInfo for RSA, not
    /// merely be a long string: a wrong key fails closed at connect time,
    /// where it is indistinguishable from being blocked.
    #[test]
    fn the_pinned_list_key_decodes_as_an_rsa_subject_public_key_info() {
        use base64::Engine as _;
        let der = base64::engine::general_purpose::STANDARD
            .decode(REMOTE_SERVER_LIST_SIGNATURE_PUBLIC_KEY)
            .expect("the pinned list key is valid base64");
        assert_eq!(der.len(), 548, "RSA 4096 SPKI is 548 bytes");
        // SEQUENCE, length 0x0220, AlgorithmIdentifier, rsaEncryption OID.
        assert_eq!(
            &der[..12],
            &[0x30, 0x82, 0x02, 0x20, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86],
            "not a SubjectPublicKeyInfo with rsaEncryption"
        );
    }

    /// The entry key is only useful if it is the key the published entries were
    /// signed with, and that is what the key id says: every real entry carries
    /// `SHA-256(entry key)[..8]` as the first eight bytes of its signature.
    #[test]
    fn the_pinned_entry_key_id_matches_the_entries() {
        use base64::Engine as _;
        let key = base64::engine::general_purpose::STANDARD
            .decode(SERVER_ENTRY_SIGNATURE_PUBLIC_KEY)
            .expect("the pinned entry key is valid base64");
        assert_eq!(key.len(), 32, "an Ed25519 public key is 32 bytes");
        assert_eq!(hex::encode(&Sha256::digest(&key)[..8]), SERVER_ENTRY_KEY_ID);
    }

    /// Both identifiers are Psiphon's 16-hex-character placeholders; the
    /// handshake validates their shape before anything else.
    #[test]
    fn the_identifiers_are_sixteen_hex_characters() {
        for value in [PROPAGATION_CHANNEL_ID, SPONSOR_ID] {
            assert_eq!(value.len(), 16);
            assert!(value.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }
}
