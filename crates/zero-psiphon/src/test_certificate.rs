//! A self-signed certificate for the crate's own TLS test servers.
//!
//! TLS-OSSH's outer certificate is not used for authentication; the pinned
//! inner SSH host key authenticates the tunnel. Fronted HTTPS is tested
//! separately with a locally trusted, hostname-checked certificate.
//!
//! This certificate is test material and nothing else. It is not a secret:
//! the private key is in this file on purpose, so that the tests are
//! reproducible and need no build-time tooling.

/// A self-signed P-256 certificate, DER, base64.
pub const CERTIFICATE_DER: &str = "\
MIIBqjCCAVGgAwIBAgIUJ/6rwHHd6VFEEy83OETaqFAg9EIwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRemVyby1wc2lwaG9uLXRlc3Qw\
HhcNMjYxMDE5MjI1OTQ1WhcNNDYxMDE0MjI1OTQ1WjAcMRowGAYDVQQDDBF6ZXJvLXBzaXBob24tdGVzdDBZMBMGByqGSM49AgEGCCqG\
SM49AwEHA0IABPtQHXTfakIRvN96m2kSSWNyJNRviPMwbw99S2Sr1oKbkegYS8trqpG2ojuKHq7JQZ5YGB6wce53iZPd9n1aaaWjcTBv\
MB0GA1UdDgQWBBTkD/uttxVN+cMzvbVzCIVTdR7KVTAfBgNVHSMEGDAWgBTkD/uttxVN+cMzvbVzCIVTdR7KVTAPBgNVHRMBAf8EBTAD\
AQH/MBwGA1UdEQQVMBOCEXplcm8tcHNpcGhvbi10ZXN0MAoGCCqGSM49BAMCA0cAMEQCIFpL29nKOTvtnuggWUxFQU0/077fTiwhdQrN\
MS4fBanzAiBOi9Hc3RXImg33yBnRmM95+5nR02Mu5SGAjuDrCCUSKQ==";

/// The PKCS#8 private key for [`CERTIFICATE_DER`], DER, base64.
pub const PRIVATE_KEY_DER: &str = "\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgIgCOQ8iLigeQN2LNgICI/fH4f+8iftjEil6mYYxVaoyhRANCAAT7UB10\
32pCEbzfeptpEkljciTUb4jzMG8PfUtkq9aCm5HoGEvLa6qRtqI7ih6uyUGeWBgesHHud4mT3fZ9Wmml";
