//! Go-oracle interoperability and deterministic runtime wiring checks.
use zero_core::{Address, Destination};

fn outbound(entry: serde_json::Value, protocol: &str) -> zero_config::Outbound {
    zero_config::parse_config(&serde_json::json!({
        "outbounds": [{
            "tag": "psiphon",
            "protocol": "psiphon",
            "settings": {
                "serverEntries": [entry],
                "protocols": [protocol],
                "establishTimeoutSeconds": 5,
            }
        }]
    }))
    .expect("native configuration parses")
    .0
    .outbounds[0]
        .clone()
}

#[cfg(not(feature = "psiphon"))]
#[tokio::test]
async fn a_build_without_psiphon_support_says_so() {
    let config = outbound(
        serde_json::json!({
            "ipAddress":"127.0.0.1", "sshPort":1, "sshHostKey":"AAAA",
            "sshPassword":"fixture", "capabilities":["SSH"],
        }),
        "SSH",
    );
    let target = Destination::tcp(Address::domain("test.invalid"), 80);
    let error = zero_runtime::outbound::connect(&config, &target)
        .await
        .err()
        .unwrap();
    assert!(
        error.to_string().contains("without Psiphon support"),
        "{error}"
    );
}

#[cfg(feature = "psiphon")]
#[tokio::test]
async fn the_runtime_reuses_a_local_psiphon_tunnel_after_a_stream_is_dropped() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zero_psiphon::mock::{serve, MockOptions};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut message = [0; 4];
            stream.read_exact(&mut message).await.unwrap();
            stream.write_all(&message).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let mock = serve(origin, MockOptions::ossh("zero-psiphon-runtime-fixture")).await;
    let config = outbound(mock.entry.to_value(), "OSSH");
    let target = Destination::tcp(Address::parse_host(&origin.ip().to_string()), origin.port());

    tokio::time::timeout(Duration::from_secs(12), async {
        for payload in [b"one!", b"two!"] {
            let mut stream = zero_runtime::outbound::connect(&config, &target)
                .await
                .unwrap();
            stream.write_all(payload).await.unwrap();
            let mut answer = [0; 4];
            stream.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, payload);
            drop(stream);
        }
        origin_task.await.unwrap();
    })
    .await
    .expect("bounded runtime test");
    assert_eq!(mock.channels_opened.load(Ordering::Relaxed), 2);
    assert_eq!(mock.sessions_authenticated.load(Ordering::Relaxed), 1);
}

#[cfg(feature = "psiphon")]
#[tokio::test]
#[ignore = "requires an upstream Psiphon server and HTTP origin on loopback"]
async fn tls_ossh_against_the_upstream_server_through_runtime() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let path = std::env::var("ZERO_PSIPHON_SERVER_ENTRY").expect("set local oracle entry");
    let entry = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let target = std::env::var("ZERO_PSIPHON_TARGET").expect("set local oracle HTTP origin");
    let (host, port) = target.rsplit_once(':').expect("host:port");
    assert_eq!(host, "127.0.0.1", "the oracle origin must be loopback");
    let target = Destination::tcp(Address::parse_host(host), port.parse().unwrap());
    let config = outbound(entry, "TLS-OSSH");
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let mut stream = zero_runtime::outbound::connect(&config, &target)
            .await
            .unwrap();
        stream
            .write_all(b"GET /marker.txt HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut bytes = Vec::new();
        stream.take(4096).read_to_end(&mut bytes).await.unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("psiphon-harness-marker"));
    })
    .await
    .expect("bounded oracle test");
}
