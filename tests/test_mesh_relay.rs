//! HTTP relay fallback: loopback only. No STUN, GPU, or public network.
//! UDP to the coordinator is blackholed; Noise datagrams move through
//! the coordinator's cleartext relay.

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use runner::config::DonorConfig;
use runner::governor::supervisor::new_shared_state;
use runner::mesh::invite::{InviteAuthority, InviteCaps, InviteRole, InviteToken};
use runner::mesh::peer::generate_keypair;
use runner::mesh::proto::{
    encode_plaintext, JobOffer, JobResult, JoinAnnounce, PeerMessage, PROTO_TAG,
};
use runner::mesh::relay::{
    encode_session_id, run_relay_uplink, RelayClient, RelayServer, HEADER_SEQ, HEADER_SESSION,
    RELAY_PATH,
};
use runner::mesh::roles::{CoordinatorRole, PeerExecutor, PeerRole};
use runner::mesh::transport::{Endpoint, PeerHandler, PeerTransport, TransportConfig};

struct StubExecutor;

impl PeerExecutor for StubExecutor {
    fn execute<'a>(
        &'a self,
        offer: &'a JobOffer,
    ) -> Pin<Box<dyn std::future::Future<Output = JobResult> + Send + 'a>> {
        let (provider, job_id) = (offer.provider.clone(), offer.job_id);
        Box::pin(async move {
            JobResult {
                proto: PROTO_TAG.to_string(),
                provider,
                job_id,
                exit_code: Some(0),
                killed: false,
            }
        })
    }
}

fn authority() -> InviteAuthority {
    InviteAuthority::new(vec![9u8; 32]).unwrap()
}

fn invite_token(authority: &InviteAuthority, ttl_secs: u64, name: &str) -> String {
    authority
        .mint(&InviteToken {
            role: InviteRole::Donor,
            caps: InviteCaps {
                max_cores: 4,
                max_ram_mb: 8192,
            },
            ttl_secs,
            name: name.to_string(),
        })
        .unwrap()
}

fn donor_config() -> runner::config::RunnerConfig {
    runner::config::RunnerConfig {
        donor: Some(DonorConfig {
            max_cores: 4,
            max_ram_mb: 8192,
            max_vram_mb: None,
        }),
        ..runner::config::RunnerConfig::default()
    }
}

fn offer(job_id: u64) -> JobOffer {
    JobOffer {
        proto: PROTO_TAG.to_string(),
        provider: "github".to_string(),
        job_id,
        run_id: 100,
        name: "relay-job".to_string(),
        labels: vec!["self-hosted".to_string(), "runner".to_string()],
        jit_blob: "BLOB".to_string(),
        worker_version: "2.338.2".to_string(),
        timeout_secs: 60,
        repo: Some("o/r".to_string()),
    }
}

fn announce(node_id: &str, pubkey: &str, token: &str, port: u16) -> JoinAnnounce {
    JoinAnnounce {
        proto: PROTO_TAG.to_string(),
        node_id: node_id.to_string(),
        pubkey_b64: pubkey.to_string(),
        token: token.to_string(),
        listen_port: port,
        max_cores: 4,
        max_ram_mb: 8192,
        max_vram_mb: None,
        capabilities: Vec::new(),
        reflexive: None,
        lan: None,
        host_id: None,
        node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
    }
}

struct Silent;

impl PeerHandler for Silent {
    fn on_announce<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        _announce: JoinAnnounce,
        _src: Endpoint,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }
    fn on_established<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        _node_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }
    fn on_message<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        _node_id: &'a str,
        _msg: PeerMessage,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }
}

struct RelayAnnounces {
    got: Mutex<Vec<(String, Endpoint)>>,
}

impl PeerHandler for RelayAnnounces {
    fn on_announce<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        announce: JoinAnnounce,
        src: Endpoint,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.got.lock().unwrap().push((announce.node_id, src));
        })
    }
    fn on_established<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        _node_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }
    fn on_message<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        _node_id: &'a str,
        _msg: PeerMessage,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
}

async fn post_relay(
    http: &reqwest::Client,
    url: &str,
    token: &str,
    session: &str,
    seq: u64,
    body: Vec<u8>,
) -> reqwest::StatusCode {
    http.post(url)
        .header("authorization", format!("Bearer {token}"))
        .header(HEADER_SESSION, session)
        .header(HEADER_SEQ, seq.to_string())
        .body(body)
        .send()
        .await
        .expect("relay post")
        .status()
}

#[tokio::test]
async fn relay_carries_join_offer_and_result_without_udp() {
    let coord_state = new_shared_state();
    let coord_keys = generate_keypair();
    let coord_pubkey = coord_keys.public_b64.clone();
    let coord_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: coord_keys,
        },
        Arc::new(CoordinatorRole::new(authority(), coord_state.clone(), None)),
    )
    .await
    .unwrap();
    let relay = RelayServer::spawn(
        "127.0.0.1:0".parse().unwrap(),
        authority(),
        coord_tx.clone(),
    )
    .await
    .unwrap();

    let peer_state = new_shared_state();
    peer_state.write().await.seed_from_config(&donor_config());
    let peer_keys = generate_keypair();
    let peer_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: peer_keys.clone(),
        },
        Arc::new(PeerRole::new(Arc::new(StubExecutor), peer_state)),
    )
    .await
    .unwrap();

    // Blackhole UDP. The session exists so the relay can attach.
    peer_tx
        .add_session("coordinator", &coord_pubkey, "127.0.0.1:1".parse().unwrap())
        .await
        .unwrap();

    let token = invite_token(&authority(), 3600, "bob");
    let client = RelayClient::connect(&format!("http://{}", relay.local_addr()), &token)
        .await
        .unwrap();
    let (egress_tx, egress_rx) = tokio::sync::mpsc::channel(32);
    peer_tx
        .attach_relay("coordinator", client.session_id(), egress_tx)
        .await
        .unwrap();
    let (app_tx, app_rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(run_relay_uplink(client, peer_tx.clone(), egress_rx, app_rx));
    let body = encode_plaintext(&PeerMessage::JoinAnnounce(announce(
        "bob",
        &peer_keys.public_b64,
        &token,
        peer_tx.local_addr().port(),
    )))
    .unwrap();
    app_tx.send(body).unwrap();

    for _ in 0..250 {
        let peers = coord_state.read().await.peers();
        if peers
            .iter()
            .any(|peer| peer.node_id == "bob" && peer.status == "active")
        {
            let endpoint = peers
                .iter()
                .find(|peer| peer.node_id == "bob")
                .and_then(|peer| peer.endpoint.clone())
                .unwrap_or_default();
            assert!(endpoint.starts_with("relay:"), "{endpoint}");
            coord_state
                .write()
                .await
                .job_started("github", "7", "relay-job");
            let accept = coord_tx
                .offer("bob", offer(7), Duration::from_secs(10))
                .await
                .unwrap();
            assert!(accept.accepted, "{}", accept.reason);
            for _ in 0..250 {
                let jobs = coord_state.read().await.in_flight_jobs();
                if !jobs.iter().any(|job| job.id == "7") {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("result never finished the job");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("peer never became active over the relay");
}

#[tokio::test]
async fn relay_rejects_bad_bearer_oversize_replay_and_overflow() {
    let tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: generate_keypair(),
        },
        Arc::new(Silent),
    )
    .await
    .unwrap();
    let relay = RelayServer::spawn("127.0.0.1:0".parse().unwrap(), authority(), tx)
        .await
        .unwrap();
    let url = format!("http://{}{RELAY_PATH}", relay.local_addr());
    let http = http();
    let bad = post_relay(
        &http,
        &url,
        "runner1.nope.sig",
        &"ab".repeat(32),
        1,
        Vec::new(),
    )
    .await;
    assert_eq!(bad, reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(relay.session_count(), 0);

    let huge = http
        .post(&url)
        .body(vec![0u8; 70_000])
        .send()
        .await
        .unwrap();
    assert_eq!(huge.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(relay.session_count(), 0);

    let token = invite_token(&authority(), 3600, "ada");
    let session = encode_session_id(&[7u8; 32]);
    let ok = post_relay(&http, &url, &token, &session, 1, Vec::new()).await;
    assert_eq!(ok, reqwest::StatusCode::OK);
    let replay = post_relay(&http, &url, &token, &session, 1, Vec::new()).await;
    assert_eq!(replay, reqwest::StatusCode::CONFLICT);

    // One session already exists from the replay check above.
    let mut joins = Vec::new();
    for index in 0..63u8 {
        let mut id = [0u8; 32];
        id[0] = index;
        id[1] = 1;
        let session = encode_session_id(&id);
        let http = http.clone();
        let url = url.clone();
        let token = token.clone();
        joins.push(tokio::spawn(async move {
            post_relay(&http, &url, &token, &session, 1, Vec::new()).await
        }));
    }
    for join in joins {
        assert_eq!(join.await.unwrap(), reqwest::StatusCode::OK);
    }
    let mut extra = [0u8; 32];
    extra[0] = 200;
    let overflow = post_relay(
        &http,
        &url,
        &token,
        &encode_session_id(&extra),
        1,
        Vec::new(),
    )
    .await;
    assert_eq!(overflow, reqwest::StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn relay_client_does_not_follow_redirects() {
    let evil_hits = Arc::new(AtomicUsize::new(0));
    let evil = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evil_addr = evil.local_addr().unwrap();
    let hits = Arc::clone(&evil_hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = evil.accept().await else {
                break;
            };
            hits.fetch_add(1, Ordering::SeqCst);
            let _ = tokio::io::AsyncWriteExt::write_all(
                &mut sock,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
            .await;
        }
    });
    let redir = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_addr = redir.local_addr().unwrap();
    let location = format!("http://{evil_addr}/stolen");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = redir.accept().await else {
                break;
            };
            let mut buf = [0u8; 2048];
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::io::AsyncReadExt::read(&mut sock, &mut buf),
            )
            .await;
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, response.as_bytes()).await;
        }
    });
    let client = RelayClient::connect(&format!("http://{redir_addr}"), "runner1.nope.sig")
        .await
        .unwrap();
    let err = client.exchange(b"{}").await.unwrap_err().to_string();
    assert!(err.contains("redirect") || err.contains("302"), "{err}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(evil_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dropped_long_poll_does_not_wedge_the_session() {
    let tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: generate_keypair(),
        },
        Arc::new(Silent),
    )
    .await
    .unwrap();
    let relay = RelayServer::spawn("127.0.0.1:0".parse().unwrap(), authority(), tx)
        .await
        .unwrap();
    let token = invite_token(&authority(), 3600, "poll");
    let url = format!("http://{}{RELAY_PATH}", relay.local_addr());
    let http = http();
    let session = encode_session_id(&[9u8; 32]);
    let inflight = {
        let http = http.clone();
        let url = url.clone();
        let token = token.clone();
        let session = session.clone();
        tokio::spawn(async move { post_relay(&http, &url, &token, &session, 1, Vec::new()).await })
    };
    let mut saw_conflict = false;
    for _ in 0..20 {
        // Short timeout so a probe that wins the receiver is cancelled
        // (and restored) instead of becoming the holder we abort.
        let status = tokio::time::timeout(
            Duration::from_millis(150),
            post_relay(&http, &url, &token, &session, 2, Vec::new()),
        )
        .await;
        if matches!(status, Ok(reqwest::StatusCode::CONFLICT)) {
            saw_conflict = true;
            break;
        }
    }
    assert!(saw_conflict, "long-poll never took the session receiver");
    inflight.abort();
    let _ = inflight.await;
    // Hyper keeps polling the handler after the client drops, so
    // recovery is the Drop guard on cancel or the normal restore when
    // that poll ends. Either way the next exchange must be 200 well
    // inside the 90s idle reap, not stuck on 409.
    let started = std::time::Instant::now();
    let mut recovered = false;
    while started.elapsed() < Duration::from_secs(2) {
        let status = post_relay(&http, &url, &token, &session, 3, Vec::new()).await;
        if status == reqwest::StatusCode::OK {
            recovered = true;
            break;
        }
        assert_eq!(status, reqwest::StatusCode::CONFLICT, "{status}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        recovered,
        "session stayed on 409 after the long-poll client was dropped"
    );
}

#[tokio::test]
async fn forged_bearer_does_not_evict_a_live_session() {
    let tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: generate_keypair(),
        },
        Arc::new(Silent),
    )
    .await
    .unwrap();
    let relay = RelayServer::spawn("127.0.0.1:0".parse().unwrap(), authority(), tx)
        .await
        .unwrap();
    let token = invite_token(&authority(), 3600, "live");
    let url = format!("http://{}{RELAY_PATH}", relay.local_addr());
    let http = http();
    let session = encode_session_id(&[4u8; 32]);
    assert_eq!(
        post_relay(&http, &url, &token, &session, 1, Vec::new()).await,
        reqwest::StatusCode::OK
    );
    assert_eq!(
        post_relay(&http, &url, "runner1.forged.sig", &session, 2, Vec::new()).await,
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(relay.session_count(), 1);
    assert_eq!(
        post_relay(&http, &url, &token, &session, 2, Vec::new()).await,
        reqwest::StatusCode::OK
    );
}

#[tokio::test]
async fn ipv6_loopback_url_does_not_fail_dns() {
    let relay = match RelayServer::spawn("[::1]:0".parse().unwrap(), authority(), {
        PeerTransport::spawn(
            TransportConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                keys: generate_keypair(),
            },
            Arc::new(Silent),
        )
        .await
        .unwrap()
    })
    .await
    {
        Ok(relay) => relay,
        Err(err) => {
            assert!(err.contains("bind"), "{err}");
            return;
        }
    };
    let token = invite_token(&authority(), 3600, "v6");
    let client = RelayClient::connect(&format!("http://{}", relay.local_addr()), &token)
        .await
        .unwrap();
    let frames = client.exchange(&[]).await.unwrap();
    assert!(frames.is_empty());
}

#[tokio::test]
async fn expired_token_closes_the_session() {
    let tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: generate_keypair(),
        },
        Arc::new(Silent),
    )
    .await
    .unwrap();
    let relay = RelayServer::spawn("127.0.0.1:0".parse().unwrap(), authority(), tx)
        .await
        .unwrap();
    let token = invite_token(&authority(), 2, "eve");
    let url = format!("http://{}{RELAY_PATH}", relay.local_addr());
    let http = http();
    let session = encode_session_id(&[3u8; 32]);
    assert_eq!(
        post_relay(&http, &url, &token, &session, 1, Vec::new()).await,
        reqwest::StatusCode::OK
    );
    assert_eq!(relay.session_count(), 1);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        post_relay(&http, &url, &token, &session, 2, Vec::new()).await,
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(relay.session_count(), 0);
}

#[tokio::test]
async fn relay_announce_stays_on_its_own_session() {
    let recorder = Arc::new(RelayAnnounces {
        got: Mutex::new(Vec::new()),
    });
    let tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: generate_keypair(),
        },
        recorder.clone(),
    )
    .await
    .unwrap();
    let key_a = generate_keypair();
    let id_a = [1u8; 32];
    let id_b = [2u8; 32];
    tx.add_session_endpoint("node-a", &key_a.public_b64, Endpoint::Relay(id_a))
        .await
        .unwrap();
    let (egress_a, _rx_a) = tokio::sync::mpsc::channel(4);
    tx.register_relay(id_a, egress_a).await.unwrap();
    let (egress_b, _rx_b) = tokio::sync::mpsc::channel(4);
    tx.register_relay(id_b, egress_b).await.unwrap();

    // Ciphertext on A's association must not establish B.
    tx.inject_relay(id_a, vec![1, 2, 3, 4]).await.unwrap();
    assert!(!tx.established("node-a").await.unwrap());
    assert!(!tx.established("node-b").await.unwrap());

    let body = encode_plaintext(&PeerMessage::JoinAnnounce(announce(
        "carol",
        &generate_keypair().public_b64,
        "runner1.ignored.sig",
        9,
    )))
    .unwrap();
    tx.inject_relay(id_b, body).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let got = recorder.got.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, "carol");
    assert_eq!(got[0].1, Endpoint::Relay(id_b));
    assert!(!tx.established("node-a").await.unwrap());
}

struct QuietHandler;

impl PeerHandler for QuietHandler {
    fn on_announce<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        _announce: JoinAnnounce,
        _src: Endpoint,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }

    fn on_established<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        _node_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }

    fn on_message<'a>(
        &'a self,
        _tx: &'a PeerTransport,
        _node_id: &'a str,
        _msg: PeerMessage,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {})
    }
}

#[tokio::test]
async fn relay_commit_rejects_a_reveal_less_hijack() {
    let auth = authority();
    let token = invite_token(&auth, 3600, "continuity");
    let tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: generate_keypair(),
        },
        Arc::new(QuietHandler),
    )
    .await
    .unwrap();
    let relay = RelayServer::spawn("127.0.0.1:0".parse().unwrap(), auth, tx)
        .await
        .unwrap();
    let base = format!("http://{}", relay.local_addr());
    let client = Arc::new(RelayClient::connect(&base, &token).await.unwrap());
    client.exchange(&[]).await.unwrap();
    let session = encode_session_id(&client.session_id());
    let url = format!("http://{}{RELAY_PATH}", relay.local_addr());
    let status = post_relay(&http(), &url, &token, &session, 2, Vec::new()).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    client.exchange(&[]).await.unwrap();
}

#[tokio::test]
async fn relay_overflow_frames_are_returned_on_the_next_poll() {
    let auth = authority();
    let token = invite_token(&auth, 3600, "overflow");
    let tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: generate_keypair(),
        },
        Arc::new(QuietHandler),
    )
    .await
    .unwrap();
    let relay = RelayServer::spawn("127.0.0.1:0".parse().unwrap(), auth, tx.clone())
        .await
        .unwrap();
    let base = format!("http://{}", relay.local_addr());
    let client = Arc::new(RelayClient::connect(&base, &token).await.unwrap());
    let session = client.session_id();
    let polling = {
        let client = Arc::clone(&client);
        tokio::spawn(async move { client.exchange(&[]).await })
    };
    for _ in 0..50 {
        if relay.session_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(relay.session_count(), 1);
    let peer_key = generate_keypair();
    tx.add_session_endpoint("bob", &peer_key.public_b64, Endpoint::Relay(session))
        .await
        .unwrap();
    for job_id in 1..=12 {
        tx.send(
            "bob",
            PeerMessage::JobResult(JobResult {
                proto: PROTO_TAG.to_string(),
                provider: "github".to_string(),
                job_id,
                exit_code: Some(0),
                killed: false,
            }),
        )
        .await
        .unwrap();
    }
    let first = polling.await.unwrap().unwrap();
    let second = client.exchange(&[]).await.unwrap();
    assert!(
        !first.is_empty(),
        "the open poll should observe queued frames"
    );
    assert!(first.len() <= 8);
    if first.len() == 8 {
        assert!(
            !second.is_empty(),
            "frames that did not fit the first poll must survive"
        );
    }
    let mut seen = first;
    seen.extend(second);
    assert!(seen.windows(2).all(|pair| pair[0] != pair[1]));
}
