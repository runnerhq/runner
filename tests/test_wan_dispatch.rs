//! WAN dispatch loopback tests: two transports on 127.0.0.1 (ephemeral
//! ports) prove join-announce, Noise handshake, offer/accept, and result
//! delivery without any multi-machine network.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use runner::config::DonorConfig;
use runner::governor::supervisor::new_shared_state;
use runner::mesh::invite::{InviteAuthority, InviteCaps, InviteRole, InviteToken};
use runner::mesh::peer::generate_keypair;
use runner::mesh::proto::{
    encode_message, encode_plaintext, JobOffer, JobResult, JoinAnnounce, PeerMessage,
    MAX_MESSAGE_BYTES, PROTO_TAG,
};
use runner::mesh::roles::{CoordinatorRole, PeerExecutor, PeerRole};
use runner::mesh::transport::{Endpoint, PeerHandler, PeerTransport, TransportConfig};

/// Stub executor: proves transport end-to-end without GitHub credentials.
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
    InviteAuthority::new(vec![7u8; 32]).unwrap()
}

fn invite_token(authority: &InviteAuthority) -> String {
    authority
        .mint(&InviteToken {
            role: InviteRole::Donor,
            caps: InviteCaps {
                max_cores: 4,
                max_ram_mb: 8192,
            },
            ttl_secs: 3600,
            name: "bob".to_string(),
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
        name: "wan-job".to_string(),
        labels: vec!["self-hosted".to_string(), "runner".to_string()],
        jit_blob: "BLOB".to_string(),
        worker_version: "2.338.2".to_string(),
        timeout_secs: 60,
        repo: Some("o/r".to_string()),
    }
}

async fn spawn_pair() -> (
    PeerTransport,
    PeerTransport,
    runner::governor::supervisor::SharedState,
    runner::governor::supervisor::SharedState,
    SocketAddr,
    SocketAddr,
    String,
    String,
) {
    let coord_state = new_shared_state();
    let coord_role = Arc::new(CoordinatorRole::new(authority(), coord_state.clone(), None));
    let coord_keys = generate_keypair();
    let coord_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: coord_keys.clone(),
        },
        coord_role,
    )
    .await
    .unwrap();
    let coord_addr = coord_tx.local_addr();

    let peer_state = new_shared_state();
    peer_state.write().await.seed_from_config(&donor_config());
    let peer_role = Arc::new(PeerRole::new(Arc::new(StubExecutor), peer_state.clone()));
    let peer_keys = generate_keypair();
    let peer_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: peer_keys.clone(),
        },
        peer_role,
    )
    .await
    .unwrap();
    let peer_addr = peer_tx.local_addr();
    (
        coord_tx,
        peer_tx,
        coord_state,
        peer_state,
        coord_addr,
        peer_addr,
        coord_keys.public_b64,
        peer_keys.public_b64,
    )
}

async fn wait_for_active(state: &runner::governor::supervisor::SharedState, node_id: &str) -> bool {
    for _ in 0..250 {
        let peers = state.read().await.peers();
        if peers
            .iter()
            .any(|p| p.node_id == node_id && p.status == "active")
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
async fn loopback_join_offer_accept_and_result() {
    let (
        coord_tx,
        peer_tx,
        coord_state,
        _peer_state,
        coord_addr,
        peer_addr,
        coord_pubkey,
        peer_pubkey,
    ) = spawn_pair().await;
    let token = invite_token(&authority());

    // Peer registers the coordinator session, then announces.
    peer_tx
        .add_session("coordinator", &coord_pubkey, coord_addr)
        .await
        .unwrap();
    peer_tx
        .announce(
            coord_addr,
            JoinAnnounce {
                proto: PROTO_TAG.to_string(),
                node_id: "bob".to_string(),
                // Must match the peer transport's own keys (as in
                // production, where both derive from mesh.node_key).
                pubkey_b64: peer_pubkey,
                token,
                listen_port: peer_addr.port(),
                max_cores: 4,
                max_ram_mb: 8192,
                max_vram_mb: None,
                capabilities: Vec::new(),
                reflexive: None,
                lan: None,
                host_id: None,
                node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
            },
        )
        .await
        .unwrap();

    // Handshake completes; coordinator learns the endpoint and activates.
    assert!(
        wait_for_active(&coord_state, "bob").await,
        "peer never activated"
    );
    let record = coord_state
        .read()
        .await
        .peers()
        .into_iter()
        .find(|p| p.node_id == "bob")
        .unwrap();
    assert_eq!(
        record.endpoint,
        Some(format!("127.0.0.1:{}", peer_addr.port()))
    );

    // Offer → accept → stub execution → result → job finished.
    coord_state
        .write()
        .await
        .job_started("github", "7", "wan-job");
    let accept = coord_tx
        .offer("bob", offer(7), Duration::from_secs(10))
        .await
        .unwrap();
    assert!(accept.accepted, "offer rejected: {}", accept.reason);
    for _ in 0..250 {
        let jobs = coord_state.read().await.in_flight_jobs();
        if !jobs.iter().any(|j| j.provider == "github" && j.id == "7") {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("result never applied job_finished");
}

#[tokio::test]
async fn loopback_rejects_bad_token_and_replayed_nonce() {
    let (coord_tx, _peer_tx, coord_state, _peer_state, coord_addr, _, _, _) = spawn_pair().await;
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let announce = |node_id: &str, token: String| {
        PeerMessage::JoinAnnounce(JoinAnnounce {
            proto: PROTO_TAG.to_string(),
            node_id: node_id.to_string(),
            pubkey_b64: generate_keypair().public_b64,
            token,
            listen_port: 40001,
            max_cores: 4,
            max_ram_mb: 8192,
            max_vram_mb: None,
            capabilities: Vec::new(),
            reflexive: None,
            lan: None,
            host_id: None,
            node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
        })
    };

    // Garbage token: no record is created.
    let bad = encode_plaintext(&announce("mallory", "runner1.bad.sig".to_string())).unwrap();
    sock.send_to(&bad, coord_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(coord_state.read().await.peers().is_empty());

    // Valid token, first presentation: record created (joining).
    let token = invite_token(&authority());
    let first = encode_plaintext(&announce("bob", token.clone())).unwrap();
    sock.send_to(&first, coord_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(coord_state.read().await.peers().len(), 1);

    // Same token from another node: replay rejected, no second record.
    let replay = encode_plaintext(&announce("mallory", token.clone())).unwrap();
    sock.send_to(&replay, coord_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let peers = coord_state.read().await.peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].node_id, "bob");

    drop(coord_tx);
}

#[tokio::test]
async fn loopback_refuses_oversized_offer_before_send() {
    let (coord_tx, _peer_tx, _coord_state, _peer_state, _, _, _, _) = spawn_pair().await;
    let mut big_offer = offer(9);
    big_offer.jit_blob = "x".repeat(MAX_MESSAGE_BYTES + 1);
    // Refused at encode time, before any socket use.
    let err = encode_message(&PeerMessage::JobOffer(big_offer.clone())).unwrap_err();
    assert!(err.contains("too large"), "error: {err}");
    let err = coord_tx
        .offer("nobody", big_offer, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.contains("too large"), "error: {err}");
}

async fn join_bob(
    peer_tx: &PeerTransport,
    coord_addr: SocketAddr,
    coord_pubkey: &str,
    peer_addr: SocketAddr,
    peer_pubkey: String,
    token: String,
) {
    peer_tx
        .add_session("coordinator", coord_pubkey, coord_addr)
        .await
        .unwrap();
    peer_tx
        .announce(
            coord_addr,
            JoinAnnounce {
                proto: PROTO_TAG.to_string(),
                node_id: "bob".to_string(),
                pubkey_b64: peer_pubkey,
                token,
                listen_port: peer_addr.port(),
                max_cores: 4,
                max_ram_mb: 8192,
                max_vram_mb: None,
                capabilities: Vec::new(),
                reflexive: None,
                lan: None,
                host_id: None,
                node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn loopback_peer_rejects_without_caps_or_slots() {
    let (
        coord_tx,
        peer_tx,
        coord_state,
        peer_state,
        coord_addr,
        peer_addr,
        coord_pubkey,
        peer_pubkey,
    ) = spawn_pair().await;
    join_bob(
        &peer_tx,
        coord_addr,
        &coord_pubkey,
        peer_addr,
        peer_pubkey,
        invite_token(&authority()),
    )
    .await;
    assert!(wait_for_active(&coord_state, "bob").await);

    // Above-minimum labels are declined fast (no slot consumed).
    let mut big = offer(21);
    big.labels.push("cpu-9999".to_string());
    let accept = coord_tx
        .offer("bob", big, Duration::from_secs(10))
        .await
        .unwrap();
    assert!(!accept.accepted, "over-minimum offer accepted");

    // No free slots are declined.
    peer_state.write().await.last_slots = 0;
    let accept = coord_tx
        .offer("bob", offer(22), Duration::from_secs(10))
        .await
        .unwrap();
    assert!(!accept.accepted, "slotless offer accepted");

    // A non-donor peer declines everything (fresh state, never joined).
    let zed_state = new_shared_state();
    let zed_role = Arc::new(PeerRole::new(Arc::new(StubExecutor), zed_state));
    let zed_keys = generate_keypair();
    let zed_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: zed_keys.clone(),
        },
        zed_role,
    )
    .await
    .unwrap();
    let zed_addr = zed_tx.local_addr();
    zed_tx
        .add_session("coordinator", &coord_pubkey, coord_addr)
        .await
        .unwrap();
    zed_tx
        .announce(
            coord_addr,
            JoinAnnounce {
                proto: PROTO_TAG.to_string(),
                node_id: "zed".to_string(),
                pubkey_b64: zed_keys.public_b64,
                token: invite_token(&authority()),
                listen_port: zed_addr.port(),
                max_cores: 4,
                max_ram_mb: 8192,
                max_vram_mb: None,
                capabilities: Vec::new(),
                reflexive: None,
                lan: None,
                host_id: None,
                node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
            },
        )
        .await
        .unwrap();
    assert!(wait_for_active(&coord_state, "zed").await);
    let accept = coord_tx
        .offer("zed", offer(23), Duration::from_secs(10))
        .await
        .unwrap();
    assert!(!accept.accepted, "non-donor offer accepted");
}

/// Minimal scripted GitHub API: queued run + job + JIT mint.
async fn serve_github_stub() -> (String, tokio::task::JoinHandle<()>) {
    serve_jobs_stub(vec![serde_json::json!({
        "id": 42, "run_id": 100, "name": "e2e",
        "status": "queued", "labels": ["self-hosted", "runner"],
    })])
    .await
}

/// Stub GitHub API serving a scripted queued-job list.
async fn serve_jobs_stub(jobs: Vec<serde_json::Value>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let jobs = jobs.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 8192];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                let body = if line.starts_with("GET") && line.contains("/jobs") {
                    serde_json::json!({ "jobs": jobs })
                } else if line.starts_with("GET") {
                    serde_json::json!({"workflow_runs": [{"id": 100}]})
                } else if line.starts_with("POST") && line.contains("generate-jitconfig") {
                    serde_json::json!({
                        "runner": {"id": 1, "name": "stub"},
                        "encoded_jit_config": "RkFLRQ==",
                    })
                } else {
                    serde_json::json!({})
                };
                let body = serde_json::to_string(&body).unwrap();
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    (base, handle)
}

/// Executor that records offers for assertions.
struct RecordingExecutor {
    seen: std::sync::Mutex<Vec<u64>>,
}

impl PeerExecutor for RecordingExecutor {
    fn execute<'a>(
        &'a self,
        offer: &'a JobOffer,
    ) -> Pin<Box<dyn std::future::Future<Output = JobResult> + Send + 'a>> {
        self.seen.lock().unwrap().push(offer.job_id);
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

#[tokio::test]
async fn loopback_coordinator_loop_dispatches_to_peer() {
    use runner::github::client::GithubClient;
    use runner::github::webhooks::{run_coordinator, DispatchContext, JitScope, QueuePoller};
    use runner::governor::cgroup::CgroupSlice;

    let (base, stub) = serve_github_stub().await;

    // Coordinator side: transport + role + zero local slots (force peer route).
    let coord_state = new_shared_state();
    coord_state.write().await.last_slots = 0;
    let coord_role = Arc::new(CoordinatorRole::new(authority(), coord_state.clone(), None));
    let coord_keys = generate_keypair();
    let coord_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: coord_keys.clone(),
        },
        coord_role,
    )
    .await
    .unwrap();
    let coord_addr = coord_tx.local_addr();
    coord_state
        .write()
        .await
        .set_peer_transport(coord_tx.clone());

    // Peer side with a recording executor.
    let recorder = Arc::new(RecordingExecutor {
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let peer_state = new_shared_state();
    peer_state.write().await.seed_from_config(&donor_config());
    let peer_role = Arc::new(PeerRole::new(recorder.clone(), peer_state));
    let peer_keys = generate_keypair();
    let peer_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: peer_keys.clone(),
        },
        peer_role,
    )
    .await
    .unwrap();
    let peer_addr = peer_tx.local_addr();
    peer_tx
        .add_session("coordinator", &coord_keys.public_b64, coord_addr)
        .await
        .unwrap();
    peer_tx
        .announce(
            coord_addr,
            JoinAnnounce {
                proto: PROTO_TAG.to_string(),
                node_id: "bob".to_string(),
                pubkey_b64: peer_keys.public_b64,
                token: invite_token(&authority()),
                listen_port: peer_addr.port(),
                max_cores: 4,
                max_ram_mb: 8192,
                max_vram_mb: None,
                capabilities: Vec::new(),
                reflexive: None,
                lan: None,
                host_id: None,
                node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
            },
        )
        .await
        .unwrap();
    assert!(wait_for_active(&coord_state, "bob").await);

    // Drive the real coordinator loop against the stub GitHub API.
    let mk_client = || {
        GithubClient::new("stub-token")
            .unwrap()
            .with_base_url(base.clone())
    };
    let poller = QueuePoller::new(mk_client(), "o".to_string(), "r".to_string())
        .with_interval(Duration::from_secs(3600));
    let dispatch = DispatchContext {
        github: mk_client(),
        scope: JitScope::Repo {
            owner: "o".to_string(),
            repo: "r".to_string(),
        },
        runner_group_id: 1,
        worker_version: "2.338.2".to_string(),
        worker_sha256: None,
        allow_unverified_worker: true,
        risk_hook: runner::github::webhooks::ignore_risk_notice,
        sandboxed: false,
        strict: false,
        network_egress_filtering: false,
        timeout: Duration::from_secs(60),
        cache_url: None,
        cache_token: None,
        repo_slug: Some("o/r".to_string()),
        mirrors: runner_core::config::SandboxMirrorsConfig {
            enabled: false,
            ..runner_core::config::SandboxMirrorsConfig::default()
        },
        workspaces: runner_core::config::SandboxWorkspacesConfig {
            enabled: false,
            ..runner_core::config::SandboxWorkspacesConfig::default()
        },
        tool_cache: None,
        trust_scoped: true,
        telemetry: runner_core::config::TelemetryConfig::default(),
        air_gapped: false,
    };
    let coding = tokio::spawn(run_coordinator(
        poller,
        Some(dispatch),
        None,
        coord_state.clone(),
        CgroupSlice::system_default(),
    ));
    coord_state.read().await.wakeup().notify_one();

    // Evidence: the peer executed the job AND the coordinator applied
    // the result (in-flight entry released).
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let seen = recorder.seen.lock().unwrap().contains(&42);
        let jobs = coord_state.read().await.in_flight_jobs();
        let released = !jobs.iter().any(|j| j.provider == "github" && j.id == "42");
        if seen && released {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "e2e stalled (seen={seen}, released={released})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    coding.abort();
    stub.abort();
}

/// Handler that completes handshakes but never answers offers, so
/// every offer to it burns the full 5s waiter timeout.
struct SilentRole;

impl PeerHandler for SilentRole {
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

/// Silent peer that counts the offers it receives (never answers).
struct RecordingSilent {
    offers: std::sync::Arc<std::sync::Mutex<Vec<u64>>>,
}

impl PeerHandler for RecordingSilent {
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
        msg: PeerMessage,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        if let PeerMessage::JobOffer(offer) = &msg {
            self.offers.lock().unwrap().push(offer.job_id);
        }
        Box::pin(async move {})
    }
}

fn big_invite_token(authority: &InviteAuthority) -> String {
    authority
        .mint(&InviteToken {
            role: InviteRole::Donor,
            caps: InviteCaps {
                max_cores: 64,
                max_ram_mb: 262144,
            },
            ttl_secs: 3600,
            name: "fast".to_string(),
        })
        .unwrap()
}

/// A silent peer's 5s offer timeout never stalls later dispatches:
/// job 101 (cuda/16GB) fits only the silent peer while job 102
/// (cpu-32) fits only the fast peer, and the fast execution lands
/// long before the silent offer times out.
#[tokio::test]
async fn silent_peer_never_stalls_later_dispatches() {
    use runner::github::client::GithubClient;
    use runner::github::webhooks::{run_coordinator, DispatchContext, JitScope, QueuePoller};
    use runner::governor::cgroup::CgroupSlice;

    let (base, stub) = serve_jobs_stub(vec![
        serde_json::json!({
            "id": 101, "run_id": 100, "name": "cuda-silent",
            "status": "queued", "labels": ["self-hosted", "runner", "cuda", "vram-16gb"],
        }),
        serde_json::json!({
            "id": 102, "run_id": 100, "name": "cpu-fast",
            "status": "queued", "labels": ["self-hosted", "runner", "cpu-32"],
        }),
    ])
    .await;

    // Coordinator side: zero local slots (force peer routes).
    let coord_state = new_shared_state();
    coord_state.write().await.last_slots = 0;
    let coord_role = Arc::new(CoordinatorRole::new(authority(), coord_state.clone(), None));
    let coord_keys = generate_keypair();
    let coord_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: coord_keys.clone(),
        },
        coord_role,
    )
    .await
    .unwrap();
    let coord_addr = coord_tx.local_addr();
    coord_state
        .write()
        .await
        .set_peer_transport(coord_tx.clone());

    // Silent peer: cuda/16GB claims, never answers.
    let silent_keys = generate_keypair();
    let silent_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: silent_keys.clone(),
        },
        Arc::new(SilentRole),
    )
    .await
    .unwrap();
    let silent_addr = silent_tx.local_addr();
    silent_tx
        .add_session("coordinator", &coord_keys.public_b64, coord_addr)
        .await
        .unwrap();
    silent_tx
        .announce(
            coord_addr,
            JoinAnnounce {
                proto: PROTO_TAG.to_string(),
                node_id: "silent".to_string(),
                pubkey_b64: silent_keys.public_b64,
                token: invite_token(&authority()),
                listen_port: silent_addr.port(),
                max_cores: 4,
                max_ram_mb: 8192,
                max_vram_mb: Some(16384),
                capabilities: vec!["gpu".to_string(), "cuda".to_string()],
                reflexive: None,
                lan: None,
                host_id: None,
                node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
            },
        )
        .await
        .unwrap();

    // Fast peer: big CPU donor, records executions.
    let recorder = Arc::new(RecordingExecutor {
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let fast_state = new_shared_state();
    fast_state
        .write()
        .await
        .seed_from_config(&runner::config::RunnerConfig {
            donor: Some(DonorConfig {
                max_cores: 64,
                max_ram_mb: 262144,
                max_vram_mb: None,
            }),
            ..runner::config::RunnerConfig::default()
        });
    let fast_role = Arc::new(PeerRole::new(recorder.clone(), fast_state));
    let fast_keys = generate_keypair();
    let fast_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: fast_keys.clone(),
        },
        fast_role,
    )
    .await
    .unwrap();
    let fast_addr = fast_tx.local_addr();
    fast_tx
        .add_session("coordinator", &coord_keys.public_b64, coord_addr)
        .await
        .unwrap();
    fast_tx
        .announce(
            coord_addr,
            JoinAnnounce {
                proto: PROTO_TAG.to_string(),
                node_id: "fast".to_string(),
                pubkey_b64: fast_keys.public_b64,
                token: big_invite_token(&authority()),
                listen_port: fast_addr.port(),
                max_cores: 64,
                max_ram_mb: 262144,
                max_vram_mb: None,
                capabilities: Vec::new(),
                reflexive: None,
                lan: None,
                host_id: None,
                node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
            },
        )
        .await
        .unwrap();
    assert!(wait_for_active(&coord_state, "silent").await);
    assert!(wait_for_active(&coord_state, "fast").await);

    let mk_client = || {
        GithubClient::new("stub-token")
            .unwrap()
            .with_base_url(base.clone())
    };
    let poller = QueuePoller::new(mk_client(), "o".to_string(), "r".to_string())
        .with_interval(Duration::from_secs(3600));
    let dispatch = DispatchContext {
        github: mk_client(),
        scope: JitScope::Repo {
            owner: "o".to_string(),
            repo: "r".to_string(),
        },
        runner_group_id: 1,
        worker_version: "2.338.2".to_string(),
        worker_sha256: None,
        allow_unverified_worker: true,
        risk_hook: runner::github::webhooks::ignore_risk_notice,
        sandboxed: false,
        strict: false,
        network_egress_filtering: false,
        timeout: Duration::from_secs(60),
        cache_url: None,
        cache_token: None,
        repo_slug: Some("o/r".to_string()),
        mirrors: runner_core::config::SandboxMirrorsConfig {
            enabled: false,
            ..runner_core::config::SandboxMirrorsConfig::default()
        },
        workspaces: runner_core::config::SandboxWorkspacesConfig {
            enabled: false,
            ..runner_core::config::SandboxWorkspacesConfig::default()
        },
        tool_cache: None,
        trust_scoped: true,
        telemetry: runner_core::config::TelemetryConfig::default(),
        air_gapped: false,
    };
    let coding = tokio::spawn(run_coordinator(
        poller,
        Some(dispatch),
        None,
        coord_state.clone(),
        CgroupSlice::system_default(),
    ));
    let started = std::time::Instant::now();
    coord_state.read().await.wakeup().notify_one();

    // The fast peer must execute job 102 long before job 101's 5s
    // silent offer times out; an inline-awaiting coordinator would
    // stall it behind that timeout.
    loop {
        if recorder.seen.lock().unwrap().contains(&102) {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "fast dispatch never arrived"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "silent peer stalled later dispatches ({}ms)",
        started.elapsed().as_millis()
    );
    coding.abort();
    stub.abort();
}

/// Coordinator (zero local slots) + stub serving one cuda/16GB
/// job + active silent peers that all fit it.
struct SilentFleet {
    coord_state: runner::governor::supervisor::SharedState,
    coding: tokio::task::JoinHandle<()>,
    stub: tokio::task::JoinHandle<()>,
    coord_addr: SocketAddr,
    coord_pubkey: String,
    offers: Vec<(&'static str, std::sync::Arc<std::sync::Mutex<Vec<u64>>>)>,
}

/// Join one silent cuda/16GB peer and wait for activation,
/// returning its offer counter.
async fn join_silent_peer(
    coord_state: &runner::governor::supervisor::SharedState,
    coord_addr: SocketAddr,
    coord_pubkey: &str,
    node_id: &'static str,
) -> std::sync::Arc<std::sync::Mutex<Vec<u64>>> {
    let recorder = Arc::new(RecordingSilent {
        offers: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    });
    let keys = generate_keypair();
    let tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: keys.clone(),
        },
        recorder.clone(),
    )
    .await
    .unwrap();
    let addr = tx.local_addr();
    tx.add_session("coordinator", coord_pubkey, coord_addr)
        .await
        .unwrap();
    tx.announce(
        coord_addr,
        JoinAnnounce {
            proto: PROTO_TAG.to_string(),
            node_id: node_id.to_string(),
            pubkey_b64: keys.public_b64,
            token: invite_token(&authority()),
            listen_port: addr.port(),
            max_cores: 4,
            max_ram_mb: 8192,
            max_vram_mb: Some(24576),
            capabilities: vec!["gpu".to_string(), "cuda".to_string()],
            reflexive: None,
            lan: None,
            host_id: None,
            node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
        },
    )
    .await
    .unwrap();
    assert!(wait_for_active(coord_state, node_id).await);
    recorder.offers.clone()
}

async fn silent_fleet(nodes: &[&'static str]) -> SilentFleet {
    use runner::github::client::GithubClient;
    use runner::github::webhooks::{run_coordinator, DispatchContext, JitScope, QueuePoller};
    use runner::governor::cgroup::CgroupSlice;

    let (base, stub) = serve_jobs_stub(vec![serde_json::json!({
        "id": 201, "run_id": 100, "name": "cuda-silent",
        "status": "queued", "labels": ["self-hosted", "runner", "cuda", "vram-16gb"],
    })])
    .await;

    let coord_state = new_shared_state();
    coord_state.write().await.last_slots = 0;
    let coord_role = Arc::new(CoordinatorRole::new(authority(), coord_state.clone(), None));
    let coord_keys = generate_keypair();
    let coord_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: coord_keys.clone(),
        },
        coord_role,
    )
    .await
    .unwrap();
    let coord_addr = coord_tx.local_addr();
    coord_state
        .write()
        .await
        .set_peer_transport(coord_tx.clone());

    let mut offers = Vec::new();
    for node_id in nodes {
        let counter =
            join_silent_peer(&coord_state, coord_addr, &coord_keys.public_b64, node_id).await;
        offers.push((*node_id, counter));
    }

    let mk_client = || {
        GithubClient::new("stub-token")
            .unwrap()
            .with_base_url(base.clone())
    };
    let poller = QueuePoller::new(mk_client(), "o".to_string(), "r".to_string())
        .with_interval(Duration::from_secs(3600));
    let dispatch = DispatchContext {
        github: mk_client(),
        scope: JitScope::Repo {
            owner: "o".to_string(),
            repo: "r".to_string(),
        },
        runner_group_id: 1,
        worker_version: "2.338.2".to_string(),
        worker_sha256: None,
        allow_unverified_worker: true,
        risk_hook: runner::github::webhooks::ignore_risk_notice,
        sandboxed: false,
        strict: false,
        network_egress_filtering: false,
        timeout: Duration::from_secs(60),
        cache_url: None,
        cache_token: None,
        repo_slug: Some("o/r".to_string()),
        mirrors: runner_core::config::SandboxMirrorsConfig {
            enabled: false,
            ..runner_core::config::SandboxMirrorsConfig::default()
        },
        workspaces: runner_core::config::SandboxWorkspacesConfig {
            enabled: false,
            ..runner_core::config::SandboxWorkspacesConfig::default()
        },
        tool_cache: None,
        trust_scoped: true,
        telemetry: runner_core::config::TelemetryConfig::default(),
        air_gapped: false,
    };
    let coding = tokio::spawn(run_coordinator(
        poller,
        Some(dispatch),
        None,
        coord_state.clone(),
        CgroupSlice::system_default(),
    ));
    // No wakeup here: callers notify explicitly once any
    // pre-wave state (saved exclusions) is seeded, so the first
    // route observes it deterministically.
    SilentFleet {
        coord_state,
        coding,
        stub,
        coord_addr,
        coord_pubkey: coord_keys.public_b64,
        offers,
    }
}

impl SilentFleet {
    fn total_offers(&self) -> usize {
        self.offers
            .iter()
            .map(|(_, counter)| counter.lock().unwrap().len())
            .sum()
    }

    fn offers_on(&self, node: &str) -> usize {
        self.offers
            .iter()
            .find(|(id, _)| *id == node)
            .map(|(_, counter)| counter.lock().unwrap().len())
            .unwrap_or(0)
    }

    /// Node id of a peer with no offers yet (the drain target
    /// once exactly one offer has landed elsewhere).
    fn unoffered_peer(&self) -> &'static str {
        self.offers
            .iter()
            .find(|(_, counter)| counter.lock().unwrap().is_empty())
            .map(|(id, _)| *id)
            .expect("a peer without offers")
    }

    /// Join one more silent peer mid-flight.
    async fn join(&mut self, node_id: &'static str) {
        let counter = join_silent_peer(
            &self.coord_state,
            self.coord_addr,
            &self.coord_pubkey,
            node_id,
        )
        .await;
        self.offers.push((node_id, counter));
    }
}

/// Multi-wave exclusion: a 30s task timeout saves the tried
/// prefix, and the next poll skips it instead of replaying
/// silent peers — reaching healthy capacity instead.
#[tokio::test]
async fn retry_timeout_prefix_skipped_on_next_wave() {
    use runner::github::client::GithubClient;
    use runner::github::webhooks::{run_coordinator, DispatchContext, JitScope, QueuePoller};
    use runner::governor::cgroup::CgroupSlice;

    let (base, stub) = serve_jobs_stub(vec![serde_json::json!({
        "id": 301, "run_id": 100, "name": "cpu-retry",
        "status": "queued", "labels": ["self-hosted", "runner", "cpu-2"],
    })])
    .await;

    // Coordinator with zero local slots (force peer routes).
    let coord_state = new_shared_state();
    coord_state.write().await.last_slots = 0;
    let coord_role = Arc::new(CoordinatorRole::new(authority(), coord_state.clone(), None));
    let coord_keys = generate_keypair();
    let coord_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: coord_keys.clone(),
        },
        coord_role,
    )
    .await
    .unwrap();
    let coord_addr = coord_tx.local_addr();
    coord_state
        .write()
        .await
        .set_peer_transport(coord_tx.clone());

    // Wave 1 fleet: 8 silent peers (more than one 30s wave of 5s
    // offers can try, so the task timeout always fires mid-loop).
    let mut silents = Vec::new();
    for node in ["w1", "w2", "w3", "w4", "w5", "w6", "w7", "w8"] {
        let counter =
            join_silent_peer(&coord_state, coord_addr, &coord_keys.public_b64, node).await;
        silents.push((node, counter));
    }

    let mk_client = || {
        GithubClient::new("stub-token")
            .unwrap()
            .with_base_url(base.clone())
    };
    let poller = QueuePoller::new(mk_client(), "o".to_string(), "r".to_string())
        .with_interval(Duration::from_secs(3600));
    let dispatch = DispatchContext {
        github: mk_client(),
        scope: JitScope::Repo {
            owner: "o".to_string(),
            repo: "r".to_string(),
        },
        runner_group_id: 1,
        worker_version: "2.338.2".to_string(),
        worker_sha256: None,
        allow_unverified_worker: true,
        risk_hook: runner::github::webhooks::ignore_risk_notice,
        sandboxed: false,
        strict: false,
        network_egress_filtering: false,
        timeout: Duration::from_secs(60),
        cache_url: None,
        cache_token: None,
        repo_slug: Some("o/r".to_string()),
        mirrors: runner_core::config::SandboxMirrorsConfig {
            enabled: false,
            ..runner_core::config::SandboxMirrorsConfig::default()
        },
        workspaces: runner_core::config::SandboxWorkspacesConfig {
            enabled: false,
            ..runner_core::config::SandboxWorkspacesConfig::default()
        },
        tool_cache: None,
        trust_scoped: true,
        telemetry: runner_core::config::TelemetryConfig::default(),
        air_gapped: false,
    };
    let coding = tokio::spawn(run_coordinator(
        poller,
        Some(dispatch),
        None,
        coord_state.clone(),
        CgroupSlice::system_default(),
    ));
    coord_state.read().await.wakeup().notify_one();

    // Wave 1 ends in the 30s task timeout: the tried prefix (6+)
    // persists in state, one offer per tried peer.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let saved = loop {
        let saved = coord_state.read().await.tried_exclusions("github", "301");
        if !saved.is_empty() {
            break saved;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "wave-1 prefix never saved"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        saved.len() >= 6,
        "prefix too short to prove skipping: {saved:?}"
    );
    for node in &saved {
        let count = silents
            .iter()
            .find(|(id, _)| id == node)
            .map(|(_, c)| c.lock().unwrap().len());
        assert_eq!(count, Some(1), "saved peer {node} offer count");
    }

    // Wave 2 capacity: a real donor that accepts CPU work.
    let recorder = Arc::new(RecordingExecutor {
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let peer_state = new_shared_state();
    peer_state.write().await.seed_from_config(&donor_config());
    let peer_role = Arc::new(PeerRole::new(recorder.clone(), peer_state));
    let peer_keys = generate_keypair();
    let peer_tx = PeerTransport::spawn(
        TransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            keys: peer_keys.clone(),
        },
        peer_role,
    )
    .await
    .unwrap();
    let peer_addr = peer_tx.local_addr();
    peer_tx
        .add_session("coordinator", &coord_keys.public_b64, coord_addr)
        .await
        .unwrap();
    peer_tx
        .announce(
            coord_addr,
            JoinAnnounce {
                proto: PROTO_TAG.to_string(),
                node_id: "healthy".to_string(),
                pubkey_b64: peer_keys.public_b64,
                token: invite_token(&authority()),
                listen_port: peer_addr.port(),
                max_cores: 4,
                max_ram_mb: 8192,
                max_vram_mb: None,
                capabilities: Vec::new(),
                reflexive: None,
                lan: None,
                host_id: None,
                node_origin: runner::mesh::proto::NodeOrigin::OwnHardware,
            },
        )
        .await
        .unwrap();
    assert!(wait_for_active(&coord_state, "healthy").await);
    coord_state.read().await.wakeup().notify_one();

    // Wave 2 reaches the healthy peer and completes the job...
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let seen = recorder.seen.lock().unwrap().contains(&301);
        let jobs = coord_state.read().await.in_flight_jobs();
        let released = !jobs.iter().any(|j| j.provider == "github" && j.id == "301");
        if seen && released {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "wave 2 stalled (seen={seen}, released={released})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // ...without replaying a single saved-prefix offer.
    for node in &saved {
        let count = silents
            .iter()
            .find(|(id, _)| id == node)
            .map(|(_, c)| c.lock().unwrap().len());
        assert_eq!(count, Some(1), "replayed saved peer {node}");
    }
    coding.abort();
    stub.abort();
}

/// Cancelling mid-retry abandons the detached task: the pending
/// offer clears, cooling engages, and no second offer ever flies
/// (without the per-attempt gate the other peer would be tried).
#[tokio::test]
async fn cancelled_retry_abandons_without_second_offer() {
    let fleet = silent_fleet(&["sweep-a", "sweep-b"]).await;
    fleet.coord_state.read().await.wakeup().notify_one();
    // Wait for the first offer to land (either peer), then cancel.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while fleet.total_offers() == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "first offer never landed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        fleet.coord_state.write().await.job_cancel("201"),
        vec!["github".to_string()]
    );
    // Cancel clears tracking at once, but the proof is what the
    // detached task does next: wait past the in-flight 5s offer
    // timeout (a hard floor — the gate decision lands just after
    // it), then pin the terminal state.
    tokio::time::sleep(Duration::from_millis(6100)).await;
    // No second offer ever flew (without the gate the other peer
    // would have been tried), pending stayed clear, cooling holds.
    assert_eq!(fleet.total_offers(), 1);
    assert!(fleet
        .coord_state
        .read()
        .await
        .pending_peer_offers()
        .is_empty());
    assert!(fleet
        .coord_state
        .read()
        .await
        .is_cancelled_cooling("github", "201"));
    fleet.coding.abort();
    fleet.stub.abort();
}

/// Draining mid-retry steers the recompute: the drained peer is
/// skipped even though it fits, so the job waits instead of
/// offering a node the operator pulled.
#[tokio::test]
async fn drained_peer_is_skipped_on_retry() {
    let fleet = silent_fleet(&["sweep-a", "sweep-b"]).await;
    fleet.coord_state.read().await.wakeup().notify_one();
    // Wait for the first offer to land (either peer), then drain
    // the other one before the retry recompute runs.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while fleet.total_offers() == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "first offer never landed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let drained = fleet.unoffered_peer().to_string();
    fleet
        .coord_state
        .write()
        .await
        .drain_node(drained.clone(), "test drain".to_string());
    // The retry recompute must skip the drained peer: terminal
    // Wait with exactly one offer total, zero on the drained node.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if fleet
            .coord_state
            .read()
            .await
            .pending_peer_offers()
            .is_empty()
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "pending offer never settled"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(fleet.total_offers(), 1);
    assert_eq!(fleet.offers_on(&drained), 0);
    fleet.coding.abort();
    fleet.stub.abort();
}

/// A fleet that grows mid-retry cannot strand the pending offer:
/// one peer at spawn bounds the loop at two attempts, two peers
/// join mid-flight, both attempts burn out, and the post-loop
/// cleanup still settles — exactly two offers, nothing stranded
/// until TTL.
#[tokio::test]
async fn retry_bound_exhaustion_still_settles_pending() {
    let mut fleet = silent_fleet(&["sweep-a"]).await;
    fleet.coord_state.read().await.wakeup().notify_one();
    // Wait for the first offer, then grow the fleet past the
    // spawn-time bound before any retry recompute runs.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while fleet.total_offers() == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "first offer never landed"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    fleet.join("sweep-b").await;
    fleet.join("sweep-c").await;
    // Both bounded attempts burn their 5s offers; the entry must
    // clear at terminal (a TTL stranding would take 5 minutes).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
    loop {
        if fleet
            .coord_state
            .read()
            .await
            .pending_peer_offers()
            .is_empty()
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "pending offer stranded past the attempt bound"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(fleet.total_offers(), 2);
    fleet.coding.abort();
    fleet.stub.abort();
}

/// Detached Wait clears the tried prefix: with w1 pre-saved from
/// a prior timeout, the wave skips it, exhausts w2, and the Wait
/// terminal wipes the slate for re-probing (no replay, nothing
/// stranded).
#[tokio::test]
async fn detached_wait_clears_tried_prefix_for_reprobe() {
    let fleet = silent_fleet(&["w1", "w2"]).await;
    fleet
        .coord_state
        .write()
        .await
        .save_tried_exclusions("github", "201", &["w1".to_string()]);
    fleet.coord_state.read().await.wakeup().notify_one();
    // w2 burns its 5s offer, then the recompute finds the fleet
    // exhausted and the Wait terminal clears tried.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
    loop {
        let tried_empty = fleet
            .coord_state
            .read()
            .await
            .tried_exclusions("github", "201")
            .is_empty();
        if tried_empty && fleet.total_offers() == 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "wraparound never cleared"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // w1 never re-offered (skipped), w2 offered once, nothing stranded.
    assert_eq!(fleet.offers_on("w1"), 0);
    assert_eq!(fleet.offers_on("w2"), 1);
    assert!(fleet
        .coord_state
        .read()
        .await
        .pending_peer_offers()
        .is_empty());
    fleet.coding.abort();
    fleet.stub.abort();
}
