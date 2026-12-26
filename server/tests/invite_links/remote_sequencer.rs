//! Calls to a remote sequencer named by an invite link, and what this home
//! stores from its answer. Two real servers: `HOME` homes the redeemer, `PEER`
//! sequences the linked group. The transport records everything `HOME` sends.

use std::sync::{Mutex, OnceLock};

use catbird_server::{
    identity::{did_doc::build_service_did_document, DID_WEB_WELL_KNOWN_PATH},
    sim_hooks::{scope_sim_ds, SimDsHooks, SimHttpRequest},
};

use super::*;

const HOME: &str = "did:web:home.invite.example.com";
const PEER: &str = "did:web:peer.invite.example.com";
const OTHER: &str = "did:web:other.invite.example.com";
const HOME_HOST: &str = "home.invite.example.com";
const PEER_HOST: &str = "peer.invite.example.com";
const RELAY_SECRET: &str = "invite-links-remote-sequencer-secret";
const REDEEM_RELAY: &str = "/xrpc/blue.catbird.mlsDS.relayInviteLinkMutation";
const EVENT_DELIVERY: &str = "/xrpc/blue.catbird.mlsDS.deliverJoinRequestEvent";

/// The DID document a sequencer publishes for the shared test receipt key.
pub(super) fn sequencer_did_document(did: &str, host: &str) -> Value {
    let service_key = p256::ecdsa::SigningKey::from_slice(&[0x17; 32]).unwrap();
    build_service_did_document(
        did,
        &format!("https://{host}"),
        service_key.verifying_key(),
        Some(&http::proof_i13_signer_for(did).verifying_key()),
    )
}

/// Restores the federation environment when a test ends or fails.
struct FederationEnv;

impl FederationEnv {
    fn new(mode: &str) -> Self {
        std::env::set_var("FEDERATION_GROUP_RELAY_HMAC_SECRET", RELAY_SECRET);
        let env = Self;
        env.mode(mode);
        env
    }

    fn mode(&self, mode: &str) {
        std::env::set_var("FEDERATION_MODE", mode);
    }

    fn kill_switch(&self, on: bool) {
        std::env::set_var(
            "FEDERATION_EMERGENCY_KILL_SWITCH",
            if on { "on" } else { "off" },
        );
    }
}

impl Drop for FederationEnv {
    fn drop(&mut self) {
        for name in [
            "FEDERATION_MODE",
            "FEDERATION_GROUP_RELAY_HMAC_SECRET",
            "FEDERATION_EMERGENCY_KILL_SWITCH",
        ] {
            std::env::remove_var(name);
        }
    }
}

type Target = (Router, Arc<SimDsHooks>);
type EditReply = Box<dyn FnMut(&mut Value) + Send>;

/// What passes between the two servers.
#[derive(Default)]
struct Wire {
    home: OnceLock<Target>,
    peer: OnceLock<Target>,
    /// Every resolution and request `HOME` starts.
    home_outbound: Mutex<Vec<String>>,
    /// `(path, status)` of every request `HOME` answers.
    home_answers: Mutex<Vec<(String, StatusCode)>>,
    /// Applied once to `PEER`'s next redemption answer.
    edit_reply: Mutex<Option<EditReply>>,
    /// `(conversation, is_remote, sequencer)` recorded at `HOME` while the
    /// next redemption is in flight.
    record_in_flight: Mutex<Option<(Uuid, Option<&'static str>)>>,
}

struct Pair {
    _dbs: [DisposableDatabase; 2],
    home_pool: DbPool,
    peer_pool: DbPool,
    home_router: Router,
    peer_router: Router,
    home_hooks: Arc<SimDsHooks>,
    peer_hooks: Arc<SimDsHooks>,
    wire: Arc<Wire>,
    /// A group `PEER` sequences, and its admin.
    peer_group: Uuid,
    peer_admin: Identity,
    /// A group `HOME` sequences, and its admin.
    home_group: Uuid,
    home_admin: Identity,
}

/// Record a conversation head at a server without building its history.
async fn record_conversation(pool: &DbPool, id: Uuid, sequencer: Option<&str>) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO chat.conversations(conversation_id, kind, lifecycle, current_generation, \
             current_state_version, next_entry_seq, created_at, is_remote, sequencer_ds, \
             sequencer_term) \
         VALUES ($1, 'group', 'active', 1, 1, 2, now(), $2 IS NOT NULL, $2, 1)",
    )
    .bind(id)
    .bind(sequencer)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn set_peer_status(pool: &DbPool, peer: &str, status: &str) {
    sqlx::query(
        "INSERT INTO federation_peers(ds_did, status) VALUES ($1, $2) \
         ON CONFLICT (ds_did) DO UPDATE SET status = EXCLUDED.status",
    )
    .bind(peer)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

fn hooks(self_did: &'static str, host: &str, wire: &Arc<Wire>, pool: DbPool) -> Arc<SimDsHooks> {
    let wire = Arc::clone(wire);
    Arc::new(SimDsHooks {
        service_did: self_did.to_owned(),
        self_endpoint: format!("https://{host}"),
        signing_key_pem: None,
        group_relay_hmac_secret: Some(RELAY_SECRET.to_owned()),
        http_transport: Arc::new(move |request: SimHttpRequest| {
            let wire = Arc::clone(&wire);
            let pool = pool.clone();
            Box::pin(async move {
                let path = request.url.path().to_owned();
                let host = request.url.host_str().unwrap_or_default().to_owned();
                if self_did == HOME {
                    let sent = format!("{host}{path}");
                    wire.home_outbound.lock().unwrap().push(sent);
                }
                let (did, target) = match host.as_str() {
                    HOME_HOST => (HOME, &wire.home),
                    PEER_HOST => (PEER, &wire.peer),
                    other => return Err(format!("unexpected host {other}")),
                };
                if path == DID_WEB_WELL_KNOWN_PATH {
                    let document = sequencer_did_document(did, &host);
                    return ::http::Response::builder()
                        .status(StatusCode::OK)
                        .body(serde_json::to_vec(&document).unwrap())
                        .map_err(|error| error.to_string());
                }
                let (router, target_hooks) = target.get().cloned().ok_or("router unset")?;
                let uri = match request.url.query() {
                    Some(query) => format!("{path}?{query}"),
                    None => path.clone(),
                };
                let mut relayed = Request::new(Body::from(request.body));
                *relayed.method_mut() = request.method;
                *relayed.uri_mut() = uri.parse().map_err(|error| format!("uri: {error}"))?;
                *relayed.headers_mut() = request.headers;
                let (parts, body) = scope_sim_ds(target_hooks, router.oneshot(relayed))
                    .await
                    .map_err(|error| error.to_string())?
                    .into_parts();
                let mut body = axum::body::to_bytes(body, usize::MAX)
                    .await
                    .map_err(|error| error.to_string())?
                    .to_vec();
                if did == HOME {
                    let answer = (path.clone(), parts.status);
                    wire.home_answers.lock().unwrap().push(answer);
                }
                if path == REDEEM_RELAY {
                    let edit = wire.edit_reply.lock().unwrap().take();
                    if let Some(mut edit) = edit {
                        let mut reply = serde_json::from_slice(&body).unwrap();
                        edit(&mut reply);
                        body = serde_json::to_vec(&reply).unwrap();
                    }
                    let recorded = wire.record_in_flight.lock().unwrap().take();
                    if let Some((id, sequencer)) = recorded {
                        record_conversation(&pool, id, sequencer).await;
                    }
                }
                let mut response = ::http::Response::builder().status(parts.status);
                for (name, value) in &parts.headers {
                    response = response.header(name, value);
                }
                response.body(body).map_err(|error| error.to_string())
            })
        }),
        dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.36".parse().unwrap()])),
        retain_application_ciphertext: false,
    })
}

fn resolver(pool: &DbPool, self_did: &'static str, wire: &Arc<Wire>) -> Arc<DsResolver> {
    let wire = Arc::clone(wire);
    let host = if self_did == HOME {
        HOME_HOST
    } else {
        PEER_HOST
    };
    Arc::new(
        DsResolver::new(
            pool.clone(),
            reqwest::Client::new(),
            self_did.to_owned(),
            format!("https://{host}"),
            None,
            300,
        )
        .with_destination_resolver_hook(Arc::new(move |target: &str| {
            if self_did == HOME {
                let resolved = format!("resolve {target}");
                wire.home_outbound.lock().unwrap().push(resolved);
            }
            let host = match target {
                HOME => HOME_HOST,
                PEER => PEER_HOST,
                _ => return None,
            };
            Some(Box::pin(async move {
                Ok(ValidatedRemoteDestination {
                    url: url::Url::parse(&format!("https://{host}")).unwrap(),
                    host: host.to_owned(),
                    addrs: vec!["93.184.216.36:443".parse().unwrap()],
                })
            }))
        }))
        // Every account but the peer group's own is homed at `HOME`.
        .with_user_did_resolver_hook(Arc::new(|_: &str| {
            Some(Ok(DsEndpoint {
                did: HOME.to_owned(),
                endpoint: format!("https://{HOME_HOST}"),
                supported_cipher_suites: None,
                federation_capabilities: None,
            }))
        })),
    )
}

async fn server(
    pool: &DbPool,
    did: &'static str,
    hooks: &Arc<SimDsHooks>,
    wire: &Arc<Wire>,
) -> Router {
    let resolver = resolver(pool, did, wire);
    let (chat, runtime) = scope_sim_ds(
        Arc::clone(hooks),
        http::router_and_runtime_for_authenticated_acceptance_with(pool.clone(), |runtime| {
            runtime
                .with_sim_allow_all_relationships()
                .unwrap()
                .with_i13_receipt_signer(http::proof_i13_signer_for(did))
                .with_resolver(resolver)
                .with_sim_hooks(Arc::clone(hooks))
        }),
    )
    .await;
    let relay = GroupRelayState::for_test(
        pool.clone(),
        did.to_owned(),
        RELAY_SECRET.as_bytes(),
        Some(Arc::new(http::proof_i13_signer_for(did))),
    )
    .with_chat_runtime(runtime)
    .with_sim_hooks(Arc::clone(hooks));
    chat.merge(group_relay_router(relay))
}

async fn seeded_group(pool: &DbPool, did: &str) -> (Uuid, Identity) {
    let group = seed_clean_slate_application_fixture(pool, false, did, None)
        .await
        .expect("seed group");
    let admin = Identity::from_fixture_party(
        &group.sender_did,
        group.sender_device_id,
        &group.sender_key_id,
        &group.sender_ed25519_seed,
    )
    .await;
    sqlx::query("UPDATE chat.devices SET dpop_jkt = NULL WHERE user_did = $1")
        .bind(&admin.device.did)
        .execute(pool)
        .await
        .unwrap();
    (group.conversation_id, admin)
}

impl Pair {
    /// Two servers; `PEER` admits `HOME`, and `HOME` has no record of `PEER`.
    async fn start() -> Self {
        let home_db = fresh_fully_migrated_db("chat_invite_links_").await;
        let peer_db = fresh_fully_migrated_db("chat_invite_links_").await;
        let home_pool = home_db.connect(8).await;
        let peer_pool = peer_db.connect(8).await;
        http::ensure_fence(&home_pool).await;
        http::ensure_fence(&peer_pool).await;
        let (home_group, home_admin) = seeded_group(&home_pool, HOME).await;
        let (peer_group, peer_admin) = seeded_group(&peer_pool, PEER).await;
        set_peer_status(&peer_pool, HOME, "allow").await;

        let wire = Arc::new(Wire::default());
        let home_hooks = hooks(HOME, HOME_HOST, &wire, home_pool.clone());
        let peer_hooks = hooks(PEER, PEER_HOST, &wire, home_pool.clone());
        let home_router = server(&home_pool, HOME, &home_hooks, &wire).await;
        let peer_router = server(&peer_pool, PEER, &peer_hooks, &wire).await;
        let _ = wire
            .home
            .set((home_router.clone(), Arc::clone(&home_hooks)));
        let _ = wire
            .peer
            .set((peer_router.clone(), Arc::clone(&peer_hooks)));
        Self {
            _dbs: [home_db, peer_db],
            home_pool,
            peer_pool,
            home_router,
            peer_router,
            home_hooks,
            peer_hooks,
            wire,
            peer_group,
            peer_admin,
            home_group,
            home_admin,
        }
    }

    async fn link(&self, mode: &str) -> CreatedLinkFixture {
        scope_sim_ds(
            Arc::clone(&self.peer_hooks),
            create_invite_link_ok(
                &self.peer_pool,
                &self.peer_router,
                &self.peer_admin,
                self.peer_group,
                PEER,
                mode,
                None,
                None,
                None,
            ),
        )
        .await
    }

    /// Redeem a link naming `sequencer` at `HOME`.
    async fn redeem_at(
        &self,
        redeemer: &Identity,
        link: &CreatedLinkFixture,
        conversation: Uuid,
        sequencer: &str,
    ) -> (StatusCode, Value) {
        let package = redeemer.mint_key_package(Utc::now(), 24 * 7);
        scope_sim_ds(
            Arc::clone(&self.home_hooks),
            redeem_invite_link_via_http(
                &self.home_router,
                redeemer,
                conversation,
                link.invite_link_id,
                &link.invite_secret,
                sequencer,
                &package,
                true,
                false,
            ),
        )
        .await
    }

    async fn redeem(&self, redeemer: &Identity, link: &CreatedLinkFixture) -> (StatusCode, Value) {
        self.redeem_at(redeemer, link, self.peer_group, PEER).await
    }

    async fn newcomer(&self) -> Identity {
        Identity::enroll(&self.home_pool, "active").await
    }

    /// `request` is built inside the server's scope, which sets the audience
    /// its token names.
    async fn send_home(&self, request: impl FnOnce() -> Request<Body>) -> (StatusCode, Value) {
        scope_sim_ds(Arc::clone(&self.home_hooks), async {
            http::send(self.home_router.clone(), request()).await
        })
        .await
    }

    async fn read_home(&self, reader: &Identity, method: &str, group: Uuid) -> (StatusCode, Value) {
        let query = format!(
            "actorDeviceId={}&conversationId={group}",
            reader.device.device_id
        );
        let nsid = format!("blue.catbird.chat.{method}");
        self.send_home(|| http::unsigned_get_request(&reader.device, &nsid, &query))
            .await
    }

    async fn preview(&self, link: &CreatedLinkFixture, sequencer: &str) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .uri(format!(
                "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}&sequencerDid={sequencer}",
                link.invite_link_id
            ))
            .body(Body::empty())
            .unwrap();
        let client: SocketAddr = "198.51.100.7:4000".parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(client));
        self.send_home(|| request).await
    }

    fn take_outbound(&self) -> Vec<String> {
        std::mem::take(&mut *self.wire.home_outbound.lock().unwrap())
    }

    fn edit_next_reply(&self, edit: impl FnMut(&mut Value) + Send + 'static) {
        *self.wire.edit_reply.lock().unwrap() = Some(Box::new(edit));
    }

    /// `(memberships, join requests)` `HOME` stored for `did` with `PEER`.
    async fn stored(&self, did: &str) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM chat.remote_group_memberships \
                      WHERE user_did = $1 AND sequencer_did = $2), \
                    (SELECT count(*) FROM chat.remote_join_requests \
                      WHERE requester_did = $1 AND sequencer_did = $2)",
        )
        .bind(did)
        .bind(PEER)
        .fetch_one(&self.home_pool)
        .await
        .unwrap()
    }

    /// A membership row naming `PEER` for a conversation `HOME` sequences.
    async fn record_membership(&self, group: Uuid, did: &str) {
        sqlx::query(
            "INSERT INTO chat.remote_group_memberships(conversation_id, user_did, sequencer_did, \
                 status, evidence_seq, evidence_entry_id, updated_at) \
             VALUES ($1, $2, $3, 'active', 1, $4, now())",
        )
        .bind(group)
        .bind(did)
        .bind(PEER)
        .bind(Uuid::new_v4())
        .execute(&self.home_pool)
        .await
        .unwrap();
    }
}

fn assert_refused(reply: &(StatusCode, Value), context: &str) {
    assert_eq!(reply.0, StatusCode::UNAUTHORIZED, "{context}: {}", reply.1);
    assert_eq!(reply.1["error"], "NotAuthorized", "{context}");
}

#[tokio::test]
async fn an_invite_link_reaches_only_a_peer_the_policy_admits() {
    let _lock = FED_ENV_LOCK.lock().await;
    let env = FederationEnv::new("allowlist");
    let pair = Pair::start().await;
    let open = pair.link("open").await;
    let approval = pair.link("approvalRequired").await;
    let bob = pair.newcomer().await;

    // No record, or one that does not admit the peer: nothing is resolved or sent.
    for status in [None, Some("pending"), Some("suspend"), Some("block")] {
        if let Some(status) = status {
            set_peer_status(&pair.home_pool, PEER, status).await;
        }
        let context = format!("peer status {status:?}");
        for link in [&open, &approval] {
            assert_refused(&pair.redeem(&bob, link).await, &context);
        }
        let (code, body) = pair.preview(&open, PEER).await;
        assert_ne!(code, StatusCode::OK, "{context}: {body}");
        assert_eq!(body["error"], "FederationRelayUnavailable", "{context}");
        assert_eq!(pair.take_outbound(), Vec::<String>::new(), "{context}");
        assert_eq!(pair.stored(&bob.device.did).await, (0, 0), "{context}");
    }

    // A closed gate stays a retryable failure, even for an allowed peer.
    set_peer_status(&pair.home_pool, PEER, "allow").await;
    for closed in ["off", "kill switch"] {
        env.mode(if closed == "off" { "off" } else { "allowlist" });
        env.kill_switch(closed == "kill switch");
        let (code, body) = pair.redeem(&bob, &open).await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{closed}: {body}");
        let (code, body) = pair.preview(&open, PEER).await;
        assert_ne!(code, StatusCode::OK, "{closed}: {body}");
        assert_eq!(pair.take_outbound(), Vec::<String>::new(), "{closed}");
    }
    env.kill_switch(false);

    // A link to this server needs no peer, whatever the mode.
    env.mode("off");
    let own = scope_sim_ds(
        Arc::clone(&pair.home_hooks),
        create_invite_link_ok(
            &pair.home_pool,
            &pair.home_router,
            &pair.home_admin,
            pair.home_group,
            HOME,
            "open",
            None,
            None,
            None,
        ),
    )
    .await;
    let (code, body) = pair.preview(&own, HOME).await;
    assert_eq!(code, StatusCode::OK, "own preview: {body}");
    let (code, body) = pair.redeem_at(&bob, &own, pair.home_group, HOME).await;
    assert_eq!(code, StatusCode::OK, "own link: {body}");
    assert_eq!(body["outcome"], "joinedAwaitingLeaf");
    assert_eq!(pair.take_outbound(), Vec::<String>::new(), "own link");

    // An allowed peer under the allowlist, then an unrecorded one in open mode.
    for (mode, status) in [("allowlist", Some("allow")), ("open_intelligent", None)] {
        env.mode(mode);
        if status.is_none() {
            sqlx::query("DELETE FROM federation_peers WHERE ds_did = $1")
                .bind(PEER)
                .execute(&pair.home_pool)
                .await
                .unwrap();
        }
        let (code, body) = pair.preview(&open, PEER).await;
        assert_eq!(code, StatusCode::OK, "{mode} preview: {body}");
        let joiner = pair.newcomer().await;
        let (code, body) = pair.redeem(&joiner, &open).await;
        assert_eq!(code, StatusCode::OK, "{mode} join: {body}");
        assert_eq!(body["outcome"], "joinedAwaitingLeaf");
        assert_eq!(pair.stored(&joiner.device.did).await, (1, 0), "{mode}");
        let (code, body) = pair.redeem(&joiner, &open).await;
        assert_eq!(code, StatusCode::OK, "{mode} rejoin: {body}");
        assert_eq!(body["outcome"], "alreadyParticipant");
        let knocker = pair.newcomer().await;
        let (code, body) = pair.redeem(&knocker, &approval).await;
        assert_eq!(code, StatusCode::OK, "{mode} knock: {body}");
        assert_eq!(body["outcome"], "joinRequested");
        assert_eq!(pair.stored(&knocker.device.did).await, (0, 1), "{mode}");
    }
}

#[tokio::test]
async fn reads_of_a_remote_group_reach_only_a_peer_the_policy_admits() {
    let _lock = FED_ENV_LOCK.lock().await;
    let _env = FederationEnv::new("allowlist");
    let pair = Pair::start().await;
    let bob = pair.newcomer().await;
    pair.record_membership(pair.peer_group, &bob.device.did)
        .await;

    for method in [
        "getConversationState",
        "listInviteLinks",
        "listJoinRequests",
    ] {
        let reply = pair.read_home(&bob, method, pair.peer_group).await;
        assert_refused(&reply, method);
        assert_eq!(pair.take_outbound(), Vec::<String>::new(), "{method}");
    }

    // The same reads leave for the peer once it is allowed.
    set_peer_status(&pair.home_pool, PEER, "allow").await;
    for method in [
        "getConversationState",
        "listInviteLinks",
        "listJoinRequests",
    ] {
        pair.read_home(&bob, method, pair.peer_group).await;
        assert_ne!(pair.take_outbound(), Vec::<String>::new(), "{method}");
    }
}

#[tokio::test]
async fn a_remote_answer_never_replaces_a_recorded_conversation() {
    let _lock = FED_ENV_LOCK.lock().await;
    let _env = FederationEnv::new("allowlist");
    let pair = Pair::start().await;
    set_peer_status(&pair.home_pool, PEER, "allow").await;
    let open = pair.link("open").await;
    let approval = pair.link("approvalRequired").await;

    // The redemption itself names a conversation this server sequences.
    for link in [&open, &approval] {
        let reply = pair
            .redeem_at(&pair.home_admin, link, pair.home_group, PEER)
            .await;
        assert_refused(&reply, "local conversation");
        assert_eq!(pair.take_outbound(), Vec::<String>::new());
    }
    assert_eq!(pair.stored(&pair.home_admin.device.did).await, (0, 0));

    // The answer names it instead.
    let group = pair.home_group;
    for link in [&open, &approval] {
        let bob = pair.newcomer().await;
        pair.edit_next_reply(move |reply| {
            for path in [
                "/conversationId",
                "/entry/conversationId",
                "/recovery/conversationId",
                "/joinRequest/conversationId",
            ] {
                if let Some(value) = reply.pointer_mut(path) {
                    *value = json!(group);
                }
            }
        });
        assert_refused(&pair.redeem(&bob, link).await, "answered conversation");
        assert_eq!(pair.stored(&bob.device.did).await, (0, 0));
    }

    // It is recorded, as local or as another sequencer's, during the call and
    // then before it.
    for sequencer in [None, Some(OTHER)] {
        for link in [&open, &approval] {
            let bob = pair.newcomer().await;
            *pair.wire.record_in_flight.lock().unwrap() = Some((pair.peer_group, sequencer));
            assert_refused(&pair.redeem(&bob, link).await, "recorded in flight");
            assert_eq!(pair.stored(&bob.device.did).await, (0, 0));
            pair.take_outbound();
            assert_refused(&pair.redeem(&bob, link).await, "recorded before");
            assert_eq!(pair.take_outbound(), Vec::<String>::new());

            let mut tx = pair.home_pool.begin().await.unwrap();
            sqlx::query("SET LOCAL session_replication_role = replica")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("DELETE FROM chat.conversations WHERE conversation_id = $1")
                .bind(pair.peer_group)
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
    }

    // This server's mirror of the same sequencer's group is no conflict.
    record_conversation(&pair.home_pool, pair.peer_group, Some(PEER)).await;
    let bob = pair.newcomer().await;
    let (code, body) = pair.redeem(&bob, &open).await;
    assert_eq!(code, StatusCode::OK, "own mirror: {body}");
    assert_eq!(pair.stored(&bob.device.did).await, (1, 0));
}

#[tokio::test]
async fn an_approval_never_replaces_a_recorded_conversation() {
    let _lock = FED_ENV_LOCK.lock().await;
    let _env = FederationEnv::new("allowlist");
    let pair = Pair::start().await;
    set_peer_status(&pair.home_pool, PEER, "allow").await;
    let link = pair.link("approvalRequired").await;
    let bob = pair.newcomer().await;
    let (code, knock) = pair.redeem(&bob, &link).await;
    assert_eq!(code, StatusCode::OK, "{knock}");
    record_conversation(&pair.home_pool, pair.peer_group, None).await;

    let (_, prior) = load_head_coord(&pair.peer_pool, pair.peer_group).await;
    let approval = json!({
        "$type": "blue.catbird.chat.defs#joinRequestApproveBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-APPROVE\u{0000}",
        "conversationId": pair.peer_group,
        "joinRequestId": knock["joinRequest"]["joinRequestId"],
        "joinRequestDigest": knock["joinRequest"]["redemptionDigest"]["$bytes"],
        "decision": "approve",
        "transitionId": Uuid::new_v4(),
        "idempotencyKey": Uuid::new_v4(),
        "actorDid": pair.peer_admin.device.did,
        "actorDeviceId": pair.peer_admin.device.device_id,
        "keyId": pair.peer_admin.key_id,
        "authGeneration": pair.peer_admin.auth_generation,
        "prior": prior,
        "next": next_state_version_coord(&prior),
        "signedAt": ts_ms(Utc::now()),
    });
    let signed = sign_mutation_json_for_test(&approval, &pair.peer_admin.ed25519).unwrap();
    let (code, body) = scope_sim_ds(Arc::clone(&pair.peer_hooks), async {
        http::send(
            pair.peer_router.clone(),
            http::unsigned_json_request(
                &pair.peer_admin.device,
                "blue.catbird.chat.resolveJoinRequest",
                serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
            ),
        )
        .await
    })
    .await;
    assert_eq!(code, StatusCode::OK, "approve: {body}");

    let answer = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let answered = pair
                .wire
                .home_answers
                .lock()
                .unwrap()
                .iter()
                .find(|(path, _)| path == EVENT_DELIVERY)
                .map(|(_, status)| *status);
            if let Some(status) = answered {
                break status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the approval was delivered");
    assert_eq!(answer, StatusCode::FORBIDDEN);
    assert_eq!(pair.stored(&bob.device.did).await.0, 0);
}

#[tokio::test]
async fn an_unproven_remote_answer_is_not_stored() {
    let _lock = FED_ENV_LOCK.lock().await;
    let _env = FederationEnv::new("allowlist");
    let pair = Pair::start().await;
    set_peer_status(&pair.home_pool, PEER, "allow").await;
    let open = pair.link("open").await;
    let approval = pair.link("approvalRequired").await;

    let other_signature = json!({ "$bytes": STANDARD.encode([7u8; 64]) });
    let other_digest = json!({ "$bytes": STANDARD.encode([7u8; 32]) });
    let joined: Vec<(&str, Value)> = vec![
        ("/entry/seq", json!(9_000)),
        ("/entry/entryId", json!(Uuid::new_v4())),
        ("/entry/next/stateVersion", json!(9_000)),
        ("/entry/sequencerReceipt/seq", json!(9_000)),
        ("/entry/sequencerReceipt/signature", other_signature.clone()),
        ("/entry/signedRequest/signature", other_signature),
        ("/entry", Value::Null),
        ("/outcome", json!("somethingElse")),
    ];
    let knocked: Vec<(&str, Value)> = vec![
        ("/joinRequest/redemptionDigest", other_digest),
        ("/joinRequest/inviteLinkId", json!(Uuid::new_v4())),
        ("/joinRequest/joinRequestId", Value::Null),
        ("/joinRequest", Value::Null),
    ];
    for (link, edits) in [(&open, joined), (&approval, knocked)] {
        for (path, value) in edits {
            let bob = pair.newcomer().await;
            pair.edit_next_reply(move |reply| {
                *reply.pointer_mut(path).expect("edited field exists") = value.clone();
            });
            assert_refused(&pair.redeem(&bob, link).await, path);
            assert_eq!(pair.stored(&bob.device.did).await, (0, 0), "{path}");
        }
    }
}

#[tokio::test]
async fn a_recorded_conversation_outranks_a_conflicting_membership_row() {
    let _lock = FED_ENV_LOCK.lock().await;
    let _env = FederationEnv::new("allowlist");
    let pair = Pair::start().await;
    set_peer_status(&pair.home_pool, PEER, "allow").await;
    let admin = &pair.home_admin;
    let group = pair.home_group;

    let methods = [
        "getConversationState",
        "listInviteLinks",
        "listJoinRequests",
    ];
    let mut before = Vec::new();
    for method in methods {
        let (code, body) = pair.read_home(admin, method, group).await;
        assert_eq!(code, StatusCode::OK, "{method}: {body}");
        before.push(body);
    }
    pair.record_membership(group, &admin.device.did).await;
    for (method, before) in methods.into_iter().zip(before) {
        let (code, body) = pair.read_home(admin, method, group).await;
        assert_eq!(code, StatusCode::OK, "{method}: {body}");
        assert_eq!(body, before, "{method}");
    }

    // A join request recorded with the peer does not route a withdrawal there.
    let request = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO chat.remote_join_requests(join_request_id, conversation_id, sequencer_did, \
             invite_link_id, requester_did, requester_device_id, status, requested_at, \
             expires_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, 'pending', now(), now() + interval '1 day', now())",
    )
    .bind(request)
    .bind(group)
    .bind(PEER)
    .bind(Uuid::new_v4())
    .bind(&admin.device.did)
    .bind(admin.device.device_id)
    .execute(&pair.home_pool)
    .await
    .unwrap();
    let withdrawal = json!({
        "$type": "blue.catbird.chat.defs#joinRequestWithdrawBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-WITHDRAW\u{0000}",
        "conversationId": group,
        "sequencerDid": HOME,
        "joinRequestId": request,
        "transitionId": Uuid::new_v4(),
        "idempotencyKey": Uuid::new_v4(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id,
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "signedAt": ts_ms(Utc::now()),
    });
    let signed = sign_mutation_json_for_test(&withdrawal, &admin.ed25519).unwrap();
    let (_, body) = pair
        .send_home(|| {
            http::unsigned_json_request(
                &admin.device,
                "blue.catbird.chat.withdrawJoinRequest",
                serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
            )
        })
        .await;
    assert_eq!(body["error"], "JoinRequestNotFound", "{body}");
    assert_eq!(pair.take_outbound(), Vec::<String>::new());
}
