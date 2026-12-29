//! Bounded asynchronous webhook dispatcher owned by [`SpaceHostRuntime`].
//!
//! Offloads best-effort post-commit webhook fan-out (`notifySpaceUpdate` and
//! `notifyCredentialsRevoked`) from SpaceHost HTTP write handlers onto bounded
//! background workers so slow or unreachable remote targets never stall HTTP
//! responses or exhaust memory/socket descriptors.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

use super::{revocation_fanout, SpaceHostRuntime};

/// Best-effort post-commit webhook job executed off the HTTP request path.
#[derive(Debug, Clone)]
pub(crate) enum SpaceWebhookJob {
    RepoWrite {
        space_uri: String,
        writer_did: String,
        repo_rev: String,
        space_rev: String,
        prev_space_rev: Option<String>,
        data_cid: [u8; 32],
    },
    RepoRemoved {
        space_uri: String,
        writer_did: String,
        space_rev: String,
        prev_space_rev: Option<String>,
    },
    RevokedJtis {
        space_uri: String,
        revoked_jtis: Vec<String>,
    },
    NotifyWithdrawnCredentials {
        conversation_id: Uuid,
        generation: i64,
        target_dids: Vec<String>,
    },
}

impl SpaceWebhookJob {
    fn kind_label(&self) -> &'static str {
        match self {
            Self::RepoWrite { .. } => "repo_write",
            Self::RepoRemoved { .. } => "repo_removed",
            Self::RevokedJtis { .. } => "revoked_jtis",
            Self::NotifyWithdrawnCredentials { .. } => "withdrawn_credentials",
        }
    }
}

struct QueuedWebhookJob {
    job: SpaceWebhookJob,
    clock: Arc<dyn crate::sim_hooks::DsClock>,
    #[cfg(feature = "sim")]
    sim_hooks: Option<Arc<crate::sim_hooks::SimDsHooks>>,
}

struct DispatcherState {
    queue: VecDeque<QueuedWebhookJob>,
    in_flight_jobs: usize,
    active_workers: usize,
}

#[cfg(test)]
type WorkerRetiringHook = Arc<dyn Fn() + Send + Sync>;

/// Bounded in-memory webhook dispatcher with configurable queue capacity and
/// outbound HTTP concurrency cap.
pub(crate) struct SpaceWebhookDispatcher {
    queue_capacity: usize,
    max_concurrency: usize,
    outbound_semaphore: Arc<Semaphore>,
    state: Mutex<DispatcherState>,
    idle_notify: Arc<Notify>,
    dropped_jobs: AtomicU64,
    #[cfg(test)]
    executed_jobs: AtomicU64,
    #[cfg(test)]
    on_worker_retiring: Mutex<Option<WorkerRetiringHook>>,
}

struct InFlightGuard {
    dispatcher: Arc<SpaceWebhookDispatcher>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut guard = self
            .dispatcher
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.in_flight_jobs = guard.in_flight_jobs.saturating_sub(1);
        if guard.queue.is_empty() && guard.in_flight_jobs == 0 {
            self.dispatcher.idle_notify.notify_waiters();
        }
    }
}

struct WorkerGuard {
    dispatcher: Arc<SpaceWebhookDispatcher>,
    retired: bool,
}

impl WorkerGuard {
    fn new(dispatcher: Arc<SpaceWebhookDispatcher>) -> Self {
        Self {
            dispatcher,
            retired: false,
        }
    }

    /// Retire this worker while already holding `dispatcher.state`.
    ///
    /// Performing retirement under the same lock that observes an empty queue
    /// prevents a concurrent `enqueue` from seeing a retiring worker as active
    /// and skipping a spawn, while `self.retired` prevents `Drop` from
    /// decrementing `active_workers` twice.
    fn retire_locked(&mut self, state: &mut DispatcherState) {
        Self::retire_fields(&mut self.retired, &self.dispatcher, state);
    }

    fn retire_fields(
        retired: &mut bool,
        dispatcher: &SpaceWebhookDispatcher,
        state: &mut DispatcherState,
    ) {
        if !*retired {
            *retired = true;
            state.active_workers = state.active_workers.saturating_sub(1);
            if state.queue.is_empty() && state.in_flight_jobs == 0 {
                dispatcher.idle_notify.notify_waiters();
            }
        }
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if self.retired {
            return;
        }
        let mut guard = self
            .dispatcher
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::retire_fields(&mut self.retired, &self.dispatcher, &mut guard);
    }
}

impl SpaceWebhookDispatcher {
    pub(crate) fn new(queue_capacity: usize, max_concurrency: usize) -> Self {
        let max_concurrency = max_concurrency.max(1);
        Self {
            queue_capacity,
            max_concurrency,
            outbound_semaphore: Arc::new(Semaphore::new(max_concurrency)),
            state: Mutex::new(DispatcherState {
                queue: VecDeque::new(),
                in_flight_jobs: 0,
                active_workers: 0,
            }),
            idle_notify: Arc::new(Notify::new()),
            dropped_jobs: AtomicU64::new(0),
            #[cfg(test)]
            executed_jobs: AtomicU64::new(0),
            #[cfg(test)]
            on_worker_retiring: Mutex::new(None),
        }
    }

    pub(crate) fn outbound_semaphore(&self) -> &Arc<Semaphore> {
        &self.outbound_semaphore
    }

    pub(crate) fn dropped_jobs(&self) -> u64 {
        self.dropped_jobs.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn active_workers(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_workers
    }

    #[cfg(test)]
    pub(crate) fn queued_len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queue
            .len()
    }

    #[cfg(test)]
    pub(crate) fn executed_jobs(&self) -> u64 {
        self.executed_jobs.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn set_on_worker_retiring(&self, hook: Option<WorkerRetiringHook>) {
        *self
            .on_worker_retiring
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = hook;
    }

    /// Enqueue a best-effort webhook fan-out job without blocking.
    ///
    /// Returns `false` and logs a structured warning + increments metrics when
    /// the bounded queue is already at capacity.
    pub(crate) fn enqueue(
        self: &Arc<Self>,
        runtime: &Arc<SpaceHostRuntime>,
        job: SpaceWebhookJob,
    ) -> bool {
        let job_kind = job.kind_label();
        let clock =
            crate::sim_hooks::active_scoped_clock().unwrap_or_else(|| Arc::clone(runtime.clock()));
        #[cfg(feature = "sim")]
        let sim_hooks = crate::sim_hooks::active_sim_ds();

        let spawner = runtime.spawner();
        let max_workers = if spawner.is_queued() {
            1
        } else {
            self.max_concurrency
        };

        let (accepted, should_spawn) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let accepted = if guard.queue.len() >= self.queue_capacity {
                self.dropped_jobs.fetch_add(1, Ordering::SeqCst);
                metrics::counter!(
                    "space_host_webhook_jobs_dropped_total",
                    "job_kind" => job_kind
                )
                .increment(1);
                tracing::warn!(
                    job_kind = job_kind,
                    queue_capacity = self.queue_capacity,
                    "SpaceHost webhook dispatcher queue full; shedding best-effort job"
                );
                false
            } else {
                guard.queue.push_back(QueuedWebhookJob {
                    job,
                    clock,
                    #[cfg(feature = "sim")]
                    sim_hooks,
                });
                metrics::counter!(
                    "space_host_webhook_jobs_enqueued_total",
                    "job_kind" => job_kind
                )
                .increment(1);
                true
            };

            // Even when the triggering enqueue is shed at capacity, schedule an
            // available worker if accepted work is still queued with insufficient
            // active workers (e.g. after a worker was cancelled before first poll).
            let desired_workers =
                max_workers.min(guard.in_flight_jobs.saturating_add(guard.queue.len()));
            let should_spawn = !guard.queue.is_empty() && guard.active_workers < desired_workers;
            if should_spawn {
                guard.active_workers += 1;
            }
            (accepted, should_spawn)
        };

        if should_spawn {
            let dispatcher = Arc::clone(self);
            let runtime = Arc::clone(runtime);
            // Construct the guard before `async move` so it is owned by the
            // future from creation and releases `active_workers` even if the
            // spawned task is dropped/cancelled before its first poll.
            let mut worker_guard = WorkerGuard::new(Arc::clone(self));
            spawner.spawn_box(
                "space_host.webhook_worker",
                Box::pin(async move {
                    loop {
                        let next_item = {
                            let mut guard =
                                dispatcher.state.lock().unwrap_or_else(|e| e.into_inner());
                            match guard.queue.pop_front() {
                                Some(item) => {
                                    guard.in_flight_jobs += 1;
                                    Some((
                                        item,
                                        InFlightGuard {
                                            dispatcher: Arc::clone(&dispatcher),
                                        },
                                    ))
                                }
                                None => {
                                    worker_guard.retire_locked(&mut guard);
                                    None
                                }
                            }
                        };
                        let Some((item, _in_flight_guard)) = next_item else {
                            #[cfg(test)]
                            {
                                let hook = dispatcher
                                    .on_worker_retiring
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .clone();
                                if let Some(hook) = hook {
                                    hook();
                                }
                            }
                            break;
                        };
                        execute_queued_job(&runtime, item).await;
                        #[cfg(test)]
                        dispatcher.executed_jobs.fetch_add(1, Ordering::SeqCst);
                    }
                }),
            );
        }

        accepted
    }

    /// Deterministically wait until all queued and in-flight webhook jobs have
    /// completed.
    pub(crate) async fn drain(&self) {
        loop {
            let notified = self.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if guard.queue.is_empty() && guard.in_flight_jobs == 0 {
                    return;
                }
            }
            notified.await;
        }
    }
}

async fn execute_queued_job(runtime: &SpaceHostRuntime, item: QueuedWebhookJob) {
    let QueuedWebhookJob {
        job,
        clock,
        #[cfg(feature = "sim")]
        sim_hooks,
    } = item;
    let job_kind = job.kind_label();

    let fut = crate::sim_hooks::scope_ds_clock(clock, async move {
        let result = match job {
            SpaceWebhookJob::RepoWrite {
                space_uri,
                writer_did,
                repo_rev,
                space_rev,
                prev_space_rev,
                data_cid,
            } => {
                revocation_fanout::fan_out_repo_write_to_subscribers(
                    runtime,
                    &space_uri,
                    &writer_did,
                    &repo_rev,
                    &space_rev,
                    prev_space_rev.as_deref(),
                    &data_cid,
                )
                .await
            }
            SpaceWebhookJob::RepoRemoved {
                space_uri,
                writer_did,
                space_rev,
                prev_space_rev,
            } => {
                revocation_fanout::fan_out_repo_removed_to_subscribers(
                    runtime,
                    &space_uri,
                    &writer_did,
                    &space_rev,
                    prev_space_rev.as_deref(),
                )
                .await
            }
            SpaceWebhookJob::RevokedJtis {
                space_uri,
                revoked_jtis,
            } => {
                revocation_fanout::fan_out_revoked_jtis_for_space(
                    runtime,
                    &space_uri,
                    &revoked_jtis,
                )
                .await
            }
            SpaceWebhookJob::NotifyWithdrawnCredentials {
                conversation_id,
                generation,
                target_dids,
            } => {
                revocation_fanout::notify_withdrawn_space_credentials_batch(
                    runtime,
                    conversation_id,
                    generation,
                    &target_dids,
                )
                .await
            }
        };

        if let Err(err) = result {
            metrics::counter!(
                "space_host_webhook_jobs_failed_total",
                "job_kind" => job_kind
            )
            .increment(1);
            tracing::warn!(
                job_kind = job_kind,
                error = %err,
                "SpaceHost best-effort webhook job failed"
            );
        }
    });

    #[cfg(feature = "sim")]
    {
        crate::sim_hooks::scope_optional_sim_ds(sim_hooks, fut).await;
    }
    #[cfg(not(feature = "sim"))]
    {
        fut.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space_host::{SpaceHostConfig, SpaceHostLimits};
    use p256::ecdsa::SigningKey as P256SigningKey;
    use sqlx::postgres::PgPoolOptions;
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };

    fn make_test_runtime(
        limits: SpaceHostLimits,
        spawner: Option<Arc<dyn crate::sim_hooks::TaskSpawner>>,
    ) -> Arc<SpaceHostRuntime> {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://postgres@127.0.0.1:1/unused")
            .expect("lazy pool");
        let signing_key = P256SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
        let runtime = SpaceHostRuntime::new(
            pool,
            SpaceHostConfig::new("did:web:test-shed.example".to_string(), signing_key)
                .with_limits(limits),
        );
        let runtime = match spawner {
            Some(spawner) => runtime.with_spawner(spawner),
            None => runtime,
        };
        Arc::new(runtime)
    }

    fn make_noop_job() -> SpaceWebhookJob {
        // Empty `target_dids` returns `Ok(0)` immediately without touching PostgreSQL.
        SpaceWebhookJob::NotifyWithdrawnCredentials {
            conversation_id: Uuid::nil(),
            generation: 0,
            target_dids: Vec::new(),
        }
    }

    #[tokio::test]
    async fn webhook_dispatcher_sheds_when_queue_full_without_blocking() {
        let limits = SpaceHostLimits {
            webhook_queue_capacity: 2,
            webhook_max_concurrency: 2,
            ..SpaceHostLimits::default()
        };
        let spawner = Arc::new(crate::sim_hooks::QueuedTaskSpawner::new());
        let runtime = make_test_runtime(limits, Some(spawner));

        let make_job = |rev: &str| SpaceWebhookJob::RepoRemoved {
            space_uri: "at:space/did:web:test-shed.example/blue.catbird.partridge.conversation/1-0"
                .to_string(),
            writer_did: "did:plc:writer1".to_string(),
            space_rev: rev.to_string(),
            prev_space_rev: None,
        };

        assert!(runtime.enqueue_webhook_job(make_job("rev1")));
        assert!(runtime.enqueue_webhook_job(make_job("rev2")));
        assert!(
            !runtime.enqueue_webhook_job(make_job("rev3")),
            "third job must be shed when queue_capacity=2"
        );
        assert_eq!(runtime.webhook_dropped_jobs(), 1);
    }

    #[tokio::test]
    async fn single_worker_handoff_drains_accepted_job_without_second_enqueue_queued() {
        let limits = SpaceHostLimits {
            webhook_queue_capacity: 4,
            webhook_max_concurrency: 1,
            ..SpaceHostLimits::default()
        };
        let spawner = Arc::new(crate::sim_hooks::QueuedTaskSpawner::new());
        let runtime = make_test_runtime(limits, Some(spawner.clone()));
        let dispatcher = Arc::clone(&runtime.webhook_dispatcher);

        // Enqueue job 1, spawning the sole worker at concurrency 1.
        assert!(runtime.enqueue_webhook_job(make_noop_job()));
        assert_eq!(dispatcher.active_workers(), 1);
        assert_eq!(dispatcher.queued_len(), 1);
        assert_eq!(spawner.pending_len(), 1);

        // Deterministically inject a new enqueue right after worker 1 observes
        // an empty queue and releases `state`, before `WorkerGuard::drop` runs.
        // No subsequent enqueue will ever arrive after this single handoff job.
        let injected = Arc::new(AtomicBool::new(false));
        {
            let injected = Arc::clone(&injected);
            let runtime_for_hook = Arc::clone(&runtime);
            let dispatcher_for_hook = Arc::clone(&dispatcher);
            let spawner_for_hook = Arc::clone(&spawner);
            dispatcher.set_on_worker_retiring(Some(Arc::new(move || {
                if !injected.swap(true, Ordering::SeqCst) {
                    assert_eq!(
                        dispatcher_for_hook.active_workers(),
                        0,
                        "worker must retire atomically under the state lock before releasing it"
                    );
                    assert!(
                        runtime_for_hook.enqueue_webhook_job(make_noop_job()),
                        "handoff job must be accepted"
                    );
                    assert_eq!(
                        dispatcher_for_hook.active_workers(),
                        1,
                        "handoff enqueue must spawn a replacement worker"
                    );
                    assert_eq!(
                        spawner_for_hook.pending_len(),
                        1,
                        "replacement worker must be queued on the spawner"
                    );
                }
            })));
        }

        // Drive worker 1 to completion, including `WorkerGuard::drop`.
        assert!(spawner.drain_next().await);
        assert!(injected.load(Ordering::SeqCst));
        assert_eq!(dispatcher.executed_jobs(), 1);
        assert_eq!(dispatcher.queued_len(), 1);
        assert_eq!(spawner.pending_len(), 1);
        assert_eq!(
            dispatcher.active_workers(),
            1,
            "retiring worker's Drop must not double-decrement the replacement worker"
        );

        // Drive the replacement worker without any second enqueue and confirm drain completes.
        assert!(spawner.drain_next().await);
        tokio::time::timeout(Duration::from_secs(2), runtime.drain_webhooks())
            .await
            .expect(
                "drain_webhooks must complete for accepted handoff job without a second enqueue",
            );

        assert_eq!(dispatcher.executed_jobs(), 2);
        assert_eq!(dispatcher.queued_len(), 0);
        assert_eq!(dispatcher.active_workers(), 0);
        assert_eq!(spawner.pending_len(), 0);
    }

    #[tokio::test]
    async fn single_worker_handoff_drains_accepted_job_without_second_enqueue_tokio() {
        let limits = SpaceHostLimits {
            webhook_queue_capacity: 4,
            webhook_max_concurrency: 1,
            ..SpaceHostLimits::default()
        };
        let runtime = make_test_runtime(limits, None);
        let dispatcher = Arc::clone(&runtime.webhook_dispatcher);

        let injected = Arc::new(AtomicBool::new(false));
        let handoff_enqueued = Arc::new(Notify::new());
        {
            let injected = Arc::clone(&injected);
            let handoff_enqueued = Arc::clone(&handoff_enqueued);
            let runtime_for_hook = Arc::clone(&runtime);
            let dispatcher_for_hook = Arc::clone(&dispatcher);
            dispatcher.set_on_worker_retiring(Some(Arc::new(move || {
                if !injected.swap(true, Ordering::SeqCst) {
                    assert_eq!(
                        dispatcher_for_hook.active_workers(),
                        0,
                        "worker must retire atomically under the state lock"
                    );
                    assert!(
                        runtime_for_hook.enqueue_webhook_job(make_noop_job()),
                        "handoff job must be accepted"
                    );
                    handoff_enqueued.notify_one();
                }
            })));
        }

        // Register waiter before enqueue so the handoff notification cannot be missed.
        let handoff_notified = handoff_enqueued.notified();
        tokio::pin!(handoff_notified);
        handoff_notified.as_mut().enable();

        assert!(runtime.enqueue_webhook_job(make_noop_job()));

        tokio::time::timeout(Duration::from_secs(2), handoff_notified)
            .await
            .expect("worker 1 must reach retirement and inject the handoff job");

        // No second enqueue arrives; drain must complete promptly via the replacement worker.
        tokio::time::timeout(Duration::from_secs(2), runtime.drain_webhooks())
            .await
            .expect("drain_webhooks must not hang after single-worker handoff");

        assert_eq!(dispatcher.executed_jobs(), 2);
        assert_eq!(dispatcher.queued_len(), 0);
    }

    #[tokio::test]
    async fn worker_cancellation_before_first_poll_releases_active_worker() {
        let limits = SpaceHostLimits {
            webhook_queue_capacity: 4,
            webhook_max_concurrency: 1,
            ..SpaceHostLimits::default()
        };
        let spawner = Arc::new(crate::sim_hooks::QueuedTaskSpawner::new());
        let runtime = make_test_runtime(limits, Some(spawner.clone()));
        let dispatcher = Arc::clone(&runtime.webhook_dispatcher);

        assert!(runtime.enqueue_webhook_job(make_noop_job()));
        assert_eq!(dispatcher.active_workers(), 1);
        assert_eq!(dispatcher.queued_len(), 1);
        assert_eq!(spawner.pending_len(), 1);

        // Drop the spawned worker future before it is ever polled.
        spawner.clear();
        assert_eq!(spawner.pending_len(), 0);
        assert_eq!(
            dispatcher.active_workers(),
            0,
            "dropping an unpolled worker future must release active_workers"
        );
        assert_eq!(dispatcher.queued_len(), 1);

        // A subsequent enqueue must see active_workers == 0 and spawn a worker
        // that drains both the previously queued job and the new job.
        assert!(runtime.enqueue_webhook_job(make_noop_job()));
        assert_eq!(dispatcher.active_workers(), 1);
        assert_eq!(spawner.pending_len(), 1);

        assert_eq!(spawner.drain_all().await, 1);
        tokio::time::timeout(Duration::from_secs(2), runtime.drain_webhooks())
            .await
            .expect("drain_webhooks must complete after replacement worker runs");

        assert_eq!(dispatcher.executed_jobs(), 2);
        assert_eq!(dispatcher.queued_len(), 0);
        assert_eq!(dispatcher.active_workers(), 0);
    }

    #[tokio::test]
    async fn worker_cancellation_before_first_poll_resumes_full_queue_on_shed_enqueue() {
        for capacity in [1usize, 2, 4, 128] {
            let limits = SpaceHostLimits {
                webhook_queue_capacity: capacity,
                webhook_max_concurrency: 1,
                ..SpaceHostLimits::default()
            };
            let spawner = Arc::new(crate::sim_hooks::QueuedTaskSpawner::new());
            let runtime = make_test_runtime(limits, Some(spawner.clone()));
            let dispatcher = Arc::clone(&runtime.webhook_dispatcher);

            for i in 0..capacity {
                assert!(
                    runtime.enqueue_webhook_job(make_noop_job()),
                    "job {i} must be accepted for capacity={capacity}"
                );
            }
            assert_eq!(dispatcher.active_workers(), 1);
            assert_eq!(dispatcher.queued_len(), capacity);
            assert_eq!(spawner.pending_len(), 1);

            // Drop the spawned worker before its first poll while the queue is full.
            spawner.clear();
            assert_eq!(spawner.pending_len(), 0);
            assert_eq!(
                dispatcher.active_workers(),
                0,
                "dropping an unpolled worker must release active_workers for capacity={capacity}"
            );
            assert_eq!(dispatcher.queued_len(), capacity);

            // Triggering enqueue is shed because the queue is full, must not exceed
            // capacity, and must schedule a replacement worker for the accepted work.
            assert!(
                !runtime.enqueue_webhook_job(make_noop_job()),
                "triggering enqueue must be shed at full capacity={capacity}"
            );
            assert_eq!(dispatcher.queued_len(), capacity);
            assert_eq!(runtime.webhook_dropped_jobs(), 1);
            assert_eq!(
                dispatcher.active_workers(),
                1,
                "shed enqueue must schedule a replacement worker for capacity={capacity}"
            );
            assert_eq!(spawner.pending_len(), 1);

            // A second shed enqueue while the replacement is already pending must
            // remain bounded without spawning an extra worker.
            assert!(!runtime.enqueue_webhook_job(make_noop_job()));
            assert_eq!(dispatcher.queued_len(), capacity);
            assert_eq!(runtime.webhook_dropped_jobs(), 2);
            assert_eq!(dispatcher.active_workers(), 1);
            assert_eq!(spawner.pending_len(), 1);

            // Run the replacement worker and confirm drain completes and all
            // accepted jobs ran exactly once.
            assert_eq!(spawner.drain_all().await, 1);
            tokio::time::timeout(Duration::from_secs(2), runtime.drain_webhooks())
                .await
                .expect("drain_webhooks must finish after replacement worker drains full queue");

            assert_eq!(
                dispatcher.executed_jobs(),
                capacity as u64,
                "every accepted job must execute exactly once for capacity={capacity}"
            );
            assert_eq!(dispatcher.queued_len(), 0);
            assert_eq!(dispatcher.active_workers(), 0);
            assert_eq!(spawner.pending_len(), 0);
        }
    }
}
