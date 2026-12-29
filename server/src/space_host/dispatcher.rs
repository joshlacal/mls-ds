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

/// Bounded in-memory webhook dispatcher with configurable queue capacity and
/// outbound HTTP concurrency cap.
pub(crate) struct SpaceWebhookDispatcher {
    queue_capacity: usize,
    max_concurrency: usize,
    outbound_semaphore: Arc<Semaphore>,
    state: Mutex<DispatcherState>,
    idle_notify: Arc<Notify>,
    dropped_jobs: AtomicU64,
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
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let mut guard = self
            .dispatcher
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.active_workers = guard.active_workers.saturating_sub(1);
        if guard.queue.is_empty() && guard.in_flight_jobs == 0 {
            self.dispatcher.idle_notify.notify_waiters();
        }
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
        }
    }

    pub(crate) fn outbound_semaphore(&self) -> &Arc<Semaphore> {
        &self.outbound_semaphore
    }

    pub(crate) fn dropped_jobs(&self) -> u64 {
        self.dropped_jobs.load(Ordering::SeqCst)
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

        let should_spawn = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.queue.len() >= self.queue_capacity {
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
                return false;
            }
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
            if guard.active_workers < max_workers {
                guard.active_workers += 1;
                true
            } else {
                false
            }
        };

        if should_spawn {
            let dispatcher = Arc::clone(self);
            let runtime = Arc::clone(runtime);
            spawner.spawn_box(
                "space_host.webhook_worker",
                Box::pin(async move {
                    let _worker_guard = WorkerGuard {
                        dispatcher: Arc::clone(&dispatcher),
                    };
                    loop {
                        let next_item = {
                            let mut guard =
                                dispatcher.state.lock().unwrap_or_else(|e| e.into_inner());
                            match guard.queue.pop_front() {
                                Some(item) => {
                                    guard.in_flight_jobs += 1;
                                    Some(item)
                                }
                                None => None,
                            }
                        };
                        let Some(item) = next_item else {
                            break;
                        };
                        let _in_flight_guard = InFlightGuard {
                            dispatcher: Arc::clone(&dispatcher),
                        };
                        execute_queued_job(&runtime, item).await;
                    }
                }),
            );
        }

        true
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

    #[tokio::test]
    async fn webhook_dispatcher_sheds_when_queue_full_without_blocking() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://postgres@127.0.0.1:1/unused")
            .expect("lazy pool");
        let signing_key = P256SigningKey::from_bytes((&[0x11u8; 32]).into()).unwrap();
        let limits = SpaceHostLimits {
            webhook_queue_capacity: 2,
            webhook_max_concurrency: 2,
            ..SpaceHostLimits::default()
        };
        let spawner = Arc::new(crate::sim_hooks::QueuedTaskSpawner::new());
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::new("did:web:test-shed.example".to_string(), signing_key)
                    .with_limits(limits),
            )
            .with_spawner(spawner),
        );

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
}
