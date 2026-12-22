// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Drain-gated retirement for service instances (crate-internal).
//!
//! [`retire_instance`] is the one teardown path every retiring instance
//! follows — rollback of an aborted prepare, replacement at commit, removal
//! from the serving generation, and process shutdown. It retires the lease
//! tracker, waits for every outstanding lease to drain (bounded by the
//! process shutdown ceiling when one is given), then runs the instance's
//! cancel → drain → stop sequence inside the policy's stop budget, clamped
//! to that same ceiling. The live payload is cleared only when the stop hook
//! concluded, so upstream dependency leases release in reverse topological
//! order — and never while a holder is still live.
//!
//! [`retire_with_accounting`] wraps that path with the overlap counters a
//! reload's guards read, and [`join_retire_tasks`] bounds joining the retire
//! task sink so process shutdown cannot wedge on a task that never drains.

use std::{
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

use parking_lot::Mutex;
use praxis_core::config::ServicePolicy;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::{
    factory::{ErasedService, ErasedStopFn},
    health::ServiceReason,
    registry::{OverlapTracker, RegistryState, ServiceMetricEvent, ServiceMetricObserver},
    stop::{StopContext, StopError, StopOutcome},
};

/// Run one instance's type-erased stop hook, if one was registered
/// (crate-internal).
async fn run_stop_hook(stop: Option<ErasedStopFn>, ctx: StopContext) -> Result<(), StopError> {
    match stop {
        Some(hook) => hook(ctx).await,
        None => Ok(()),
    }
}

/// Retire one instance outside the serving generation (crate-internal).
///
/// Retires the lease tracker (idempotent, so rollback callers that never
/// served can share this path), waits for every outstanding lease to drain —
/// bounded by `outer_ceiling` when the process is shutting down — then runs
/// the instance's cancel → drain → stop sequence inside the policy's stop
/// budget, clamped to `outer_ceiling`. The live payload is cleared only when
/// the stop hook concluded ([`StopOutcome::Stopped`] or
/// [`StopOutcome::Failed`]): an instance whose leases never drained, or whose
/// stop ran out of budget, keeps its payload — never closing a resource under
/// an active holder.
pub(crate) async fn retire_instance(
    instance: &Arc<ErasedService>,
    policy: ServicePolicy,
    outer_ceiling: Option<Instant>,
) -> StopOutcome {
    instance.tracker.retire();
    let drained = if let Some(deadline) = outer_ceiling {
        tokio::time::timeout_at(deadline.into(), instance.tracker.wait_drained())
            .await
            .is_ok()
    } else {
        instance.tracker.wait_drained().await;
        true
    };
    if !drained {
        // Leases were still live at the shutdown ceiling: skip `on_stop`
        // and keep the payload — never close a resource under an active
        // holder.
        return StopOutcome::TimedOut { progressed: false };
    }
    let stop = instance.take_stop();
    let outer = CancellationToken::new();
    let outcome = instance
        .cleanup
        .shutdown_and_stop(
            move |ctx: StopContext| run_stop_hook(stop, ctx),
            policy,
            &outer,
            outer_ceiling,
        )
        .await;
    if matches!(outcome, StopOutcome::Stopped | StopOutcome::Failed(_)) {
        // Drop the payload (and any upstream handles it holds) now, without
        // waiting for metadata references: upstream `wait_drained` wakes
        // immediately, in reverse topological order.
        instance.clear_payload();
    }
    outcome
}

/// Run one instance's retirement and keep the overlap counters in step
/// (crate-internal).
///
/// The caller increments `draining_instances` synchronously before spawning,
/// so an immediately following prepare already sees the overlap; this
/// releases the counter once the retirement concludes and moves timed-out or
/// cancelled instances to `abandoned_instances`, which blocks later reloads
/// through `max_abandoned_instances`. When `observer` is installed, the
/// concluded outcome is reported as one secret-free
/// [`ServiceMetricEvent::Stopped`].
#[expect(
    clippy::too_many_arguments,
    reason = "the retirement task carries everything teardown accounts for"
)]
pub(crate) async fn retire_with_accounting(
    name: String,
    instance: Arc<ErasedService>,
    policy: ServicePolicy,
    tracker: Arc<OverlapTracker>,
    outer_ceiling: Option<Instant>,
    observer: Option<ServiceMetricObserver>,
) {
    let outcome = retire_instance(&instance, policy, outer_ceiling).await;
    tracker.draining_instances.fetch_sub(1, Ordering::SeqCst);
    match outcome {
        StopOutcome::Stopped => {},
        StopOutcome::Failed(reason) => {
            // The reason is a fixed, secret-free taxonomy value.
            warn!(service = %name, ?reason, "service stop failed; payload cleared");
        },
        StopOutcome::TimedOut { .. } | StopOutcome::Cancelled => {
            warn!(service = %name, "service stop abandoned: leases or stop budget exhausted");
            tracker.abandoned_instances.fetch_add(1, Ordering::SeqCst);
        },
    }
    if let Some(observer) = observer.as_ref() {
        let (outcome, reason) = stop_tokens(outcome);
        observer(&ServiceMetricEvent::Stopped {
            service: &name,
            outcome,
            reason,
        });
        observer(&ServiceMetricEvent::Overlap {
            service: &name,
            draining: tracker.draining_instances.load(Ordering::SeqCst),
            abandoned: tracker.abandoned_instances.load(Ordering::SeqCst),
        });
    }
}

/// The fixed metric tokens for a stop outcome and its reason; `"none"`
/// unless the stop failed, in which case the secret-free `snake_case`
/// reason token (crate-internal).
fn stop_tokens(outcome: StopOutcome) -> (&'static str, &'static str) {
    match outcome {
        StopOutcome::Stopped => ("stopped", "none"),
        StopOutcome::Failed(reason) => ("failed", reason_token(reason)),
        StopOutcome::TimedOut { .. } => ("timed_out", "none"),
        StopOutcome::Cancelled => ("cancelled", "none"),
    }
}

/// The `snake_case` metric token for a stop failure reason (crate-internal).
fn reason_token(reason: ServiceReason) -> &'static str {
    match reason {
        ServiceReason::BackendUnreachable => "backend_unreachable",
        ServiceReason::CredentialsRejected => "credentials_rejected",
        ServiceReason::ShuttingDown => "shutting_down",
        _ => "other",
    }
}

/// Join every pending retire task, bounded by `deadline` (crate-internal).
///
/// Covers tasks an earlier reload or rollback left in the sink, so shutdown
/// can never wedge on them. Tasks still running at `deadline` are detached,
/// not aborted: each is bounded by its own ceiling, so it finishes its
/// overlap accounting shortly after the deadline — the bound is on waiting,
/// not on the work.
pub(crate) async fn join_retire_tasks(state: &Arc<Mutex<RegistryState>>, deadline: Instant) {
    let mut tasks = std::mem::take(&mut state.lock().retire_tasks);
    loop {
        let joined = match tokio::time::timeout_at(deadline.into(), tasks.join_next()).await {
            Ok(joined) => joined,
            Err(_elapsed) => {
                tasks.detach_all();
                return;
            },
        };
        match joined {
            Some(result) => {
                if let Err(err) = result
                    && err.is_panic()
                {
                    warn!("service retire task panicked: {err}");
                }
            },
            None => return,
        }
    }
}
