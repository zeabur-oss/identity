//! A required task failure withdraws readiness by closing the listeners and
//! exiting unsuccessfully. Kubernetes restarts the process with fresh snapshots.
//! Cleanup can stay offline until restart without blocking sign-in.

use std::collections::HashMap;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::{Id, JoinSet};

use super::ServeError;

// Longer than the request timeout, shorter than the Pod's 30s grace period.
const DRAIN: Duration = Duration::from_secs(20);

#[derive(Clone, Copy)]
pub(super) enum Role {
    Required,
    Cleanup,
}

#[derive(Default)]
pub(super) struct Workers {
    tasks: JoinSet<()>,
    running: HashMap<Id, (&'static str, Role)>,
}

impl Workers {
    pub(super) fn spawn(
        &mut self,
        name: &'static str,
        role: Role,
        task: impl Future<Output = ()> + Send + 'static,
    ) {
        let handle = self.tasks.spawn(task);
        self.running.insert(handle.id(), (name, role));
    }

    async fn observe(&mut self, draining: bool) -> Result<(), ServeError> {
        while let Some(result) = self.tasks.join_next_with_id().await {
            let (id, panic) = match result {
                Ok((id, ())) => (id, false),
                Err(error) => (error.id(), error.is_panic()),
            };
            let Some((task, role)) = self.running.remove(&id) else {
                continue;
            };
            if draining && !panic {
                continue;
            }
            let reason = if panic {
                "task_panicked"
            } else {
                "task_stopped"
            };
            match role {
                Role::Required => {
                    tracing::error!(task, reason, "required task failed");
                    return Err(ServeError::Worker(task));
                }
                Role::Cleanup => tracing::error!(task, reason, "cleanup suspended until restart"),
            }
        }
        Ok(())
    }

    pub(super) async fn serve(
        mut self,
        listener: TcpListener,
        app: axum::Router,
        shutdown: watch::Sender<bool>,
        signal: impl Future<Output = ()>,
    ) -> Result<(), ServeError> {
        let mut stop = shutdown.subscribe();
        self.spawn("public_http", Role::Required, async move {
            let server = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            );
            if let Err(error) = server
                .with_graceful_shutdown(async move {
                    drop(stop.wait_for(|stop| *stop).await);
                })
                .await
            {
                tracing::error!(%error, "public listener failed");
            }
        });
        let outcome = tokio::select! {
            result = self.observe(false) => result,
            () = signal => Ok(()),
        };
        let deadline = tokio::time::Instant::now() + DRAIN;
        shutdown.send_replace(true);
        let drain = async {
            let mut result = outcome;
            while !self.tasks.is_empty() {
                result = result.and(self.observe(true).await);
            }
            result
        };
        if let Ok(result) = tokio::time::timeout_at(deadline, drain).await {
            result
        } else {
            let mut pending: Vec<_> = self.running.values().map(|(name, _)| *name).collect();
            pending.sort_unstable();
            tracing::error!(tasks = ?pending, reason = "shutdown_timeout", "aborting unfinished tasks");
            // Dropping the JoinSet aborts every remaining task.
            Err(ServeError::Timeout(pending))
        }
    }
}

#[cfg(test)]
mod tests;
