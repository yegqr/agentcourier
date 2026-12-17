//! Wake history for `decide`: past runs come from the store, runs in progress are counted in memory.

use super::rules::WakeHistory;
use crate::store::Store;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub struct History {
    store: Arc<Store>,
    running: Mutex<HashMap<String, u32>>,
}

impl History {
    pub fn new(store: Arc<Store>) -> Self {
        Self { store, running: Mutex::new(HashMap::new()) }
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Counts a run of `agent` as running until the guard is dropped.
    pub fn begin(self: &Arc<Self>, agent: &str) -> Running {
        *self.counts().entry(agent.to_string()).or_default() += 1;
        Running { history: self.clone(), agent: agent.to_string() }
    }

    fn counts(&self) -> std::sync::MutexGuard<'_, HashMap<String, u32>> {
        self.running.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A run in progress; dropping it ends the count, also when the run's task panics.
pub struct Running {
    history: Arc<History>,
    agent: String,
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut counts = self.history.counts();
        if let Some(n) = counts.get_mut(&self.agent) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.agent);
            }
        }
    }
}

// A store error must not let a wake through, so it reads as "limit reached".
impl WakeHistory for History {
    fn running(&self, agent: &str) -> u32 {
        self.counts().get(agent).copied().unwrap_or(0)
    }

    fn running_total(&self) -> u32 {
        self.counts().values().sum()
    }

    fn last_start(&self, agent: &str) -> Option<u64> {
        match self.store.wake_last_start(agent) {
            Ok(t) => t.map(|t| t.max(0) as u64),
            Err(_) => Some(u64::MAX),
        }
    }

    fn runs_since(&self, agent: &str, t: u64) -> u32 {
        self.store.wake_count_since(agent, t as i64).map_or(u32::MAX, |n| n as u32)
    }

    fn thread_runs_since(&self, thread: &str, t: u64) -> u32 {
        self.store.wake_thread_count_since(thread, t as i64).map_or(u32::MAX, |n| n as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::NewWakeRun;

    #[test]
    fn counts_running_and_reads_past_runs_from_store() {
        let h = Arc::new(History::new(Arc::new(Store::open_memory().unwrap())));
        assert_eq!((h.running("bot"), h.running_total(), h.last_start("bot")), (0, 0, None));
        let a = h.begin("bot");
        let b = h.begin("bot");
        let c = h.begin("other");
        assert_eq!((h.running("bot"), h.running("other"), h.running_total()), (2, 1, 3));
        drop((a, c));
        assert_eq!((h.running("bot"), h.running("other"), h.running_total()), (1, 0, 1));
        drop(b);
        assert_eq!(h.running_total(), 0);

        let run = |agent: &str, thread: Option<&str>| NewWakeRun {
            agent: agent.into(),
            client: "claude".into(),
            trigger_origin: "local".into(),
            trigger_id: "m1".into(),
            thread: thread.map(String::from),
            depth: 0,
            log_path: None,
        };
        h.store().wake_start(&run("bot", Some("t1"))).unwrap();
        h.store().wake_start(&run("other", Some("t1"))).unwrap();
        h.store().wake_start(&run("bot", None)).unwrap();
        assert!(h.last_start("bot").is_some_and(|t| t > 0));
        assert_eq!((h.runs_since("bot", 0), h.runs_since("bot", u32::MAX.into())), (2, 0));
        assert_eq!((h.thread_runs_since("t1", 0), h.thread_runs_since("t2", 0)), (2, 0));
    }
}
