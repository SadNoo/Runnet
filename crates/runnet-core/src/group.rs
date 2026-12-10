use std::collections::HashMap;
use std::io;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::address::Address;
use crate::outbound::{BoxStream, Outbound};
use crate::udp::BoxUdp;

/// `select` group: forwards to the member currently chosen by the user.
pub struct Selector {
    name: String,
    members: Vec<Arc<dyn Outbound>>,
    selected: RwLock<usize>,
}

impl Selector {
    pub fn new(name: String, members: Vec<Arc<dyn Outbound>>) -> Self {
        assert!(!members.is_empty(), "validated config never has empty groups");
        Self { name, members, selected: RwLock::new(0) }
    }

    pub fn members(&self) -> impl Iterator<Item = &str> {
        self.members.iter().map(|m| m.name())
    }

    pub fn selected(&self) -> &str {
        self.members[*self.selected.read().unwrap()].name()
    }

    /// Returns false if `member` is not part of this group.
    pub fn select(&self, member: &str) -> bool {
        match self.members.iter().position(|m| m.name() == member) {
            Some(i) => {
                *self.selected.write().unwrap() = i;
                true
            }
            None => false,
        }
    }

    fn current(&self) -> Arc<dyn Outbound> {
        self.members[*self.selected.read().unwrap()].clone()
    }
}

#[async_trait]
impl Outbound for Selector {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Selector"
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        self.current().connect_tcp(target).await
    }

    async fn connect_udp(&self, target: &Address) -> io::Result<BoxUdp> {
        self.current().connect_udp(target).await
    }

    fn group_now(&self) -> Option<String> {
        Some(self.selected().to_string())
    }

    fn group_members(&self) -> Option<Vec<String>> {
        Some(self.members().map(str::to_string).collect())
    }

    fn resolve_chain(&self) -> Vec<String> {
        let mut chain = vec![self.name.clone()];
        chain.extend(self.current().resolve_chain());
        chain
    }
}

// ---------------------------------------------------------------- delays

/// Last delay test result per outbound name (shown by the API as `history`).
#[derive(Default)]
pub struct DelayHistory {
    last: RwLock<HashMap<String, (SystemTime, Option<Duration>)>>,
}

impl DelayHistory {
    pub fn record(&self, name: &str, delay: Option<Duration>) {
        self.last.write().unwrap().insert(name.to_string(), (SystemTime::now(), delay));
    }

    /// `None` if never tested; `Some(None)` if the last test failed.
    pub fn get(&self, name: &str) -> Option<(SystemTime, Option<Duration>)> {
        self.last.read().unwrap().get(name).copied()
    }
}

// ---------------------------------------------------------------- url-test / fallback

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    /// Fastest member; only switch when another is faster by more than `tolerance`.
    UrlTest { tolerance: Duration },
    /// First healthy member in config order.
    Fallback,
}

pub struct TestSettings {
    pub url: String,
    pub interval: Duration,
    pub timeout: Duration,
}

/// `url-test` and `fallback` groups: pick a member from health check results.
pub struct TestedGroup {
    name: String,
    members: Vec<Arc<dyn Outbound>>,
    strategy: Strategy,
    pub settings: TestSettings,
    history: Arc<DelayHistory>,
    /// Latest result per member index; `None` = failed or not tested yet.
    delays: RwLock<Vec<Option<Duration>>>,
    current: RwLock<usize>,
    /// Wakes the checker early (after a connection failure).
    recheck: tokio::sync::Notify,
}

impl TestedGroup {
    pub fn new(
        name: String,
        members: Vec<Arc<dyn Outbound>>,
        strategy: Strategy,
        settings: TestSettings,
        history: Arc<DelayHistory>,
    ) -> Self {
        assert!(!members.is_empty(), "validated config never has empty groups");
        let n = members.len();
        Self {
            name,
            members,
            strategy,
            settings,
            history,
            delays: RwLock::new(vec![None; n]),
            current: RwLock::new(0),
            recheck: tokio::sync::Notify::new(),
        }
    }

    fn current(&self) -> Arc<dyn Outbound> {
        self.members[*self.current.read().unwrap()].clone()
    }

    /// Tests all members concurrently and re-picks the current one.
    pub async fn check(&self) {
        let tests =
            self.members.iter().map(|m| crate::probe::url_test(&**m, &self.settings.url, self.settings.timeout));
        let results = futures_util::future::join_all(tests).await;
        let delays: Vec<Option<Duration>> = results.into_iter().map(Result::ok).collect();
        for (m, d) in self.members.iter().zip(&delays) {
            self.history.record(m.name(), *d);
        }
        *self.delays.write().unwrap() = delays;
        self.pick();
    }

    fn pick(&self) {
        let delays = self.delays.read().unwrap();
        let mut current = self.current.write().unwrap();
        let next = choose(self.strategy, &delays, *current);
        if next != *current {
            tracing::info!(group = %self.name, "switch {} -> {}", self.members[*current].name(), self.members[next].name());
            *current = next;
        }
    }

    /// Runs health checks forever: now, then every `interval`, or earlier
    /// when a connection through the current member fails.
    pub async fn run(self: Arc<Self>) {
        loop {
            self.check().await;
            tokio::select! {
                _ = tokio::time::sleep(self.settings.interval) => {}
                _ = self.recheck.notified() => {
                    // Debounce bursts of failures.
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    }

    fn mark_failed(&self, index: usize) {
        self.delays.write().unwrap()[index] = None;
        self.pick();
        self.recheck.notify_one();
    }
}

/// Pure selection logic (unit tested).
pub fn choose(strategy: Strategy, delays: &[Option<Duration>], current: usize) -> usize {
    match strategy {
        Strategy::Fallback => delays.iter().position(Option::is_some).unwrap_or(current),
        Strategy::UrlTest { tolerance } => {
            let best = delays.iter().enumerate().filter_map(|(i, d)| d.map(|d| (i, d))).min_by_key(|&(_, d)| d);
            match (best, delays.get(current).copied().flatten()) {
                (None, _) => current,
                (Some((i, _)), None) => i,
                (Some((i, best)), Some(cur)) => {
                    if best + tolerance < cur {
                        i
                    } else {
                        current
                    }
                }
            }
        }
    }
}

#[async_trait]
impl Outbound for TestedGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        match self.strategy {
            Strategy::UrlTest { .. } => "URLTest",
            Strategy::Fallback => "Fallback",
        }
    }

    async fn connect_tcp(&self, target: &Address) -> io::Result<BoxStream> {
        let first = *self.current.read().unwrap();
        match self.members[first].connect_tcp(target).await {
            Ok(s) => Ok(s),
            Err(e) if self.strategy == Strategy::Fallback => {
                // Fail over right away instead of waiting for the next check.
                self.mark_failed(first);
                for (i, m) in self.members.iter().enumerate() {
                    if i == first {
                        continue;
                    }
                    if let Ok(s) = m.connect_tcp(target).await {
                        // It works right now: use it until the next check,
                        // even if the first check has not finished yet.
                        let mut current = self.current.write().unwrap();
                        if *current == first {
                            *current = i;
                        }
                        return Ok(s);
                    }
                }
                Err(e)
            }
            Err(e) => {
                if e.kind() != io::ErrorKind::ConnectionRefused {
                    self.mark_failed(first);
                }
                Err(e)
            }
        }
    }

    async fn connect_udp(&self, target: &Address) -> io::Result<BoxUdp> {
        self.current().connect_udp(target).await
    }

    fn group_now(&self) -> Option<String> {
        Some(self.current().name().to_string())
    }

    fn group_members(&self) -> Option<Vec<String>> {
        Some(self.members.iter().map(|m| m.name().to_string()).collect())
    }

    fn resolve_chain(&self) -> Vec<String> {
        let mut chain = vec![self.name.clone()];
        chain.extend(self.current().resolve_chain());
        chain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> Option<Duration> {
        Some(Duration::from_millis(v))
    }

    #[test]
    fn url_test_choice() {
        let s = Strategy::UrlTest { tolerance: Duration::from_millis(50) };
        assert_eq!(choose(s, &[None, None], 0), 0, "nothing tested: keep");
        assert_eq!(choose(s, &[ms(300), ms(100)], 0), 1, "clearly faster: switch");
        assert_eq!(choose(s, &[ms(120), ms(100)], 0), 0, "within tolerance: stay");
        assert_eq!(choose(s, &[None, ms(400)], 0), 1, "current failed: switch to any working");
        assert_eq!(choose(s, &[ms(80), None, ms(500)], 2), 0);
    }

    #[test]
    fn fallback_choice() {
        let s = Strategy::Fallback;
        assert_eq!(choose(s, &[ms(900), ms(10)], 1), 0, "first healthy wins, not fastest");
        assert_eq!(choose(s, &[None, ms(10), ms(5)], 0), 1);
        assert_eq!(choose(s, &[None, None], 1), 1, "all down: keep");
    }
}
