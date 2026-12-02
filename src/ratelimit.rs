//! Sliding-window rate limiter held in memory. One server per data directory,
//! so that's enough.
//!
//! Each key remembers its own window, so clearing out idle keys never resets a
//! longer window early. The map is bounded: past `MAX_KEYS` the keys whose
//! last hit is oldest are dropped, so a flood of fresh keys (from rotating IPv6
//! addresses, say) costs a bounded amount of memory.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PRUNE_AT: usize = 50_000;
const MAX_KEYS: usize = 100_000;
const PRUNE_EVERY: Duration = Duration::from_secs(5);

struct Hits {
    window: Duration,
    times: VecDeque<Instant>,
}

impl Hits {
    fn idle(&self, now: Instant) -> bool {
        self.times.back().is_none_or(|t| now.duration_since(*t) >= self.window)
    }
}

struct State {
    keys: HashMap<String, Hits>,
    last_prune: Option<Instant>,
}

impl State {
    fn prune(&mut self, now: Instant) {
        self.last_prune = Some(now);
        self.keys.retain(|_, h| !h.idle(now));
        if self.keys.len() > MAX_KEYS {
            // Still too many live keys: drop the half that went quiet first.
            let mut last: Vec<Instant> = self.keys.values().filter_map(|h| h.times.back().copied()).collect();
            let mid = last.len() / 2;
            let (_, cutoff, _) = last.select_nth_unstable(mid);
            let cutoff = *cutoff;
            self.keys.retain(|_, h| h.times.back().is_some_and(|t| *t > cutoff));
        }
    }
}

pub struct Limiter {
    state: Mutex<State>,
}

impl Default for Limiter {
    fn default() -> Self {
        Limiter { state: Mutex::new(State { keys: HashMap::new(), last_prune: None }) }
    }
}

impl Limiter {
    /// Records a hit and returns false if `key` already had `limit` hits inside `window`.
    pub fn allow(&self, key: &str, limit: usize, window: Duration) -> bool {
        let now = Instant::now();
        let mut st = self.state.lock().expect("limiter lock");
        if st.keys.len() > PRUNE_AT && st.last_prune.is_none_or(|t| now.duration_since(t) >= PRUNE_EVERY) {
            st.prune(now);
        }
        let h = st.keys.entry(key.to_string()).or_insert_with(|| Hits { window, times: VecDeque::new() });
        h.window = h.window.max(window);
        while h.times.front().is_some_and(|t| now.duration_since(*t) >= window) {
            h.times.pop_front();
        }
        if h.times.len() >= limit {
            return false;
        }
        h.times.push_back(now);
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.state.lock().unwrap().keys.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_limit() {
        let l = Limiter::default();
        let w = Duration::from_secs(60);
        assert!(l.allow("a", 2, w));
        assert!(l.allow("a", 2, w));
        assert!(!l.allow("a", 2, w));
        assert!(l.allow("b", 2, w));
    }

    #[test]
    fn pruning_keeps_each_key_for_its_own_window() {
        let l = Limiter::default();
        for _ in 0..5 {
            l.allow("mfa:u", 5, Duration::from_secs(900));
        }
        l.allow("api:t", 1, Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        l.state.lock().unwrap().prune(Instant::now());
        assert_eq!(l.len(), 1, "the idle one-millisecond key goes");
        assert!(!l.allow("mfa:u", 5, Duration::from_secs(900)), "the fifteen-minute one keeps counting");
    }
}
