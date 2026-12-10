//! Congestion control: BBR until the server's answer is known, then either
//! BBR (rate "auto" / nothing configured) or Brutal at a fixed rate.
//!
//! Brutal keeps sending at the target rate regardless of loss, scaled up by
//! the measured ack rate so the goodput still reaches the target. quinn
//! paces from the window (about window / RTT), so the window is set to
//! rate x RTT / ack rate rather than using a separate pacing rate.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;

const SLOTS: usize = 5;
const MIN_ACK_RATE: f64 = 0.8;
const MIN_SAMPLE_PACKETS: u64 = 50;

/// Target send rate in bytes per second; 0 = use BBR.
#[derive(Clone, Default)]
pub struct Rate(Arc<AtomicU64>);

impl Rate {
    pub fn set(&self, bps: u64) {
        self.0.store(bps, Ordering::Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

pub struct Factory(pub Rate);

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Switch {
            rate: self.0.clone(),
            bbr: Arc::new(BbrConfig::default()).build(now, mtu),
            brutal: Brutal::new(now, mtu),
        })
    }
}

struct Switch {
    rate: Rate,
    bbr: Box<dyn Controller>,
    brutal: Brutal,
}

#[derive(Clone, Copy, Default)]
struct Slot {
    sec: u64,
    acked: u64,
    lost: u64,
}

#[derive(Clone)]
struct Brutal {
    start: Instant,
    mtu: u16,
    srtt: Duration,
    slots: [Slot; SLOTS],
}

impl Brutal {
    fn new(start: Instant, mtu: u16) -> Self {
        Self { start, mtu, srtt: Duration::from_millis(100), slots: [Slot::default(); SLOTS] }
    }

    fn slot(&mut self, now: Instant) -> &mut Slot {
        let sec = now.saturating_duration_since(self.start).as_secs();
        let s = &mut self.slots[(sec % SLOTS as u64) as usize];
        if s.sec != sec {
            *s = Slot { sec, ..Slot::default() };
        }
        s
    }

    fn ack_rate(&self) -> f64 {
        let now = Instant::now().saturating_duration_since(self.start).as_secs();
        let (mut acked, mut lost) = (0u64, 0u64);
        for s in &self.slots {
            if now.saturating_sub(s.sec) < SLOTS as u64 {
                acked += s.acked;
                lost += s.lost;
            }
        }
        let total = acked + lost;
        if total < MIN_SAMPLE_PACKETS * self.mtu as u64 {
            return 1.0;
        }
        (acked as f64 / total as f64).max(MIN_ACK_RATE)
    }

    fn window(&self, bps: u64) -> u64 {
        let w = bps as f64 * self.srtt.as_secs_f64() / self.ack_rate();
        (w as u64).max(10 * self.mtu as u64)
    }
}

impl Controller for Switch {
    fn on_sent(&mut self, now: Instant, bytes: u64, pn: u64) {
        self.bbr.on_sent(now, bytes, pn);
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &RttEstimator) {
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        self.brutal.srtt = rtt.get();
        self.brutal.slot(now).acked += bytes;
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, largest: Option<u64>) {
        self.bbr.on_end_acks(now, in_flight, app_limited, largest);
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost_bytes: u64) {
        self.bbr.on_congestion_event(now, sent, persistent, lost_bytes);
        self.brutal.slot(now).lost += lost_bytes;
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.bbr.on_mtu_update(mtu);
        self.brutal.mtu = mtu;
    }

    fn window(&self) -> u64 {
        match self.rate.get() {
            0 => self.bbr.window(),
            bps => self.brutal.window(bps),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Switch { rate: self.rate.clone(), bbr: self.bbr.clone_box(), brutal: self.brutal.clone() })
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brutal_window_follows_rate_rtt_and_loss() {
        let now = Instant::now();
        let mut b = Brutal::new(now, 1200);
        b.srtt = Duration::from_millis(100);
        // 10 MB/s x 100 ms = 1 MB.
        assert_eq!(b.window(10_000_000), 1_000_000);
        // 10% loss raises the window by 1/0.9.
        b.slot(now).acked += 900 * 1200;
        b.slot(now).lost += 100 * 1200;
        let w = b.window(10_000_000);
        assert!((1_110_000..1_112_000).contains(&w), "{w}");
        // Loss beyond 20% is capped.
        b.slot(now).lost += 10_000 * 1200;
        assert_eq!(b.window(10_000_000), 1_250_000);
    }
}
