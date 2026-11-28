//! A tracing layer that fans log lines out to live subscribers (the control
//! API's `/logs` and the macOS app). Cheap when nobody listens.

use std::fmt::Write as _;
use std::sync::LazyLock;

use serde::Serialize;
use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

#[derive(Debug, Clone, Serialize)]
pub struct LogLine {
    /// Clash naming: debug / info / warning / error.
    #[serde(rename = "type")]
    pub level: &'static str,
    pub payload: String,
}

static CHANNEL: LazyLock<broadcast::Sender<LogLine>> = LazyLock::new(|| broadcast::channel(512).0);

pub fn subscribe() -> broadcast::Receiver<LogLine> {
    CHANNEL.subscribe()
}

/// Add this layer to the tracing subscriber to make logs available live.
pub fn layer() -> BroadcastLayer {
    BroadcastLayer
}

pub struct BroadcastLayer;

pub fn level_name(l: &Level) -> &'static str {
    match *l {
        Level::ERROR => "error",
        Level::WARN => "warning",
        Level::INFO => "info",
        _ => "debug",
    }
}

/// Lower = more important; used for `?level=` filtering.
pub fn severity(name: &str) -> u8 {
    match name {
        "error" => 0,
        "warning" | "warn" => 1,
        "info" => 2,
        _ => 3,
    }
}

struct Fields(String, String);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.1, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        } else {
            let _ = write!(self.1, " {}={value}", field.name());
        }
    }
}

impl<S: Subscriber> Layer<S> for BroadcastLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if CHANNEL.receiver_count() == 0 {
            return;
        }
        let mut f = Fields(String::new(), String::new());
        event.record(&mut f);
        let _ = CHANNEL.send(LogLine { level: level_name(event.metadata().level()), payload: f.0 + &f.1 });
    }
}
