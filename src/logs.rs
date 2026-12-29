//! The latest log entries, kept in memory for the web page.

use std::collections::VecDeque;
use std::fmt::Write;
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use serde::Serialize;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

const MAX_ENTRIES: usize = 1000;
const MAX_TEXT: usize = 500;

#[derive(Clone, Serialize)]
pub struct Entry {
    /// Rises with every entry, also across restarts.
    seq: u64,
    /// Milliseconds since 1970.
    time: u64,
    level: &'static str,
    text: String,
}

struct Buffer {
    next: u64,
    entries: VecDeque<Entry>,
}

#[derive(Clone)]
pub struct Logs(Arc<Mutex<Buffer>>);

fn now_ms() -> u64 {
    UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis() as u64)
}

impl Logs {
    pub fn new() -> Self {
        // Starting from the time keeps an open page in step over a restart.
        // The numbers stay exact in JavaScript.
        Logs(Arc::new(Mutex::new(Buffer { next: now_ms() * 1000, entries: VecDeque::new() })))
    }

    fn push(&self, level: &'static str, text: String) {
        let mut b = self.0.lock().unwrap();
        if b.entries.len() == MAX_ENTRIES {
            b.entries.pop_front();
        }
        let seq = b.next;
        b.next += 1;
        b.entries.push_back(Entry { seq, time: now_ms(), level, text });
    }

    /// The entries that came after number `seq`, oldest first.
    pub fn after(&self, seq: u64) -> Vec<Entry> {
        self.0.lock().unwrap().entries.iter().filter(|e| e.seq > seq).cloned().collect()
    }
}

impl<S: Subscriber> Layer<S> for Logs {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut line = Line::default();
        event.record(&mut line);
        let mut text = line.message + &line.fields;
        if let Some((end, _)) = text.char_indices().nth(MAX_TEXT) {
            text.truncate(end);
            text.push('…');
        }
        self.push(event.metadata().level().as_str(), text);
    }
}

#[derive(Default)]
struct Line {
    message: String,
    fields: String,
}

impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = match field.name() {
            "message" => write!(self.message, "{value:?}"),
            // Names of files on the share stay out of the web page.
            "path" => Ok(()),
            name => write!(self.fields, " {}={value:?}", name.trim_start_matches("self.")),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt;

    #[test]
    fn keeps_the_latest_entries_without_paths() {
        let logs = Logs::new();
        tracing::subscriber::with_default(tracing_subscriber::registry().with(logs.clone()), || {
            tracing::warn!(client = %"10.0.0.7", path = "/secret-name", "refused");
            assert_eq!(logs.after(0)[0].text, "refused client=10.0.0.7");
            assert_eq!(logs.after(0)[0].level, "WARN");
            for i in 0..MAX_ENTRIES {
                tracing::info!("entry {i}");
            }
            tracing::info!("{}", "é".repeat(2 * MAX_TEXT));
        });
        let all = logs.after(0);
        assert_eq!(all.len(), MAX_ENTRIES);
        assert_eq!(all[0].text, "entry 1");
        assert_eq!(all.last().unwrap().text.chars().count(), MAX_TEXT + 1);
        assert_eq!(logs.after(all[MAX_ENTRIES - 3].seq).len(), 2);
    }
}
