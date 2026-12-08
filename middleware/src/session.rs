//! Bounded, TTL-evicted per-request response-key store keyed by OpenShell `request_id`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use thiserror::Error;

pub const DEFAULT_MAX_SESSIONS: usize = 4096;
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(120);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("request_id is empty")]
    EmptyRequestId,
    #[error("session table at capacity ({0} active requests)")]
    CapacityExceeded(usize),
    #[error("duplicate active request_id")]
    DuplicateRequestId,
}

#[derive(Debug, Clone)]
pub struct SessionEntry {
    pub response_key: [u8; 32],
    pub original_content_type: Option<String>,
    created_at: Instant,
}

#[derive(Debug)]
pub struct SessionStore {
    max_sessions: usize,
    ttl: Duration,
    entries: Mutex<HashMap<String, SessionEntry>>,
}

impl SessionStore {
    pub fn new(max_sessions: usize, ttl: Duration) -> Self {
        Self {
            max_sessions,
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn insert(
        &self,
        request_id: String,
        response_key: [u8; 32],
        original_content_type: Option<String>,
    ) -> Result<(), SessionError> {
        if request_id.is_empty() {
            return Err(SessionError::EmptyRequestId);
        }
        let now = Instant::now();
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| now.duration_since(entry.created_at) < self.ttl);
        if guard.contains_key(&request_id) {
            return Err(SessionError::DuplicateRequestId);
        }
        if guard.len() >= self.max_sessions {
            return Err(SessionError::CapacityExceeded(self.max_sessions));
        }
        guard.insert(
            request_id,
            SessionEntry {
                response_key,
                original_content_type,
                created_at: now,
            },
        );
        Ok(())
    }

    pub fn take(&self, request_id: &str) -> Option<SessionEntry> {
        let now = Instant::now();
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.remove(request_id)?;
        if now.duration_since(entry.created_at) >= self.ttl {
            return None;
        }
        Some(entry)
    }

    pub fn len(&self) -> usize {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_take_is_one_shot_and_bounded() {
        let store = SessionStore::new(2, Duration::from_secs(60));
        store.insert("req-1".into(), [1u8; 32], None).unwrap();
        store.insert("req-2".into(), [2u8; 32], None).unwrap();
        assert_eq!(
            store.insert("req-3".into(), [3u8; 32], None),
            Err(SessionError::CapacityExceeded(2))
        );
        let first = store.take("req-1").unwrap();
        assert_eq!(first.response_key, [1u8; 32]);
        assert!(store.take("req-1").is_none());
    }

    #[test]
    fn expired_entries_are_evicted() {
        let store = SessionStore::new(1, Duration::from_millis(10));
        store.insert("req-old".into(), [1u8; 32], None).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert!(store.take("req-old").is_none());
        store.insert("req-new".into(), [2u8; 32], None).unwrap();
        assert_eq!(store.len(), 1);
    }
}
