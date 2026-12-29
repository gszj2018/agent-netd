use super::*;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::time::timeout;

use crate::{acl::DecisionReason, destination::DomainName};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>, Arc<AtomicBool>);

impl Write for Capture {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.1.store(true, Ordering::Relaxed);
        Ok(())
    }
}

fn context() -> SessionContext {
    SessionContext {
        session_id: 7,
        generation: 1,
        client: "127.0.0.1:1234".parse().unwrap(),
    }
}

fn end() -> Event {
    Event::End {
        command: Some(Command::Connect),
        target: None,
        result: Outcome::Completed,
        duration_ms: 5,
        bytes: Some(TransferStats::default()),
    }
}

fn decision() -> Event {
    Event::Decision {
        command: Command::Connect,
        target: Target::new(&Host::Domain(DomainName::parse("Example.NET.").unwrap()), 443),
        acl: AccessDecision {
            allowed: true,
            reason: DecisionReason::AllowRule,
        },
        mode: Some(RelayMode::TransparentTcp),
        route: Some(Route::Direct),
    }
}

#[tokio::test]
async fn audit_serializes_and_drains_ordered_events() {
    let capture = Capture::default();
    let (audit, writer) = AuditLog::start(capture.clone());
    timeout(Duration::from_secs(5), async {
        assert!(audit.record(context(), decision()).await);
        assert!(audit.record(context(), end()).await);
        drop(audit);
        writer.await.unwrap().unwrap();
    })
    .await
    .unwrap();
    let bytes = capture.0.lock().unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.ends_with('\n'));
    let records: Vec<serde_json::Value> = text.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["event"], "decision");
    assert_eq!(records[0]["acl"]["reason"], "allow_rule");
    assert_eq!(records[0]["target"]["host"], "example.net");
    assert_eq!(records[0]["target"]["type"], "domain");
    assert_eq!(records[0]["mode"], "transparent_tcp");
    assert_eq!(records[0]["route"], "direct");
    assert_eq!(records[1]["event"], "end");
    assert_eq!(records[0]["session_id"], records[1]["session_id"]);
}

#[tokio::test]
async fn audit_sessions_keep_independent_recording_snapshots() {
    let capture = Capture::default();
    let (audit, writer) = AuditLog::start(capture.clone());
    timeout(Duration::from_secs(5), async {
        let first = audit.for_session(true);
        let disabled_context = SessionContext {
            session_id: 8,
            ..context()
        };
        let later_context = SessionContext {
            session_id: 9,
            ..context()
        };
        assert!(first.record(context(), decision()).await);
        let disabled = audit.for_session(false);
        assert!(disabled.is_available());
        assert!(disabled.record(disabled_context, decision()).await);
        let later = audit.for_session(true);
        assert!(later.record(later_context, decision()).await);
        assert!(first.record(context(), end()).await);
        assert!(disabled.clone().record(disabled_context, end()).await);
        assert!(later.record(later_context, end()).await);
        drop((first, disabled, later, audit));
        writer.await.unwrap().unwrap();
    })
    .await
    .unwrap();
    let bytes = capture.0.lock().unwrap();
    let records: Vec<serde_json::Value> = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 4);
    for (record, (id, event)) in records
        .iter()
        .zip([(7, "decision"), (9, "decision"), (7, "end"), (9, "end")])
    {
        assert_eq!(record["session_id"], id);
        assert_eq!(record["event"], event);
    }
}

#[tokio::test]
async fn disabled_audit_records_nothing_and_flushes_on_shutdown() {
    let capture = Capture::default();
    let (audit, writer) = AuditLog::start(capture.clone());
    timeout(Duration::from_secs(5), async {
        let disabled = audit.for_session(false);
        assert!(disabled.is_available());
        assert!(disabled.record(context(), decision()).await);
        assert!(disabled.record(context(), end()).await);
        assert!(!writer.is_finished());
        drop((disabled, audit));
        writer.await.unwrap().unwrap();
    })
    .await
    .unwrap();
    assert!(capture.0.lock().unwrap().is_empty());
    assert!(capture.1.load(Ordering::Relaxed));
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("simulated write failure"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn failed_writer_closes_channel_and_rejects_new_events() {
    let (audit, writer) = AuditLog::start(FailingWriter);
    timeout(Duration::from_secs(5), async {
        assert!(audit.record(context(), end()).await);
        assert!(writer.await.unwrap().is_err());
        assert!(!audit.is_available());
        assert!(!audit.record(context(), end()).await);
    })
    .await
    .unwrap();
}
