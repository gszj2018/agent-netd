use super::*;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::time::timeout;

use crate::{acl::DecisionReason, destination::DomainName};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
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
        bytes: TransferStats::default(),
    }
}

#[tokio::test]
async fn audit_serializes_and_drains_ordered_events() {
    let capture = Capture::default();
    let (audit, writer) = AuditLog::start(capture.clone());
    timeout(Duration::from_secs(5), async {
        assert!(
            audit
                .record(
                    context(),
                    Event::Decision {
                        command: Command::Connect,
                        target: Target::new(&Host::Domain(DomainName::parse("Example.NET.").unwrap()), 443),
                        acl: AccessDecision {
                            allowed: true,
                            reason: DecisionReason::AllowRule
                        },
                        mode: Some(RelayMode::TransparentTcp),
                        route: Some(Route::Direct),
                    }
                )
                .await
        );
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
