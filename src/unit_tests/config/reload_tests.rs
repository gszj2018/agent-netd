use std::time::Duration;

use secrecy::ExposeSecret;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio_util::sync::CancellationToken;

use crate::{
    config::load_config,
    destination::{DomainName, Host},
    unit_test_kit::support::{sample_config, sample_policy, write_config_file as write},
};

use super::*;

#[tokio::test]
async fn reload_transaction_and_busy_admission() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let main_path = root.join("config.yaml");
    let policy_path = root.join("policy.yaml");
    let secrets_path = root.join("secrets.yaml");
    let cert_path = root.join("ca.crt");
    let key_path = root.join("ca.key");
    let mut main = sample_config();
    main["policy"]["file"] = policy_path.to_str().unwrap().into();
    main["secrets"]["file"] = secrets_path.to_str().unwrap().into();
    main["provider_auth"]["h2"] = true.into();
    main["provider_auth"]["ca"]["cert_file"] = cert_path.to_str().unwrap().into();
    main["provider_auth"]["ca"]["key_file"] = key_path.to_str().unwrap().into();
    write(&main_path, &yaml_serde::to_string(&main).unwrap());
    let mut policy = sample_policy();
    let credentials = |value: &str| format!("api_keys: {{demo: {{value: {value}}}}}\n");
    write(&policy_path, &yaml_serde::to_string(&policy).unwrap());
    write(&secrets_path, &credentials("fixture-one"));
    let without_ca = load_config(&main_path).unwrap().into_config().unwrap();
    load_config(&main_path).unwrap().create_ca().unwrap();
    let original = load_config(&main_path).unwrap().into_config().unwrap();
    policy["acl"]["default"] = "allow".into();
    policy["udp"]["enabled"] = true.into();
    policy["upstream"]["socks"] = "proxy.example.com:1081".into();
    policy["provider_auth"]["targets"]["api.example.com"] =
        yaml_serde::from_str("auth: {kind: bearer}\nmapping: {placeholder: demo}").unwrap();
    write(&policy_path, &yaml_serde::to_string(&policy).unwrap());
    // Even an on-disk CA created after startup cannot enable targets.
    let unprepared = Coordinator::new(without_ca.clone());
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(unprepared.run(), async {
            assert_eq!(unprepared.request().await, Err(ReloadError::Failed));
            assert!(Arc::ptr_eq(&without_ca, &unprepared.snapshot()));
            unprepared.close();
        });
    })
    .await
    .unwrap();
    // The running service must not reread static files.
    write(&main_path, "invalid main configuration");
    write(&cert_path, "invalid CA certificate");
    write(&key_path, "invalid CA key");

    let coordinator = Coordinator::new(original.clone());
    let reply = coordinator.admit().unwrap();
    assert_eq!(coordinator.request().await, Err(ReloadError::Busy));
    tokio::time::timeout(Duration::from_secs(5), async {
        let driver = coordinator.run();
        let scenario = async {
            assert_eq!(reply.await.unwrap(), Ok(2));
            let second = coordinator.snapshot();
            let domain = DomainName::parse("api.example.com").unwrap();
            assert!(!original.acl.decide(&Host::Domain(domain.clone())).allowed);
            assert!(second.acl.decide(&Host::Domain(domain.clone())).allowed);
            assert!(second.udp_enabled);
            assert!(original.upstream.is_none());
            assert!(second.upstream.is_some());
            assert!(Arc::ptr_eq(&original.static_config, &second.static_config));
            assert!(second.static_config.provider_tls.h2);
            let key = |snapshot: &RuntimeConfig| {
                snapshot
                    .provider_auth
                    .target(&domain)
                    .unwrap()
                    .api_key("placeholder")
                    .unwrap()
                    .value()
                    .expose_secret()
                    .to_owned()
            };
            assert_eq!(key(&second), "fixture-one");
            write(&secrets_path, "{}");
            assert_eq!(coordinator.request().await, Err(ReloadError::Failed));
            assert!(Arc::ptr_eq(&second, &coordinator.snapshot()));
            write(&secrets_path, &credentials("fixture-two"));
            policy["upstream"].as_mapping_mut().unwrap().remove("socks");
            write(&policy_path, &yaml_serde::to_string(&policy).unwrap());
            assert_eq!(coordinator.request().await, Err(ReloadError::Failed));
            assert!(Arc::ptr_eq(&second, &coordinator.snapshot()));
            policy.as_mapping_mut().unwrap().remove("upstream");
            write(&policy_path, &yaml_serde::to_string(&policy).unwrap());
            assert_eq!(coordinator.request().await, Ok(3));
            assert!(coordinator.snapshot().upstream.is_none());
            assert_eq!(key(&second), "fixture-one");
            assert_eq!(key(&coordinator.snapshot()), "fixture-two");
            #[cfg(unix)]
            {
                let reply = coordinator.admit().unwrap();
                coordinator.signal();
                coordinator.signal();
                assert_eq!(reply.await.unwrap(), Ok(4));
                while coordinator.snapshot().generation != 5 {
                    tokio::task::yield_now().await;
                }
                // Both pending signals must produce exactly one follow-up reload.
                assert_eq!(coordinator.request().await, Ok(6));
            }
            // An admitted request remains owned by the service after the
            // response receiver disappears.
            let expected = coordinator.snapshot().generation + 1;
            drop(coordinator.admit().unwrap());
            while coordinator.snapshot().generation != expected {
                tokio::task::yield_now().await;
            }
            coordinator.close();
            assert_eq!(coordinator.request().await, Err(ReloadError::ShuttingDown));
        };
        tokio::join!(driver, scenario);
    })
    .await
    .unwrap();
}

fn initial_config(root: &std::path::Path) -> Arc<RuntimeConfig> {
    let policy_path = root.join("policy.yaml");
    let main_path = root.join("config.yaml");
    let mut main = sample_config();
    main["policy"]["file"] = policy_path.to_str().unwrap().into();
    write(&main_path, &yaml_serde::to_string(&main).unwrap());
    write(&policy_path, &yaml_serde::to_string(&sample_policy()).unwrap());
    load_config(&main_path).unwrap().into_config().unwrap()
}

#[test]
fn shutdown_rejects_queued_call() {
    let temp = tempfile::tempdir().unwrap();
    let coordinator = Coordinator::new(initial_config(&temp.path().canonicalize().unwrap()));
    let reply = coordinator.admit().unwrap();
    coordinator.close();
    #[cfg(unix)]
    coordinator.signal();
    assert_eq!(reply.blocking_recv().unwrap(), Err(ReloadError::ShuttingDown));
    assert!(matches!(coordinator.admit(), Err(ReloadError::ShuttingDown)));
}

async fn rpc_reload(coordinator: Arc<Coordinator>, id: u64) -> serde_json::Value {
    // Keep the transport open to observe the coordinator's answer rather than a shutdown-induced EOF.
    let (client, server) = tokio::io::duplex(1024);
    let connection = crate::rpc::server::serve(Box::new(server), coordinator, CancellationToken::new());
    let request = async {
        let mut client = BufReader::new(client);
        let request = serde_json::json!({"id": id, "method": "reload"});
        client
            .get_mut()
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        client.read_line(&mut line).await.unwrap();
        let response: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], id);
        assert!(response.get("result").is_none());
        response
    };
    tokio::join!(connection, request).1
}

#[test]
fn shutdown_during_running_reload_rejects_rpc_and_discards_the_candidate() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let original = initial_config(&root);
    let mut policy = sample_policy();
    policy["udp"]["enabled"] = (!original.udp_enabled).into();
    write(&root.join("policy.yaml"), &yaml_serde::to_string(&policy).unwrap());
    let candidate = prepare_reload(&original).unwrap();
    assert_ne!(candidate.udp_enabled, original.udp_enabled);
    assert_eq!(candidate.generation, original.generation + 1);
    let coordinator = Arc::new(Coordinator::new(original.clone()));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            // Occupy the only blocking worker before admitting the RPC. The explicit start signal avoids
            // assuming any ordering between blocking jobs. Dropping release also unblocks a failed test.
            let (started, ready) = oneshot::channel();
            let (release, gate) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                gate.recv_timeout(Duration::from_secs(6))
            });
            ready.await.unwrap();
            let scenario = async {
                while !matches!(coordinator.state.lock().unwrap().phase, Phase::Running) {
                    tokio::task::yield_now().await;
                }
                let busy = rpc_reload(coordinator.clone(), 18).await;
                assert_eq!(busy["error"]["code"], "busy");
                #[cfg(unix)]
                {
                    coordinator.signal();
                    coordinator.signal();
                    assert!(coordinator.state.lock().unwrap().pending_signal);
                }
                coordinator.close();
                release.send(()).unwrap();
                blocker.await.unwrap().unwrap();
            };
            let ((), response, ()) = tokio::join!(coordinator.run(), rpc_reload(coordinator.clone(), 17), scenario);
            assert_eq!(response["error"]["code"], "shutting_down");
            let snapshot = coordinator.snapshot();
            assert!(Arc::ptr_eq(&snapshot, &original));
            assert_eq!(snapshot.generation, original.generation);
            assert_eq!(coordinator.request().await, Err(ReloadError::ShuttingDown));
            #[cfg(unix)]
            assert!(!coordinator.state.lock().unwrap().pending_signal);
        })
        .await
        .expect("running reload shutdown deadline");
    });
}
