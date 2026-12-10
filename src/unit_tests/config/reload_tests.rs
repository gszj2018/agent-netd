use super::*;
use crate::destination::{DomainName, Host};
use crate::{
    config::load_config,
    unit_test_kit::support::{sample_config, sample_policy},
};
use secrecy::ExposeSecret;
use std::{fs, path::Path, time::Duration};

fn write(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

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
    main["provider_auth"]["ca"]["cert_file"] = cert_path.to_str().unwrap().into();
    main["provider_auth"]["ca"]["key_file"] = key_path.to_str().unwrap().into();
    write(&main_path, &yaml_serde::to_string(&main).unwrap());
    let mut policy = sample_policy();
    let credentials = |value: &str| format!("api_keys: {{demo: {{value: {value}}}}}\n");
    write(&policy_path, &yaml_serde::to_string(&policy).unwrap());
    write(&secrets_path, &credentials("fixture-one"));
    let without_ca = load_config(&main_path).unwrap().into_config();
    load_config(&main_path).unwrap().create_ca().unwrap();
    let original = load_config(&main_path).unwrap().into_config();
    policy["acl"]["default"] = "allow".into();
    policy["udp"]["enabled"] = true.into();
    policy["provider_auth"]["targets"]["api.example.com"] =
        yaml_serde::from_str("auth: {kind: bearer}\nmapping: {placeholder: demo}").unwrap();
    write(&policy_path, &yaml_serde::to_string(&policy).unwrap());
    // Even an on-disk CA created after startup cannot enable targets.
    assert!(prepare_reload(&without_ca).is_err());
    // The running service must not reread static files.
    main["optimize"]["io"]["enabled"] = false.into();
    main["optimize"]["io"]["buffer_size"] = 65536.into();
    main["optimize"]["io"]["queue_size"] = 8192.into();
    write(&main_path, &yaml_serde::to_string(&main).unwrap());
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
            assert!(Arc::ptr_eq(&original.static_config, &second.static_config));
            assert!(second.static_config.optimize.io.enabled);
            assert_eq!(second.static_config.optimize.io.buffer_size, Some(131072));
            assert_eq!(second.static_config.optimize.io.queue_size, Some(10_000));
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
            write(&main_path, "invalid main configuration");
            write(&secrets_path, "{}");
            assert_eq!(coordinator.request().await, Err(ReloadError::Failed));
            assert!(Arc::ptr_eq(&second, &coordinator.snapshot()));
            write(&secrets_path, &credentials("fixture-two"));
            assert_eq!(coordinator.request().await, Ok(3));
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

#[test]
fn shutdown_rejects_queued_call() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let policy_path = root.join("policy.yaml");
    let main_path = root.join("config.yaml");
    let mut main = sample_config();
    main["policy"]["file"] = policy_path.to_str().unwrap().into();
    write(&main_path, &yaml_serde::to_string(&main).unwrap());
    write(&policy_path, &yaml_serde::to_string(&sample_policy()).unwrap());
    let coordinator = Coordinator::new(load_config(&main_path).unwrap().into_config());
    let reply = coordinator.admit().unwrap();
    coordinator.close();
    assert_eq!(reply.blocking_recv().unwrap(), Err(ReloadError::ShuttingDown));
    assert!(matches!(coordinator.admit(), Err(ReloadError::ShuttingDown)));
}
