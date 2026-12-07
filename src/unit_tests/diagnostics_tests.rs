use super::*;

#[test]
fn source_filter_respects_switch_and_log_level() {
    for enabled in [true, false] {
        let subscriber = tracing_subscriber::registry()
            .with(LevelFilter::INFO)
            .with(source_filter(enabled));
        tracing::subscriber::with_default(subscriber, || {
            assert!(tracing::enabled!(target: "agent_netd::test", tracing::Level::INFO));
            assert_eq!(
                tracing::enabled!(target: "external_library", tracing::Level::WARN),
                !enabled
            );
            assert!(!tracing::enabled!(target: "agent_netd::test", tracing::Level::DEBUG));
            assert!(!tracing::enabled!(target: "external_library", tracing::Level::DEBUG));
        });
    }
}
