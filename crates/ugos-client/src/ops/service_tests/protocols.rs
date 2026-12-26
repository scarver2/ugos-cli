use super::{
    accounts::{USERS, accounts},
    fail, force, ok, refused, setup, trace,
};
use crate::{
    error::{Result, UgosError},
    ops::fileserver::{self, Change, Service},
    test_support::Route,
};
use serde_json::json;
const DAV: &str = "file/webdav/config";
const START: &str = "file/webdav/start";
const PORT: &str = "file/checkport";
fn dav(on: bool) -> Route {
    ok(
        DAV,
        json!({"status":on,"enable_https":true,"https_port":5006,"vendor":19}),
    )
}

fn setting(key: &str, value: &str) -> Change {
    Change {
        settings: vec![(key.into(), value.into())],
        ..Default::default()
    }
}

#[tokio::test]
async fn invalid_or_disabled_config_stops_before_writes() -> Result<()> {
    for (route, reason) in [
        (ok(DAV, json!([])), "no configuration"),
        (dav(false), "is off"),
    ] {
        let (m, c) = setup(vec![route]).await?;
        refused(
            fileserver::apply(&c, Service::Webdav, false, &Change::default()).await,
            reason,
        );
        trace(&m, &[DAV]);
    }
    Ok(())
}

#[tokio::test]
async fn webdav_keeps_unknown_fields_and_checks_only_changed_ports() -> Result<()> {
    for port in ["5006", "6001"] {
        let (m, c) = setup(vec![dav(true)]).await?;
        let answer =
            fileserver::apply(&c, Service::Webdav, true, &setting("https-port", port)).await;
        if port == "5006" {
            assert_eq!(answer?["vendor"], 19);
            trace(&m, &[DAV, START, DAV]);
        } else {
            refused(answer, "https_port is still 5006, not 6001");
            trace(&m, &[DAV, PORT, START, DAV]);
        }
        let body = &m.ending_with(START)[0].body;
        assert_eq!(body["http_port"], 5005);
        assert_eq!(body["vendor"], 19);
        assert_eq!(body["https_port"].to_string(), port);
    }
    Ok(())
}

#[tokio::test]
async fn reserved_and_busy_ports_prevent_start() -> Result<()> {
    let (m, c) = setup(vec![dav(false), fail(PORT, 9999)]).await?;
    refused(
        fileserver::apply(&c, Service::Webdav, true, &setting("https-port", "443")).await,
        "taken by the system",
    );
    trace(&m, &[DAV]);
    refused(
        fileserver::apply(&c, Service::Webdav, true, &Change::default()).await,
        "5006 is already in use",
    );
    trace(&m, &[DAV, DAV, PORT]);
    Ok(())
}

#[tokio::test]
async fn start_errors_distinguish_service_failures_from_other_api_errors() -> Result<()> {
    for code in [8202, 8203, 9999] {
        let (m, c) = setup(vec![dav(false), fail(START, code)]).await?;
        let result = fileserver::apply(&c, Service::Webdav, true, &Change::default()).await;
        if code == 9999 {
            assert!(matches!(result, Err(UgosError::Api { code: 9999, .. })));
        } else {
            refused(result, "service stays off");
        }
        trace(&m, &[DAV, PORT, START]);
    }
    Ok(())
}

#[tokio::test]
async fn nfs_requires_force_and_checks_both_custom_ports() -> Result<()> {
    let cfg = "file/nfs/config";
    let (m, c) = setup(vec![ok(
        cfg,
        json!({"customerPort":true,"statdPort":4100,"nlockMgrPort":4101}),
    )])
    .await?;
    force(
        fileserver::apply(&c, Service::Nfs, true, &Change::default()).await,
        "no login",
    );
    trace(&m, &[cfg]);
    refused(
        fileserver::apply(
            &c,
            Service::Nfs,
            true,
            &Change {
                force: true,
                ..Default::default()
            },
        )
        .await,
        "not running",
    );
    trace(&m, &[cfg, cfg, PORT, PORT, "file/nfs/start", cfg]);
    assert_eq!(m.ending_with("/nfs/start")[0].body["enableNfsServer"], true);
    Ok(())
}

#[tokio::test]
async fn ftp_defaults_to_secure_transport_and_port_21() -> Result<()> {
    let cfg = "file/ftp/config";
    let (m, c) = setup(vec![ok(cfg, json!({}))]).await?;
    refused(
        fileserver::apply(&c, Service::Ftp, true, &Change::default()).await,
        "not running",
    );
    trace(&m, &[cfg, PORT, "file/ftp/start", cfg]);
    let body = &m.ending_with("/ftp/start")[0].body;
    assert_eq!(body["enable_ftps"], true);
    assert_eq!(body["port"], 21);
    Ok(())
}

#[tokio::test]
async fn rsync_resolves_account_and_requires_password_for_change() -> Result<()> {
    let cfg = "file/rsync/config";
    let (m, c) = setup(vec![accounts("users"), ok(cfg, json!({}))]).await?;
    refused(
        fileserver::apply(&c, Service::Rsync, true, &setting("account", "lee")).await,
        "needs its password",
    );
    trace(&m, &[cfg, USERS]);
    Ok(())
}

#[tokio::test]
async fn stop_is_idempotent_and_protects_smb_discovery() -> Result<()> {
    let cfg = "file/smb/config";
    let (m, c) = setup(vec![ok(cfg, json!({"status":false}))]).await?;
    assert_eq!(
        fileserver::stop(&c, Service::Smb, false).await?["status"],
        false
    );
    trace(&m, &[cfg]);
    let advanced = "file/advanced/config";
    let (m, c) = setup(vec![
        ok(cfg, json!({"status":true})),
        ok(advanced, json!({"enableBonjourService":true})),
    ])
    .await?;
    force(fileserver::stop(&c, Service::Smb, false).await, "Bonjour");
    trace(&m, &[cfg, advanced]);
    refused(
        fileserver::stop(&c, Service::Smb, true).await,
        "still running",
    );
    trace(&m, &[cfg, advanced, cfg, "file/smb/stop", cfg]);
    Ok(())
}
