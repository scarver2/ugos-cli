//! UGOS MCP server — stdio entry point.

use anyhow::{Context, Result, bail};
use rmcp::ServiceExt;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    // Guarded mode: only the ugos-guard tools, and no NAS credentials in
    // this process at all. Chosen by UGOS_GUARD_COMMAND alone.
    if std::env::var(ugos_guard::transport::COMMAND_ENV).is_ok_and(|v| !v.trim().is_empty()) {
        let names = std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned());
        if let Err(e) = ugos_mcp::guard::check_no_credentials(names) {
            bail!("{e}");
        }
        let command = ugos_guard::transport::GuardCommand::from_env()?;
        tracing::info!("guarded mode: requests go to `{}`", command.program);
        let service = ugos_mcp::guard::UgosGuardMcp::new(command)
            .serve(rmcp::transport::stdio())
            .await
            .context("MCP server failed to start")?;
        let _quit = service.waiting().await.context("MCP server error")?;
        return Ok(());
    }

    let targets = ugos_mcp::parse_targets_from_env();
    if targets.is_empty() {
        bail!("no targets configured — set UGOS_HOST/UGOS_USER/UGOS_PASSWORD env vars");
    }

    tracing::info!("configured {} target(s)", targets.len());
    for t in &targets {
        tracing::info!("  {} → {}:{}", t.name, t.host, t.port);
    }

    let server = ugos_mcp::UgosMcp::new(targets);

    let transport = rmcp::transport::stdio();
    let service = server
        .serve(transport)
        .await
        .context("MCP server failed to start")?;
    let _quit = service.waiting().await.context("MCP server error")?;

    Ok(())
}
