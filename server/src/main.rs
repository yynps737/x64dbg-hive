// main.rs - x64dbg-hive MCP server
// Bridges AI models to x64dbg debugger via plugin HTTP API.
//
// Usage: x64dbg-hive [--url http://127.0.0.1:27043]
// Environment: X64DBG_PLUGIN_URL (default: http://127.0.0.1:27043)

mod client;
mod tools;

use std::sync::Arc;
use anyhow::Result;
use tracing::{info, Level};
use tracing_subscriber::EnvFilter;
use rmcp::ServiceExt;

use client::PluginClient;
use tools::X64dbgMcpServer;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(Level::INFO.into())
                .from_env_lossy(),
        )
        .with_writer(std::io::stderr)
        .init();

    info!("x64dbg-hive MCP server v{}", env!("CARGO_PKG_VERSION"));

    let plugin_url = std::env::var("X64DBG_PLUGIN_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:27043".to_string());

    info!(url = %plugin_url, "Connecting to x64dbg plugin");

    let client = Arc::new(PluginClient::new(&plugin_url));

    // Wait for plugin to come online
    client.wait_for_connection(120).await?;

    let server = X64dbgMcpServer { client };

    // Serve MCP over stdio
    let transport = rmcp::transport::io::stdio();
    let handle = server.serve(transport).await?;

    info!("MCP server running on stdio");

    let quit = handle.waiting().await?;
    info!("Server quit: {:?}", quit);

    Ok(())
}
