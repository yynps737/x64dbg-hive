// client.rs - HTTP client connecting to x64dbg-hive plugin
use anyhow::{anyhow, Result};
use reqwest::Client;
use serde_json::Value;
use std::time::Duration;
use tracing::{info, warn};

pub struct PluginClient {
    client: Client,
    base_url: String,
}

impl PluginClient {
    pub fn new(base_url: &str) -> Self {
        Self {
            client: Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap(),
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }

    /// Check if plugin is reachable
    pub async fn health(&self) -> Result<Value> {
        self.get("/api/health", &[]).await
    }

    /// Wait for plugin to come online (up to timeout seconds)
    pub async fn wait_for_connection(&self, timeout_secs: u64) -> Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
        while std::time::Instant::now() < deadline {
            if let Ok(h) = self.health().await {
                if h.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
                    info!("Plugin connected");
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        Err(anyhow!("Plugin not reachable after {}s", timeout_secs))
    }

    /// GET request to plugin
    pub async fn get(&self, path: &str, params: &[(&str, &str)]) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self.client
            .get(&url)
            .query(params)
            .send()
            .await?;
        let body: Value = resp.json().await?;
        Ok(body)
    }

    /// POST request to plugin
    pub async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self.client
            .post(&url)
            .json(body)
            .send()
            .await?;
        let body: Value = resp.json().await?;
        Ok(body)
    }

    /// Generic route: dispatch GET or POST based on method
    pub async fn route(&self, method: &str, path: &str, params: Value) -> Result<String> {
        let result = if method == "POST" {
            self.post(path, &params).await?
        } else {
            // Convert JSON params to query string pairs
            let pairs: Vec<(String, String)> = if let Some(obj) = params.as_object() {
                obj.iter()
                    .filter_map(|(k, v)| {
                        v.as_str().map(|s| (k.clone(), s.to_string()))
                            .or_else(|| Some((k.clone(), v.to_string())))
                    })
                    .collect()
            } else {
                vec![]
            };
            let pair_refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            self.get(path, &pair_refs).await?
        };

        Ok(serde_json::to_string_pretty(&result).unwrap_or_else(|_| "null".to_string()))
    }
}
