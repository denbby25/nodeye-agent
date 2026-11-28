use std::{process::Stdio, time::Duration};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::{fs, sync::Semaphore, time};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

use super::{CheckResult, command};
use crate::uptime_settings::status_range;

static SLOTS: Semaphore = Semaphore::const_new(2);

pub async fn check(target: &str, accepted: &str) -> CheckResult {
    let _slot = SLOTS
        .acquire()
        .await
        .map_err(|_| "Browser worker unavailable")?;
    let profile = tempfile::tempdir().map_err(|_| "Could not create a Chromium profile")?;
    let mut browser = command("chromium")
        .args([
            "--headless",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-extensions",
            "--no-first-run",
            "--disable-sync",
            "--remote-debugging-port=0",
            "--remote-debugging-address=127.0.0.1",
        ])
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .arg("about:blank")
        .stdout(Stdio::null())
        .spawn()
        .map_err(|_| "Chromium is unavailable on this agent")?;
    let debug_port = profile.path().join("DevToolsActivePort");
    let port = loop {
        if let Ok(text) = fs::read_to_string(&debug_port).await
            && let Some(port) = text
                .lines()
                .next()
                .and_then(|value| value.parse::<u16>().ok())
        {
            break port;
        }
        if browser
            .try_wait()
            .map_err(|_| "Could not check Chromium")?
            .is_some()
        {
            return Err("Chromium stopped before opening its debugging connection");
        }
        time::sleep(Duration::from_millis(50)).await;
    };
    let result = navigate(port, target, accepted).await;
    let _ = browser.kill().await;
    result
}

async fn navigate(port: u16, target: &str, accepted: &str) -> CheckResult {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|_| "Could not open the browser client")?;
    let tab = client
        .put(format!("http://127.0.0.1:{port}/json/new?about:blank"))
        .send()
        .await
        .map_err(|_| "Could not open a Chromium tab")?;
    let document: Value = serde_json::from_slice(
        &tab.bytes()
            .await
            .map_err(|_| "Could not read the Chromium tab")?,
    )
    .map_err(|_| "Could not read the Chromium debugger address")?;
    let endpoint = document["webSocketDebuggerUrl"]
        .as_str()
        .ok_or("Chromium debugger address unavailable")?;
    let path = url::Url::parse(endpoint).map_err(|_| "Invalid Chromium debugger address")?;
    let ws = format!("ws://127.0.0.1:{port}{}", path.path());
    let config = WebSocketConfig::default()
        .max_message_size(Some(1_048_576))
        .max_frame_size(Some(1_048_576));
    let (mut connection, _) = connect_async_with_config(ws, Some(config), false)
        .await
        .map_err(|_| "Could not connect to Chromium")?;
    for (id, method, params) in [
        (1, "Page.enable", json!({})),
        (2, "Network.enable", json!({})),
        (3, "Page.navigate", json!({"url": target})),
    ] {
        connection
            .send(Message::Text(
                json!({"id": id, "method": method, "params": params})
                    .to_string()
                    .into(),
            ))
            .await
            .map_err(|_| "Chromium command failed")?;
    }
    let mut response = None;
    let mut frame = None;
    while let Some(event) = connection.next().await {
        let event = event.map_err(|_| "Chromium navigation failed")?;
        let Message::Text(text) = event else { continue };
        let value: Value = serde_json::from_str(&text).map_err(|_| "Invalid Chromium reply")?;
        if value["id"] == 3 {
            if value.get("error").is_some() || value["result"].get("errorText").is_some() {
                return Err("Chromium could not load the page");
            }
            frame = value["result"]["frameId"].as_str().map(str::to_owned);
        }
        if value["method"] == "Network.responseReceived" && value["params"]["type"] == "Document" {
            let params = &value["params"];
            response = params["frameId"]
                .as_str()
                .zip(params["response"]["status"].as_u64())
                .map(|(frame, status)| (frame.to_owned(), status as u16));
        }
        if let Some((owner, status)) = &response
            && Some(owner) == frame.as_ref()
        {
            if !accepted
                .split(',')
                .filter_map(status_range)
                .any(|range| range.contains(status))
            {
                return Err("Chromium received an unexpected HTTP status");
            }
            return Ok(format!("Chromium received HTTP {status}"));
        }
    }
    Err("Chromium disconnected before receiving a document")
}
