// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    future::Future,
    ops::{Deref, DerefMut},
    pin::Pin,
    time::{Duration, Instant},
};
use winio::prelude::*;

const RPC_RUNTIME: &str = include_str!("rpc.js");
const POLL_INTERVAL_MS: u64 = 100;
const JS_CALL_POLL_MS: u64 = 50;
const JS_CALL_TIMEOUT_MS: u64 = 30000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RpcRequest {
    id: Option<u64>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RpcResponse {
    id: u64,
    ok: bool,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    error: String,
}

/// RPC error code returned when the underlying WebView is no longer usable.
/// This typically happens when the window has been closed and further script
/// execution should be abandoned gracefully.
pub const WEBVIEW_INVALID_STATE: u32 = 0x8007139F; // ERROR_INVALID_STATE

/// A tiny request/response bridge over `WebView::run_javascript` polling,
/// supporting both JS -> Rust calls and Rust -> JS calls.
pub struct WebViewRpc {
    webview: Child<WebView>,
    handlers: HashMap<String, Box<dyn Fn(Value) -> HandlerFuture + Send + Sync>>,
    next_js_id: u64,
}

type HandlerFuture = Pin<Box<dyn Future<Output = Result<Value>>>>;

impl WebViewRpc {
    /// Inject the JS RPC runtime into the webview.
    pub async fn inject_runtime(webview: &mut Child<WebView>) -> Result<()> {
        webview
            .run_javascript(RPC_RUNTIME)
            .await
            .context("failed to inject RPC runtime")?;
        Ok(())
    }

    pub fn new(webview: Child<WebView>) -> Self {
        Self {
            webview,
            handlers: HashMap::new(),
            next_js_id: 1,
        }
    }

    /// Register a handler for a JS -> Rust RPC method. The handler may be async.
    pub fn register<F, Fut>(&mut self, method: &str, handler: F)
    where
        F: Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value>> + 'static,
    {
        self.handlers
            .insert(method.to_string(), Box::new(move |v| Box::pin(handler(v))));
    }

    /// Call a JS-side RPC handler. This polls the JS outbox directly and is
    /// safe to call from a component `update` handler even when the regular
    /// `serve_once` poll loop is not running.
    pub async fn call_js(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_js_id;
        self.next_js_id += 1;

        let script = format!(
            "window.bwbioRpc._postInbox({}, {}, {})",
            id,
            serde_json::to_string(method)?,
            serde_json::to_string(&params)?
        );
        self.webview.run_javascript(&script).await?;

        let deadline = Instant::now() + Duration::from_millis(JS_CALL_TIMEOUT_MS);
        loop {
            if Instant::now() > deadline {
                return Err(anyhow::anyhow!(
                    "RPC call to JS method '{method}' timed out"
                ));
            }
            let requests = self.collect_requests().await?;
            let mut found = None;
            let mut notifications = Vec::new();
            for req in requests {
                if req.method == "__rpc_response" {
                    let resp: RpcResponse = serde_json::from_value(req.params)
                        .context("failed to parse Rust -> JS RPC response")?;
                    if resp.id == id {
                        found = Some(if resp.ok {
                            Ok(resp.result)
                        } else {
                            Err(anyhow::anyhow!("{}", resp.error))
                        });
                    }
                } else {
                    self.handle_request(req, &mut notifications).await?;
                }
            }
            if let Some(result) = found {
                return result;
            }
            compio::time::sleep(Duration::from_millis(JS_CALL_POLL_MS)).await;
        }
    }

    /// Push a one-way notification from Rust to JS.
    pub async fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        let payload = serde_json::to_string(&params)?;
        let script = format!(
            "window.bwbioRpc._handleNotification({}, {})",
            serde_json::to_string(method)?,
            payload
        );
        run_javascript_graceful(&mut self.webview, &script).await
    }

    /// Poll once for JS requests and responses, dispatch them and send replies.
    ///
    /// Returns `Ok((handled, notifications))` where `handled` is true if any
    /// request was processed and `notifications` contains fire-and-forget JS ->
    /// Rust notifications that had no registered handler. The special
    /// `WEBVIEW_INVALID_STATE` error is translated into `(false, vec![])` so
    /// callers can stop polling without treating a closed window as fatal.
    pub async fn serve_once(&mut self) -> Result<(bool, Vec<(String, Value)>)> {
        let batch_json = match self
            .webview
            .run_javascript("window.bwbioRpc._collect()")
            .await
        {
            Ok(s) => s,
            Err(e) if is_invalid_state_error(&e) => return Ok((false, Vec::new())),
            Err(e) => return Err(e.into()),
        };
        if batch_json == "null" {
            return Ok((false, Vec::new()));
        }
        let requests: Vec<RpcRequest> =
            serde_json::from_str(&batch_json).with_context(|| {
                format!("failed to parse RPC request batch: {batch_json}")
            })?;

        if requests.is_empty() {
            return Ok((false, Vec::new()));
        }

        let mut handled = false;
        let mut notifications = Vec::new();
        for req in requests {
            if self.handle_request(req, &mut notifications).await? {
                handled = true;
            }
        }

        Ok((handled, notifications))
    }

    async fn collect_requests(&mut self) -> Result<Vec<RpcRequest>> {
        let batch_json = self
            .webview
            .run_javascript("window.bwbioRpc._collect()")
            .await?;
        if batch_json == "null" {
            return Ok(Vec::new());
        }
        serde_json::from_str(&batch_json)
            .with_context(|| format!("failed to parse RPC request batch: {batch_json}"))
    }

    /// Handle a single request. Returns `true` if the request was processed
    /// (including unknown method rejects). Fire-and-forget notifications without
    /// a registered handler are appended to `notifications` so callers can
    /// dispatch them.
    async fn handle_request(
        &mut self,
        req: RpcRequest,
        notifications: &mut Vec<(String, Value)>,
    ) -> Result<bool> {
        if req.method == "__rpc_response" {
            // Rust -> JS responses are handled directly by `call_js`.
            return Ok(false);
        }

        if let Some(id) = req.id {
            match self.handlers.get(&req.method) {
                Some(handler) => match handler(req.params).await {
                    Ok(result) => self.resolve(id, result).await?,
                    Err(e) => self.reject(id, &format!("{e}")).await?,
                },
                None => {
                    self.reject(id, &format!("unknown RPC method: {}", req.method))
                        .await?;
                }
            }
            Ok(true)
        } else if let Some(handler) = self.handlers.get(&req.method) {
            // Fire-and-forget notification; errors are ignored on purpose.
            let _ = handler(req.params).await;
            Ok(true)
        } else {
            notifications.push((req.method, req.params));
            Ok(false)
        }
    }

    async fn resolve(&mut self, id: u64, result: Value) -> Result<()> {
        let script = format!(
            "window.bwbioRpc._resolve({}, {})",
            id,
            serde_json::to_string(&result)?
        );
        run_javascript_graceful(&mut self.webview, &script).await
    }

    async fn reject(&mut self, id: u64, error: &str) -> Result<()> {
        let script = format!(
            "window.bwbioRpc._reject({}, {})",
            id,
            serde_json::to_string(error)?
        );
        run_javascript_graceful(&mut self.webview, &script).await
    }
}

impl Deref for WebViewRpc {
    type Target = Child<WebView>;

    fn deref(&self) -> &Self::Target {
        &self.webview
    }
}

impl DerefMut for WebViewRpc {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.webview
    }
}

impl Failable for WebViewRpc {
    type Error = winio::Error;
}

impl Layoutable for WebViewRpc {
    fn loc(&self) -> Result<Point, Self::Error> {
        self.webview.loc()
    }

    fn set_loc(&mut self, p: Point) -> Result<(), Self::Error> {
        self.webview.set_loc(p)
    }

    fn size(&self) -> Result<Size, Self::Error> {
        self.webview.size()
    }

    fn set_size(&mut self, s: Size) -> Result<(), Self::Error> {
        self.webview.set_size(s)
    }
}

async fn run_javascript_graceful(webview: &mut Child<WebView>, script: &str) -> Result<()> {
    match webview.run_javascript(script).await {
        Ok(_) => Ok(()),
        Err(e) if is_invalid_state_error(&e) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn is_invalid_state_error(e: &winio::Error) -> bool {
    (e.code().0 as u32) == WEBVIEW_INVALID_STATE
}

/// Convenience: sleep for the standard RPC poll interval.
pub async fn poll_interval() {
    compio::time::sleep(Duration::from_millis(POLL_INTERVAL_MS)).await;
}
