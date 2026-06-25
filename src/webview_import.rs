// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use crate::kmgr::KeyManager;
use crate::rpc::{WebViewRpc, poll_interval};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use winio::prelude::*;

const DEFAULT_VAULT_URL: &str = "https://vault.bitwarden.com";
const VAULT_WATCHER: &str = include_str!("import_vault.js");

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultReadyPayload {
    #[serde(rename = "userId")]
    user_id: String,
    #[serde(rename = "userKey")]
    user_key: String,
}

#[derive(Debug, Clone)]
pub enum ImportOutcome {
    Imported,
    Cancelled,
}

/// Open a winio WebView on the Bitwarden web vault. The window contains only
/// the webview; once the user logs in and the master key becomes available, the
/// vault watcher script notifies Rust, which imports the key and closes.
pub fn run_webview_import(kmgr: &KeyManager, vault_url: Option<String>) -> Result<ImportOutcome> {
    let url = vault_url.unwrap_or_else(|| DEFAULT_VAULT_URL.to_string());
    App::builder()
        .name("rs.aalivexy.bwbio.import")
        .build()?
        .block_on(ImportModel::run_until_event((kmgr.clone(), url)))
        .map_err(|e| anyhow::anyhow!("{e}"))
}

struct ImportModel {
    window: Child<Window>,
    rpc: WebViewRpc,
    kmgr: KeyManager,
    closed: bool,
}

#[derive(Debug)]
enum ImportMessage {
    Noop,
    Close,
    Navigated,
    Poll,
    VaultReady(VaultReadyPayload),
}

impl Component for ImportModel {
    type Error = anyhow::Error;
    type Event = ImportOutcome;
    type Init<'a> = (KeyManager, String);
    type Message = ImportMessage;

    async fn init(init: Self::Init<'_>, _sender: &ComponentSender<Self>) -> Result<Self> {
        let (kmgr, url) = init;
        init! {
            window: Window = (()) => {
                text: "bwbio import",
                size: Size::new(900.0, 700.0),
            },
            webview: WebView = (&window) => {
                source: url,
            },
        }
        window.show()?;
        let rpc = WebViewRpc::new(webview);
        Ok(Self {
            window,
            rpc,
            kmgr,
            closed: false,
        })
    }

    async fn start(&mut self, sender: &ComponentSender<Self>) -> ! {
        start! {
            sender, default: ImportMessage::Noop,
            self.window => {
                WindowEvent::Close => ImportMessage::Close,
            },
            self.rpc => {
                WebViewEvent::Navigated => ImportMessage::Navigated,
            }
        }
    }

    async fn update_children(&mut self) -> Result<bool> {
        update_children!(self.window, self.rpc)
    }

    async fn update(
        &mut self,
        message: Self::Message,
        sender: &ComponentSender<Self>,
    ) -> Result<bool> {
        match message {
            ImportMessage::Noop => Ok(false),
            ImportMessage::Close => {
                self.closed = true;
                sender.output(ImportOutcome::Cancelled);
                Ok(false)
            }
            ImportMessage::Navigated => {
                // Re-inject on every navigation because the vault may redirect
                // to a different origin after login, clearing injected scripts.
                eprintln!("[bwbio import] Navigated, injecting RPC runtime + watcher");
                WebViewRpc::inject_runtime(&mut self.rpc).await?;
                self.rpc
                    .run_javascript(VAULT_WATCHER)
                    .await
                    .context("failed to inject vault watcher")?;
                eprintln!("[bwbio import] watcher injected");
                sender.post(ImportMessage::Poll);
                Ok(false)
            }
            ImportMessage::Poll => {
                if !self.closed {
                    match self.rpc.serve_once().await {
                        Ok((_, notifications)) => {
                            for (method, params) in notifications {
                                if method == "vault_ready" {
                                    eprintln!("[bwbio import] vault_ready notification received");
                                    match serde_json::from_value::<VaultReadyPayload>(params) {
                                        Ok(payload) => {
                                            sender.post(ImportMessage::VaultReady(payload));
                                        }
                                        Err(e) => eprintln!("[bwbio import] Invalid vault_ready payload: {e}"),
                                    }
                                } else {
                                    eprintln!("[bwbio import] unhandled notification: {method}");
                                }
                            }
                        }
                        Err(e) => eprintln!("Import RPC error: {e}"),
                    }
                    poll_interval().await;
                    sender.post(ImportMessage::Poll);
                }
                Ok(false)
            }
            ImportMessage::VaultReady(key) => {
                if !self.closed {
                    eprintln!("[bwbio import] importing key for {}", key.user_id);
                    match self.import_key(&key).await {
                        Ok(()) => {
                            eprintln!("[bwbio import] import succeeded");
                            sender.output(ImportOutcome::Imported);
                        }
                        Err(e) => {
                            eprintln!("[bwbio import] import failed: {e}");
                            MessageBox::new()
                                .title("bwbio")
                                .message(format!("Import failed: {e}"))
                                .buttons(MessageBoxButton::Ok)
                                .show(&self.window)
                                .await?;
                        }
                    }
                }
                Ok(false)
            }
        }
    }

    fn render(&mut self, _sender: &ComponentSender<Self>) -> Result<()> {
        let csize = self.window.client_size()?;
        let mut root = layout! {
            StackPanel::new(Orient::Vertical),
            self.rpc => { grow: true },
        };
        root.set_size(csize)?;
        Ok(())
    }

    fn render_children(&mut self) -> Result<()> {
        Ok(self.window.render()?)
    }
}

impl ImportModel {
    async fn import_key(&mut self, key: &VaultReadyPayload) -> Result<()> {
        self.kmgr
            .import_key(&key.user_id, &key.user_key)
            .await
            .context("failed to store imported key")?;
        Ok(())
    }
}
