use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use winio::prelude::*;

const VAULT_WATCHER: &str = include_str!("import_vault.js");
const POLL_INTERVAL_MS: u64 = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPayload {
    #[serde(rename = "userId")]
    pub user_id: String,
    #[serde(rename = "userKey")]
    pub user_key: String,
}

#[derive(Debug)]
pub enum ImportOutcome {
    Success { user_id: String, user_key: String },
    Cancelled,
}

pub async fn run_import(url: &str) -> Result<ImportOutcome> {
    ImportModel::run_until_event(url.to_string()).await
}

struct ImportModel {
    window: Child<Window>,
    webview: Option<Child<WebView>>,
    injected: bool,
    done: bool,
}

#[derive(Debug)]
enum ImportMessage {
    Noop,
    Redraw,
    Close,
    Navigated,
    Poll,
}

impl Component for ImportModel {
    type Error = anyhow::Error;
    type Event = ImportOutcome;
    type Init<'a> = String;
    type Message = ImportMessage;

    async fn init(url: Self::Init<'_>, _sender: &ComponentSender<Self>) -> Result<Self> {
        let monitors = Monitor::all()?;
        let window_size = Size::new(900.0, 700.0);

        init! {
            window: Window = (()) => {
                text: "Import from Bitwarden Vault",
                size: window_size,
                loc: {
                    if let Some(monitor) = monitors.first() {
                        let region = monitor.client_scaled();
                        region.origin + region.size / 2.0 - window_size / 2.0
                    } else {
                        Point::zero()
                    }
                },
            },
        }

        window.set_backdrop(Backdrop::Mica)?;

        let container = window.as_container();
        let webview = match Child::<WebView>::init(container).await {
            Ok(mut wv) => {
                let _ = wv.set_source(&url);
                Some(wv)
            }
            Err(e) => {
                eprintln!("[bwbio import] WebView init failed: {e}");
                None
            }
        };

        window.show()?;

        Ok(Self {
            window,
            webview,
            injected: false,
            done: false,
        })
    }

    async fn start(&mut self, sender: &ComponentSender<Self>) -> ! {
        if let Some(wv) = &mut self.webview {
            start! {
                sender, default: ImportMessage::Noop,
                self.window => {
                    WindowEvent::Close => ImportMessage::Close,
                    WindowEvent::Resize | WindowEvent::ThemeChanged => ImportMessage::Redraw,
                },
                wv => {
                    WebViewEvent::Navigated => ImportMessage::Navigated,
                },
            }
        } else {
            start! {
                sender, default: ImportMessage::Noop,
                self.window => {
                    WindowEvent::Close => ImportMessage::Close,
                    WindowEvent::Resize | WindowEvent::ThemeChanged => ImportMessage::Redraw,
                },
            }
        }
    }

    async fn update_children(&mut self) -> Result<bool> {
        if let Some(wv) = &mut self.webview {
            update_children!(self.window, wv)
        } else {
            update_children!(self.window)
        }
    }

    async fn update(
        &mut self,
        message: Self::Message,
        sender: &ComponentSender<Self>,
    ) -> Result<bool> {
        match message {
            ImportMessage::Noop => Ok(false),
            ImportMessage::Redraw => Ok(true),
            ImportMessage::Close => {
                self.done = true;
                self.window.set_visible(false)?;
                sender.output(ImportOutcome::Cancelled);
                Ok(false)
            }
            ImportMessage::Navigated => {
                let wv = match &mut self.webview {
                    Some(wv) => wv,
                    None => return Ok(false),
                };
                if !self.injected {
                    self.injected = true;
                    wv.run_javascript(VAULT_WATCHER)
                        .await
                        .context("failed to inject vault watcher")?;
                }
                sender.post(ImportMessage::Poll);
                Ok(false)
            }
            ImportMessage::Poll => {
                if self.done {
                    return Ok(false);
                }
                let wv = match &mut self.webview {
                    Some(wv) => wv,
                    None => return Ok(false),
                };
                let result = wv
                    .run_javascript("window._bwbioImportResult || 'null'")
                    .await?;
                if result != "null" {
                    let payload: VaultPayload = serde_json::from_str(&result)
                        .context("failed to parse vault result")?;
                    self.done = true;
                    eprintln!("[bwbio import] vault key received for {}", payload.user_id);
                    self.window.set_visible(false)?;
                    sender.output(ImportOutcome::Success {
                        user_id: payload.user_id,
                        user_key: payload.user_key,
                    });
                } else {
                    compio::time::sleep(Duration::from_millis(POLL_INTERVAL_MS)).await;
                    sender.post(ImportMessage::Poll);
                }
                Ok(false)
            }
        }
    }

    fn render(&mut self, _sender: &ComponentSender<Self>) -> Result<()> {
        let csize = self.window.client_size()?;
        if let Some(wv) = &mut self.webview {
            let mut root = StackPanel::new(Orient::Vertical);
            let _ = root.push(wv).grow(true).finish();
            root.set_size(csize)?;
        }
        Ok(())
    }

    fn render_children(&mut self) -> Result<()> {
        Ok(self.window.render()?)
    }
}
