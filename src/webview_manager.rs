// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use crate::hello::{delete_credential, key_name};
use crate::kmgr::KeyManager;
use crate::rpc::{WebViewRpc, poll_interval};
use anyhow::{Context, Result};
use serde_json::Value;
use std::{env, path::PathBuf, process::Stdio};
use windows::core::HSTRING;
use winio::prelude::*;

const MANAGER_HTML: &str = include_str!("manager.html");

/// Open the web-based bwbio manager.
pub fn run_manager() -> Result<()> {
    let key_name = key_name();
    let key_dir = env::var("BW_KEY_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            env::current_exe()
                .expect("Failed to get current exe path")
                .parent()
                .expect("Failed to get parent dir")
                .to_path_buf()
                .join("keys")
        });
    let kmgr = KeyManager::new(key_name.clone(), key_dir);

    App::builder()
        .name("rs.aalivexy.bwbio.manager")
        .build()?
        .block_on(ManagerModel::run_until_event((kmgr, key_name)))
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("{e}"))
}

struct ManagerModel {
    window: Child<Window>,
    rpc: WebViewRpc,
    kmgr: KeyManager,
    key_name: HSTRING,
    closed: bool,
    runtime_injected: bool,
}

#[derive(Debug)]
enum ManagerMessage {
    Noop,
    Close,
    Navigated,
    Poll,
}

impl Component for ManagerModel {
    type Error = anyhow::Error;
    type Event = ();
    type Init<'a> = (KeyManager, HSTRING);
    type Message = ManagerMessage;

    async fn init(init: Self::Init<'_>, _sender: &ComponentSender<Self>) -> Result<Self> {
        let (kmgr, key_name) = init;
        init! {
            window: Window = (()) => {
                text: "bwbio manager",
                size: Size::new(900.0, 700.0),
            },
            webview: WebView = (&window),
        }
        webview.set_html(MANAGER_HTML)?;
        window.show()?;
        let rpc = WebViewRpc::new(webview);
        Ok(Self {
            window,
            rpc,
            kmgr,
            key_name,
            closed: false,
            runtime_injected: false,
        })
    }

    async fn start(&mut self, sender: &ComponentSender<Self>) -> ! {
        start! {
            sender, default: ManagerMessage::Noop,
            self.window => {
                WindowEvent::Close => ManagerMessage::Close,
            },
            self.rpc => {
                WebViewEvent::Navigated => ManagerMessage::Navigated,
            },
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
            ManagerMessage::Noop => Ok(false),
            ManagerMessage::Close => {
                self.closed = true;
                sender.output(());
                Ok(false)
            }
            ManagerMessage::Navigated => {
                if !self.runtime_injected {
                    WebViewRpc::inject_runtime(&mut self.rpc).await?;
                    setup_handlers(&mut self.rpc, self.kmgr.clone(), self.key_name.clone());
                    self.rpc.notify("ready", Value::Null).await.ok();
                    self.runtime_injected = true;
                    sender.post(ManagerMessage::Poll);
                }
                Ok(false)
            }
            ManagerMessage::Poll => {
                if !self.closed && self.runtime_injected {
                    match self.rpc.serve_once().await {
                        Ok((_, notifications)) => {
                            for (method, _params) in notifications {
                                eprintln!("Manager unhandled notification: {method}");
                            }
                        }
                        Err(e) => eprintln!("Manager RPC error: {e}"),
                    }
                    poll_interval().await;
                    sender.post(ManagerMessage::Poll);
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

fn setup_handlers(rpc: &mut WebViewRpc, kmgr: KeyManager, key_name: HSTRING) {
    let kmgr_list = kmgr.clone();
    rpc.register("list", move |_params: Value| {
        let kmgr = kmgr_list.clone();
        async move {
            let keys = kmgr.list_keys()?;
            Ok(Value::Array(keys.into_iter().map(Value::String).collect()))
        }
    });

    let kmgr_check = kmgr.clone();
    rpc.register("check", move |params: Value| {
        let kmgr = kmgr_check.clone();
        async move {
            let user_id = params
                .get("userId")
                .and_then(Value::as_str)
                .context("missing userId")?;
            Ok(Value::Bool(kmgr.check_key_exists(user_id)?))
        }
    });

    let kmgr_export = kmgr.clone();
    rpc.register("export", move |params: Value| {
        let kmgr = kmgr_export.clone();
        async move {
            let user_id = params
                .get("userId")
                .and_then(Value::as_str)
                .context("missing userId")?;
            Ok(Value::String(kmgr.export_key(user_id).await?))
        }
    });

    let kmgr_delete = kmgr.clone();
    rpc.register("delete", move |params: Value| {
        let kmgr = kmgr_delete.clone();
        async move {
            let user_id = params
                .get("userId")
                .and_then(Value::as_str)
                .context("missing userId")?;
            kmgr.delete_key(user_id)?;
            Ok(Value::Null)
        }
    });

    let kmgr_import = kmgr.clone();
    rpc.register("import", move |params: Value| {
        let kmgr = kmgr_import.clone();
        async move {
            let user_id = params
                .get("userId")
                .and_then(Value::as_str)
                .context("missing userId")?;
            let user_key = params
                .get("userKey")
                .and_then(Value::as_str)
                .context("missing userKey")?;
            kmgr.import_key(user_id, user_key).await?;
            Ok(Value::Null)
        }
    });

    rpc.register("hello_delete", move |_params: Value| {
        let key_name = key_name.clone();
        async move {
            delete_credential(&key_name).await?;
            Ok(Value::Null)
        }
    });

    rpc.register("launch_vault_importer", move |params: Value| {
        async move {
            let vault_url = params.get("vaultUrl").and_then(Value::as_str);
            launch_vault_importer(vault_url)?;
            Ok(Value::Null)
        }
    });
}

fn launch_vault_importer(vault_url: Option<&str>) -> Result<()> {
    use std::os::windows::process::CommandExt;

    let mut cmd = std::process::Command::new(env::current_exe()?);
    cmd.arg("webview-import");
    if let Some(url) = vault_url {
        cmd.arg(url);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // DETACHED_PROCESS so the importer keeps running even if the manager
        // window is closed before it finishes initialising.
        .creation_flags(0x00000008);

    cmd.spawn()
        .context("failed to spawn vault importer process")?;
    Ok(())
}
