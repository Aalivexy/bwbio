use crate::hello::{delete_credential, key_name};
use crate::kmgr::KeyManager;
use anyhow::Result;
use std::{env, path::PathBuf};
use windows::core::HSTRING;
use winio::prelude::*;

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

    let _ = App::builder()
        .name("rs.aalivexy.bwbio.manager")
        .build()?
        .block_on(ManagerModel::run_until_event((kmgr, key_name)))
        .map_err(|e| anyhow::anyhow!("{e}"));

    std::process::exit(0);
}

struct ManagerModel {
    window: Child<Window>,
    vault_btn: Child<Button>,
    manual_btn: Child<Button>,
    list: Child<ListBox>,
    selected_label: Child<Label>,
    delete_btn: Child<Button>,
    hello_btn: Child<Button>,
    status: Child<Label>,
    kmgr: KeyManager,
    key_name: HSTRING,
    keys: Vec<String>,
    selected: Option<usize>,
}

#[derive(Debug)]
enum Message {
    Noop,
    Redraw,
    Close,
    OpenVaultImport,
    OpenManualAdd,
    KeySelected,
    DeleteKey,
    DeleteHello,
}

impl Component for ManagerModel {
    type Error = anyhow::Error;
    type Event = ();
    type Init<'a> = (KeyManager, HSTRING);
    type Message = Message;

    async fn init(init: Self::Init<'_>, _sender: &ComponentSender<Self>) -> Result<Self> {
        let (kmgr, key_name) = init;

        let monitors = Monitor::all()?;
        let window_size = Size::new(520.0, 520.0);

        init! {
            window: Window = (()) => {
                text: "bwbio Manager",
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
            vault_btn: Button = (&window) => {
                text: "Import from Vault",
            },
            manual_btn: Button = (&window) => {
                text: "Manual Import",
            },
            list: ListBox = (&window) => {},
            selected_label: Label = (&window) => {
                text: "",
            },
            delete_btn: Button = (&window) => {
                text: "Delete Selected",
                enabled: false,
            },
            hello_btn: Button = (&window) => {
                text: "Delete Hello Credential",
            },
            status: Label = (&window) => {
                text: "Loading...",
            },
        }

        window.set_backdrop(Backdrop::Mica)?;
        window.show()?;

        let mut model = Self {
            window,
            vault_btn,
            manual_btn,
            list,
            selected_label,
            delete_btn,
            hello_btn,
            status,
            kmgr,
            key_name,
            keys: Vec::new(),
            selected: None,
        };
        model.refresh_list()?;
        Ok(model)
    }

    async fn start(&mut self, sender: &ComponentSender<Self>) -> ! {
        start! {
            sender, default: Message::Noop,
            self.window => {
                WindowEvent::Close => Message::Close,
                WindowEvent::Resize | WindowEvent::ThemeChanged => Message::Redraw,
            },
            self.vault_btn => {
                ButtonEvent::Click => Message::OpenVaultImport,
            },
            self.manual_btn => {
                ButtonEvent::Click => Message::OpenManualAdd,
            },
            self.list => {
                ListBoxEvent::Select => Message::KeySelected,
            },
            self.delete_btn => {
                ButtonEvent::Click => Message::DeleteKey,
            },
            self.hello_btn => {
                ButtonEvent::Click => Message::DeleteHello,
            },
        }
    }

    async fn update_children(&mut self) -> Result<bool> {
        update_children!(
            self.window,
            self.vault_btn,
            self.manual_btn,
            self.list,
            self.selected_label,
            self.delete_btn,
            self.hello_btn,
            self.status
        )
    }

    async fn update(
        &mut self,
        message: Self::Message,
        sender: &ComponentSender<Self>,
    ) -> Result<bool> {
        match message {
            Message::Noop => Ok(false),
            Message::Redraw => Ok(true),
            Message::Close => {
                sender.output(());
                Ok(false)
            }
            Message::OpenVaultImport => {
                let url = env::var("BW_VAULT_URL")
                    .unwrap_or_else(|_| "https://vault.bitwarden.com".to_string());
                self.window.set_visible(false)?;
                let outcome = crate::import_modal::run_import(&url).await;
                self.window.set_visible(true)?;
                match outcome {
                    Ok(crate::import_modal::ImportOutcome::Success { user_id, user_key }) => {
                        match self.kmgr.import_key(&user_id, &user_key).await {
                            Ok(()) => {
                                self.set_status(format!("Imported key for {user_id}"));
                                self.refresh_list()?;
                            }
                            Err(e) => {
                                self.set_status(format!("Import failed: {e}"));
                                MessageBox::new()
                                    .title("Import Error")
                                    .message(format!("Failed to import key: {e}"))
                                    .buttons(MessageBoxButton::Ok)
                                    .show(&self.window)
                                    .await?;
                            }
                        }
                    }
                    Ok(crate::import_modal::ImportOutcome::Cancelled) => {
                        self.set_status("Import cancelled");
                    }
                    Err(e) => {
                        self.set_status(format!("Import error: {e}"));
                        MessageBox::new()
                            .title("Error")
                            .message(format!("{e}"))
                            .buttons(MessageBoxButton::Ok)
                            .show(&self.window)
                            .await?;
                    }
                }
                Ok(true)
            }
            Message::OpenManualAdd => {
                self.window.set_visible(false)?;
                let outcome = crate::add_key_modal::run_add_key().await;
                self.window.set_visible(true)?;
                match outcome {
                    Ok(Some((user_id, user_key))) => {
                        match self.kmgr.import_key(&user_id, &user_key).await {
                            Ok(()) => {
                                self.set_status(format!("Imported key for {user_id}"));
                                self.refresh_list()?;
                            }
                            Err(e) => {
                                self.set_status(format!("Import failed: {e}"));
                                MessageBox::new()
                                    .title("Import Error")
                                    .message(format!("Failed to import key: {e}"))
                                    .buttons(MessageBoxButton::Ok)
                                    .show(&self.window)
                                    .await?;
                            }
                        }
                    }
                    Ok(None) => {
                        self.set_status("Add key cancelled");
                    }
                    Err(e) => {
                        self.set_status(format!("Error: {e}"));
                        MessageBox::new()
                            .title("Error")
                            .message(format!("{e}"))
                            .buttons(MessageBoxButton::Ok)
                            .show(&self.window)
                            .await?;
                    }
                }
                Ok(true)
            }
            Message::KeySelected => {
                let selected = self.selected_index()?;
                self.selected = selected;
                if let Some(i) = selected {
                    if let Ok(key) = self.list.get(i) {
                        self.selected_label.set_text(format!("Selected: {key}"))?;
                    }
                    self.delete_btn.set_enabled(true)?;
                } else {
                    self.selected_label.set_text("")?;
                    self.delete_btn.set_enabled(false)?;
                }
                Ok(true)
            }
            Message::DeleteKey => {
                let idx = match self.selected {
                    Some(i) => i,
                    None => return Ok(false),
                };
                let user_id = self.list.get(idx)?;
                if MessageBox::new()
                    .title("Delete Key")
                    .message(format!("Delete stored key for {user_id}?"))
                    .buttons(MessageBoxButton::Ok | MessageBoxButton::Cancel)
                    .show(&self.window)
                    .await?
                    != MessageBoxResponse::Ok
                {
                    return Ok(false);
                }
                if MessageBox::new()
                    .title("Confirm Delete")
                    .message("This action cannot be undone. Proceed?")
                    .buttons(MessageBoxButton::Yes | MessageBoxButton::No)
                    .show(&self.window)
                    .await?
                    != MessageBoxResponse::Yes
                {
                    return Ok(false);
                }
                self.kmgr.delete_key(&user_id)?;
                self.set_status(format!("Deleted key for {user_id}"));
                self.selected = None;
                self.delete_btn.set_enabled(false)?;
                self.selected_label.set_text("")?;
                self.refresh_list()?;
                Ok(true)
            }
            Message::DeleteHello => {
                if MessageBox::new()
                    .title("Delete Windows Hello Credential")
                    .message("Delete the Windows Hello credential used by bwbio?")
                    .buttons(MessageBoxButton::Ok | MessageBoxButton::Cancel)
                    .show(&self.window)
                    .await?
                    != MessageBoxResponse::Ok
                {
                    return Ok(false);
                }
                if MessageBox::new()
                    .title("Warning")
                    .message("Stored keys will become undecryptable. Continue?")
                    .buttons(MessageBoxButton::Ok | MessageBoxButton::Cancel)
                    .show(&self.window)
                    .await?
                    != MessageBoxResponse::Ok
                {
                    return Ok(false);
                }
                if MessageBox::new()
                    .title("Final Confirmation")
                    .message("Are you absolutely sure? This cannot be reversed.")
                    .buttons(MessageBoxButton::Yes | MessageBoxButton::No)
                    .show(&self.window)
                    .await?
                    != MessageBoxResponse::Yes
                {
                    return Ok(false);
                }
                let all_keys = self.kmgr.list_keys()?;
                for id in &all_keys {
                    self.kmgr.delete_key(id)?;
                }
                delete_credential(&self.key_name).await?;
                self.set_status("Windows Hello credential and all keys deleted");
                self.selected = None;
                self.delete_btn.set_enabled(false)?;
                self.selected_label.set_text("")?;
                self.refresh_list()?;
                Ok(true)
            }
        }
    }

    fn render(&mut self, _sender: &ComponentSender<Self>) -> Result<()> {
        let csize = self.window.client_size()?;
        {
            let mut toolbar = layout! {
                StackPanel::new(Orient::Horizontal),
                self.vault_btn => { margin: Margin::new_all_same(4.0) },
                self.manual_btn => { margin: Margin::new_all_same(4.0) },
            };
            let mut action_row = layout! {
                StackPanel::new(Orient::Horizontal),
                self.selected_label => { grow: true, margin: Margin::new_all_same(4.0) },
                self.delete_btn => { margin: Margin::new_all_same(4.0) },
            };
            let mut root = layout! {
                StackPanel::new(Orient::Vertical),
                toolbar => { margin: Margin::new_all_same(4.0) },
                self.list => { grow: true, margin: Margin::new(4.0, 0.0, 4.0, 4.0) },
                action_row => { margin: Margin::new(4.0, 0.0, 4.0, 4.0) },
                self.hello_btn => { margin: Margin::new_all_same(4.0) },
                self.status => { margin: Margin::new_all_same(4.0) },
            };
            root.set_size(csize)?;
        }
        Ok(())
    }

    fn render_children(&mut self) -> Result<()> {
        Ok(self.window.render()?)
    }
}

impl ManagerModel {
    fn selected_index(&self) -> Result<Option<usize>> {
        let len = self.list.len()?;
        for i in 0..len {
            if self.list.is_selected(i)? {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }

    fn refresh_list(&mut self) -> Result<()> {
        self.keys = self.kmgr.list_keys()?;
        self.list.set_items(self.keys.clone())?;
        let len = self.keys.len();
        self.set_status(format!(
            "Ready — {len} key{}",
            if len == 1 { "" } else { "s" }
        ));
        if self.keys.is_empty() {
            self.selected = None;
            self.delete_btn.set_enabled(false)?;
            self.selected_label.set_text("")?;
        }
        Ok(())
    }

    fn set_status(&mut self, s: impl AsRef<str>) {
        let _ = self.status.set_text(s.as_ref());
    }
}
