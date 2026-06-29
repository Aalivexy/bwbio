use anyhow::Result;
use winio::prelude::*;

/// Run the add-key modal. Returns `Some((user_id, user_key))` on success,
/// `None` if cancelled.
pub async fn run_add_key() -> Result<Option<(String, String)>> {
    AddKeyModel::run_until_event(()).await
}

struct AddKeyModel {
    window: Child<Window>,
    user_id_edit: Child<Edit>,
    user_key_edit: Child<Edit>,
    add_btn: Child<Button>,
    cancel_btn: Child<Button>,
    status: Child<Label>,
    done: bool,
}

#[derive(Debug)]
enum AddKeyMessage {
    Noop,
    Redraw,
    Close,
    Add,
    Cancel,
}

impl Component for AddKeyModel {
    type Error = anyhow::Error;
    type Event = Option<(String, String)>;
    type Init<'a> = ();
    type Message = AddKeyMessage;

    async fn init(_init: Self::Init<'_>, _sender: &ComponentSender<Self>) -> Result<Self> {
        let monitors = Monitor::all()?;
        let window_size = Size::new(400.0, 240.0);

        init! {
            window: Window = (()) => {
                text: "Add Key",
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
            user_id_edit: Edit = (&window) => {
                tooltip: "User ID (email)",
            },
            user_key_edit: Edit = (&window) => {
                tooltip: "User Key (base64)",
            },
            add_btn: Button = (&window) => {
                text: "Add",
            },
            cancel_btn: Button = (&window) => {
                text: "Cancel",
            },
            status: Label = (&window) => {
                text: "Enter User ID and Key",
            },
        }

        window.set_backdrop(Backdrop::Mica)?;
        window.show()?;

        Ok(Self {
            window,
            user_id_edit,
            user_key_edit,
            add_btn,
            cancel_btn,
            status,
            done: false,
        })
    }

    async fn start(&mut self, sender: &ComponentSender<Self>) -> ! {
        start! {
            sender, default: AddKeyMessage::Noop,
            self.window => {
                WindowEvent::Close => AddKeyMessage::Close,
                WindowEvent::Resize | WindowEvent::ThemeChanged => AddKeyMessage::Redraw,
            },
            self.add_btn => {
                ButtonEvent::Click => AddKeyMessage::Add,
            },
            self.cancel_btn => {
                ButtonEvent::Click => AddKeyMessage::Cancel,
            },
        }
    }

    async fn update_children(&mut self) -> Result<bool> {
        update_children!(
            self.window,
            self.user_id_edit,
            self.user_key_edit,
            self.add_btn,
            self.cancel_btn,
            self.status
        )
    }

    async fn update(
        &mut self,
        message: Self::Message,
        sender: &ComponentSender<Self>,
    ) -> Result<bool> {
        match message {
            AddKeyMessage::Noop => Ok(false),
            AddKeyMessage::Redraw => Ok(true),
            AddKeyMessage::Close | AddKeyMessage::Cancel => {
                self.done = true;
                self.window.set_visible(false)?;
                sender.output(None);
                Ok(false)
            }
            AddKeyMessage::Add => {
                let user_id = self.user_id_edit.text()?.trim().to_string();
                let user_key = self.user_key_edit.text()?.trim().to_string();
                if user_id.is_empty() || user_key.is_empty() {
                    self.status.set_text("Both fields are required")?;
                    return Ok(true);
                }
                self.done = true;
                self.window.set_visible(false)?;
                sender.output(Some((user_id, user_key)));
                Ok(false)
            }
        }
    }

    fn render(&mut self, _sender: &ComponentSender<Self>) -> Result<()> {
        let csize = self.window.client_size()?;
        {
            let mut btn_row = layout! {
                StackPanel::new(Orient::Horizontal),
                self.add_btn => { grow: true, margin: Margin::new_all_same(4.0) },
                self.cancel_btn => { grow: true, margin: Margin::new_all_same(4.0) },
            };
            let mut root = layout! {
                StackPanel::new(Orient::Vertical),
                self.user_id_edit => { margin: Margin::new_all_same(4.0) },
                self.user_key_edit => { margin: Margin::new_all_same(4.0) },
                btn_row => { margin: Margin::new_all_same(4.0) },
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
