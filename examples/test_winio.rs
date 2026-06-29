use winio::prelude::*;

#[derive(Debug)]
enum Message {
    Noop,
    Redraw,
    Close,
}

struct MainModel {
    window: Child<Window>,
}

impl Component for MainModel {
    type Error = anyhow::Error;
    type Event = ();
    type Init<'a> = ();
    type Message = Message;
    async fn init(
        _init: Self::Init<'_>,
        _sender: &ComponentSender<Self>,
    ) -> std::prelude::v1::Result<Self, Self::Error> {
        init! {
            window: Window = (()) => {
                text: "Widgets example",
                size: Size::new(800.0, 600.0),
                loc: {
                    let monitors = Monitor::all()?;
                    if let Some(monitor) = monitors.first() {
                        let region = monitor.client_scaled();
                        region.origin + region.size / 2.0 - window.size()? / 2.0
                    } else {
                        Point::zero()
                    }
                },
            }
        }
        window.set_backdrop(Backdrop::Mica)?;
        window.show()?;
        Ok(Self { window })
    }
    async fn start(&mut self, sender: &ComponentSender<Self>) -> ! {
        start! {
            sender, default: Message::Noop,
            self.window => {
                WindowEvent::Close => Message::Close,
                WindowEvent::Resize | WindowEvent::ThemeChanged => Message::Redraw,
            }
        }
    }
    async fn update(
        &mut self,
        message: Self::Message,
        sender: &ComponentSender<Self>,
    ) -> std::prelude::v1::Result<bool, Self::Error> {
        match message {
            Message::Noop => Ok(false),
            Message::Redraw => Ok(true),
            Message::Close => {
                sender.output(());
                Ok(false)
            }
        }
    }
}

fn main() -> anyhow::Result<()> {
    App::builder()
        .name("org.example")
        .build()?
        .block_on(MainModel::run_until_event(()))
}
