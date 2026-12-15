//! Bildirim alanı (sistem tepsisi) simgesi ve arka plan sunucusu.

use crate::{config::{self, Config}, icon, server, ui};
use std::{fs::File, sync::Arc};
use tao::{
    event::{Event, StartCause},
    event_loop::{ControlFlow, EventLoopBuilder},
};
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent,
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
};

enum Msg {
    Settings,
    Menu(String),
    /// `None`: çalışıyor, `Some`: sunucu hatası
    Status(Option<String>),
}

fn tray_icon(error: bool) -> Icon {
    Icon::from_rgba(icon::rgba(32, error), 32, 32).expect("simge")
}

pub fn main(_guard: File) {
    let first_run = !config::path().exists();
    let cfg = Config::load();
    if first_run {
        let _ = cfg.save();
    }
    let lang = cfg.language;

    #[allow(unused_mut)]
    let mut events = EventLoopBuilder::<Msg>::with_user_event().build();
    #[cfg(target_os = "macos")]
    {
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        events.set_activation_policy(ActivationPolicy::Accessory);
    }

    let proxy = events.create_proxy();
    TrayIconEvent::set_event_handler(Some(move |e| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = e
        {
            let _ = proxy.send_event(Msg::Settings);
        }
    }));
    let proxy = events.create_proxy();
    MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| {
        let _ = proxy.send_event(Msg::Menu(e.id.0));
    })));

    let proxy = events.create_proxy();
    let app = server::App::new(cfg);
    std::thread::spawn(move || {
        // Yalnızca localhost TLS'i için; aws-lc, C derleyicisi/NASM gerektirirdi.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let rt = tokio::runtime::Runtime::new().expect("tokio");
        rt.block_on(server::run(app, move |s| {
            let _ = proxy.send_event(Msg::Status(s));
        }));
    });

    let status = MenuItem::new(lang.t("Başlatılıyor…", "Starting…"), false, None);
    let mut tray = None;
    events.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::NewEvents(StartCause::Init) => {
                let item = |id: &str, tr, en| MenuItem::with_id(id, lang.t(tr, en), true, None);
                let menu = Menu::new();
                let _ = menu.append_items(&[
                    &status,
                    &PredefinedMenuItem::separator(),
                    &item("settings", "Ayarlar…", "Settings…"),
                    &item("test", "Sınama sayfası", "Test page"),
                    &PredefinedMenuItem::separator(),
                    &item("quit", "Çıkış", "Quit"),
                ]);
                tray = TrayIconBuilder::new()
                    .with_tooltip(config::APP)
                    .with_icon(tray_icon(false))
                    .with_menu(Box::new(menu))
                    .with_menu_on_left_click(false)
                    .build()
                    .map_err(|e| eprintln!("tepsi simgesi: {e}"))
                    .ok();
                // Tepsi yoksa (ör. eklentisiz GNOME) ayarlar tek erişim yoludur.
                if first_run || tray.is_none() {
                    ui::settings::open();
                }
            }
            Event::UserEvent(Msg::Settings) => ui::settings::open(),
            Event::UserEvent(Msg::Menu(id)) => match id.as_str() {
                "settings" => ui::settings::open(),
                "test" => {
                    let port = Config::load().http_port;
                    let _ = open::that_detached(format!("http://127.0.0.1:{port}/"));
                }
                "quit" => {
                    tray.take();
                    *flow = ControlFlow::Exit;
                }
                _ => {}
            },
            Event::UserEvent(Msg::Status(s)) => {
                let text = match &s {
                    None => lang.t("Çalışıyor", "Running").to_owned(),
                    Some(e) => format!("{}: {e}", lang.t("Hata", "Error")),
                };
                status.set_text(&text);
                if let Some(t) = &tray {
                    let _ = t.set_icon(Some(tray_icon(s.is_some())));
                    let _ = t.set_tooltip(Some(format!("{} – {text}", config::APP)));
                }
            }
            _ => {}
        }
    });
}
