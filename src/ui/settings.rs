//! Ayarlar penceresi. Değişiklikler anında kaydedilir; ajan dosyayı izleyip uygular.

use super::*;
use crate::{
    ble,
    catalog::{self, CATALOG},
    config::{self, APP, Audit, Config},
    tls, token,
};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

/// Ayarları ayrı süreçte açar; zaten açıksa o pencere öne gelir.
pub fn open() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe).arg("settings").spawn();
    }
}

fn show_request() -> PathBuf {
    config::dir().join("settings.show")
}

fn show_stamp() -> Option<SystemTime> {
    std::fs::metadata(show_request()).and_then(|m| m.modified()).ok()
}

pub fn main() {
    let Some(_guard) = config::lock("settings") else {
        let _ = std::fs::write(show_request(), config::now());
        return;
    };
    let cfg = Config::load();
    let theme = cfg.theme;
    let title = format!("{APP} – {}", cfg.language.t("Ayarlar", "Settings"));
    let opts = eframe::NativeOptions {
        viewport: viewport(&title, [860.0, 600.0]).with_min_inner_size([680.0, 440.0]),
        centered: true,
        ..Default::default()
    };
    let res = eframe::run_native(
        APP,
        opts,
        Box::new(move |cc| {
            style(&cc.egui_ctx, theme);
            Ok(Box::new(Settings::new(cfg, cc.egui_ctx.clone())))
        }),
    );
    if let Err(e) = res {
        rfd::MessageDialog::new().set_title(APP).set_description(e.to_string()).show();
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Status,
    Tokens,
    Bluetooth,
    Drivers,
    Sites,
    General,
    Log,
}

/// Arka plan taramasının son sonucu.
#[derive(Default)]
struct Hardware {
    readers: Vec<token::Reader>,
    reader_error: Option<String>,
    usb: Vec<token::UsbDevice>,
    modules: Vec<token::ModuleStatus>,
    tokens: Vec<token::TokenStatus>,
}

/// Arka planda çalışan bir görevin sonucu.
struct Task<T>(Arc<Mutex<(bool, Option<T>)>>);

impl<T: Send + 'static> Task<T> {
    fn new() -> Self {
        Self(Arc::new(Mutex::new((false, None))))
    }
    fn running(&self) -> bool {
        self.0.lock().unwrap().0
    }
    fn take(&self) -> Option<T> {
        self.0.lock().unwrap().1.take()
    }
    fn start(&self, ctx: &egui::Context, f: impl FnOnce() -> T + Send + 'static) {
        let mut s = self.0.lock().unwrap();
        if s.0 {
            return;
        }
        s.0 = true;
        let (slot, ctx) = (self.0.clone(), ctx.clone());
        std::thread::spawn(move || {
            let v = f();
            *slot.lock().unwrap() = (false, Some(v));
            ctx.request_repaint();
        });
    }
}

struct Settings {
    cfg: Config,
    stamp: Option<SystemTime>,
    shown: Option<SystemTime>,
    tab: Tab,
    hw: Hardware,
    hw_task: Task<Hardware>,
    ble: Option<Result<Vec<ble::Found>, String>>,
    ble_task: Task<Result<Vec<ble::Found>, String>>,
    online: Option<bool>,
    online_task: Task<bool>,
    checked: Option<Instant>,
    /// Düzenlenmekte olan port metinleri
    ports: [String; 2],
    new_site: String,
    autostart: Option<bool>,
    audit: Vec<Audit>,
    message: Option<(bool, String)>,
}

impl Settings {
    fn new(cfg: Config, ctx: egui::Context) -> Self {
        let s = Self {
            stamp: config::mtime(),
            shown: show_stamp(),
            tab: Tab::Status,
            hw: Hardware::default(),
            hw_task: Task::new(),
            ble: None,
            ble_task: Task::new(),
            online: None,
            online_task: Task::new(),
            checked: None,
            ports: [cfg.http_port.to_string(), cfg.https_port.to_string()],
            new_site: String::new(),
            autostart: autolaunch().and_then(|a| a.is_enabled().map_err(|e| e.to_string())).ok(),
            audit: config::audit_read(),
            message: None,
            cfg,
        };
        s.rescan(&ctx);
        s
    }

    fn rescan(&self, ctx: &egui::Context) {
        let cfg = self.cfg.clone();
        self.hw_task.start(ctx, move || {
            let (readers, reader_error) = match token::readers() {
                Ok(r) => (r, None),
                Err(e) => (vec![], Some(e)),
            };
            let scan = token::scan(&cfg);
            Hardware {
                readers,
                reader_error,
                usb: token::usb_devices(&catalog::installed(&cfg)),
                modules: scan.modules,
                tokens: scan.tokens,
            }
        });
    }

    /// Diskteki son hal üzerine değişikliği uygular (ajan da site ekleyebilir).
    fn edit(&mut self, f: impl FnOnce(&mut Config)) {
        let mut c = Config::load();
        f(&mut c);
        match c.save() {
            Ok(()) => {
                self.cfg = c;
                self.stamp = config::mtime();
            }
            Err(e) => self.message = Some((false, e.to_string())),
        }
    }

    fn background(&mut self, ctx: &egui::Context) {
        if let Some(h) = self.hw_task.take() {
            self.hw = h;
        }
        if let Some(b) = self.ble_task.take() {
            self.ble = Some(b);
        }
        if let Some(o) = self.online_task.take() {
            self.online = Some(o);
        }
        if self.checked.is_none_or(|t| t.elapsed() > Duration::from_secs(2)) {
            self.checked = Some(Instant::now());
            let port = self.cfg.http_port;
            self.online_task.start(ctx, move || agent_online(port));
            if config::mtime() != self.stamp {
                self.stamp = config::mtime();
                self.cfg = Config::load();
            }
            let s = show_stamp();
            if s != self.shown {
                self.shown = s;
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }
}

/// Porttaki hizmet gerçekten SignMate mi?
fn agent_online(port: u16) -> bool {
    let ask = || -> std::io::Result<String> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(1))?;
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        write!(s, "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")?;
        let mut out = String::new();
        s.take(4096).read_to_string(&mut out)?;
        Ok(out)
    };
    ask().is_ok_and(|r| r.contains("\"name\":\"SignMate\""))
}

fn autolaunch() -> Result<auto_launch::AutoLaunch, String> {
    // AppImage içindeki geçici bağlama yolu yerine paketin kendisi başlatılmalı.
    let exe = std::env::var_os("APPIMAGE")
        .map(PathBuf::from)
        .or_else(|| std::env::current_exe().ok())
        .ok_or("çalıştırılabilir dosya bulunamadı")?;
    let mut b = auto_launch::AutoLaunchBuilder::new();
    b.set_app_name(APP).set_app_path(&exe.to_string_lossy());
    #[cfg(windows)]
    b.set_windows_enable_mode(auto_launch::WindowsEnableMode::CurrentUser);
    b.build().map_err(|e| e.to_string())
}

impl eframe::App for Settings {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.background(&ctx);
        let l = self.cfg.language;

        egui::Panel::left("nav").resizable(false).exact_size(170.0).show(ui, |ui| {
            ui.add_space(10.0);
            ui.label(RichText::new(APP).size(22.0).strong().color(ACCENT));
            ui.small(concat!("v", env!("CARGO_PKG_VERSION")));
            ui.add_space(10.0);
            for (t, name) in [
                (Tab::Status, l.t("Durum", "Status")),
                (Tab::Tokens, l.t("Token'lar", "Tokens")),
                (Tab::Bluetooth, "Bluetooth"),
                (Tab::Drivers, l.t("Sürücüler", "Drivers")),
                (Tab::Sites, l.t("Siteler", "Sites")),
                (Tab::General, l.t("Genel", "General")),
                (Tab::Log, l.t("İmza günlüğü", "Signature log")),
            ] {
                let b = egui::Button::selectable(self.tab == t, name)
                    .min_size(egui::vec2(ui.available_width(), 32.0));
                if ui.add(b).clicked() {
                    self.tab = t;
                    self.message = None;
                    if t == Tab::Log {
                        self.audit = config::audit_read();
                    }
                }
            }
        });
        egui::CentralPanel::default().show(ui, |ui| {
            if let Some((ok, m)) = &self.message {
                ui.colored_label(if *ok { OK } else { BAD }, m);
            }
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| match self.tab {
                Tab::Status => self.status(ui),
                Tab::Tokens => self.tokens(ui),
                Tab::Bluetooth => self.bluetooth(ui),
                Tab::Drivers => self.drivers(ui),
                Tab::Sites => self.sites(ui),
                Tab::General => self.general(ui),
                Tab::Log => self.log(ui),
            });
        });
    }
}

impl Settings {
    fn refresh_button(&self, ui: &mut egui::Ui) {
        let l = self.cfg.language;
        ui.horizontal(|ui| {
            let busy = self.hw_task.running();
            if ui.add_enabled(!busy, egui::Button::new(l.t("Yeniden tara", "Rescan"))).clicked() {
                self.rescan(ui.ctx());
            }
            if busy {
                ui.spinner();
            }
        });
    }

    fn status(&mut self, ui: &mut egui::Ui) {
        let l = self.cfg.language;
        ui.heading(l.t("Durum", "Status"));
        card(ui, |ui| {
            let port = self.cfg.http_port;
            match self.online {
                Some(true) => dot(ui, OK, format!("{} 127.0.0.1:{port}", l.t("Ajan çalışıyor:", "Agent running:"))),
                Some(false) => dot(ui, BAD, format!("{} ({port})", l.t(
                    "Ajana ulaşılamıyor. SignMate'i başlatın; port başka programdaysa Genel sekmesinden değiştirin",
                    "Agent unreachable. Start SignMate; if another program uses the port, change it under General",
                ))),
                None => dot(ui, Color32::GRAY, l.t("Denetleniyor…", "Checking…")),
            }
            let n: usize = self.hw.tokens.iter().map(|t| t.certs.len()).sum();
            if self.hw_task.running() {
                dot(ui, Color32::GRAY, l.t("Token'lar taranıyor…", "Scanning tokens…"));
            } else if self.hw.tokens.is_empty() {
                dot(ui, WARN, l.t("Takılı token bulunamadı.", "No token found."));
            } else {
                dot(ui, OK, format!("{} token, {n} {}", self.hw.tokens.len(), l.t("sertifika", "certificate(s)")));
            }
            for u in self.hw.usb.iter().filter(|u| u.missing_driver.is_some()) {
                dot(ui, BAD, format!(
                    "{}: {} ({})", u.vendor,
                    l.t("cihaz takılı ama sürücüsü kurulu değil", "device is plugged in but its driver is missing"),
                    u.missing_driver.as_deref().unwrap_or_default(),
                ));
            }
        });
        self.refresh_button(ui);
        if ui.button(l.t("Sınama sayfasını tarayıcıda aç", "Open test page in browser")).clicked() {
            let _ = open::that_detached(format!("http://127.0.0.1:{}/", self.cfg.http_port));
        }
    }

    fn tokens(&mut self, ui: &mut egui::Ui) {
        let l = self.cfg.language;
        ui.heading(l.t("Token'lar", "Tokens"));
        self.refresh_button(ui);
        for t in &self.hw.tokens {
            card(ui, |ui| {
                let name = if t.label.is_empty() { &t.model } else { &t.label };
                ui.strong(name);
                ui.small(format!("{} · {} · {} {} · {} {}",
                    t.manufacturer, t.model, l.t("seri no", "serial"), t.serial, l.t("sürücü:", "driver:"), t.vendor));
                if t.pin_locked {
                    dot(ui, BAD, l.t("PIN kilitli", "PIN locked"));
                } else if t.pin_final {
                    dot(ui, BAD, l.t("PIN için son deneme hakkı", "Last PIN attempt"));
                } else if t.pin_low {
                    dot(ui, WARN, l.t("Yanlış PIN girilmiş", "Wrong PIN was entered"));
                }
                if t.certs.is_empty() {
                    ui.label(l.t("İmza sertifikası yok.", "No signing certificate."));
                }
                for c in &t.certs {
                    dot(ui, if c.expired { BAD } else { OK }, cert_label(c, l));
                }
            });
        }
        ui.add_space(6.0);
        ui.strong(l.t("Kart okuyucular (PC/SC)", "Card readers (PC/SC)"));
        if let Some(e) = &self.hw.reader_error {
            dot(ui, BAD, e);
        } else if self.hw.readers.is_empty() {
            ui.label(l.t("Okuyucu yok.", "No readers."));
        }
        for r in &self.hw.readers {
            match &r.atr {
                Some(a) => dot(ui, OK, format!("{}\nATR {a}", r.name)),
                None => dot(ui, Color32::GRAY, format!("{} – {}", r.name, l.t("kart yok", "no card"))),
            }
        }
        ui.add_space(6.0);
        ui.strong(l.t("Tanınan USB cihazlar", "Recognised USB devices"));
        if self.hw.usb.is_empty() {
            ui.label(l.t("Yok.", "None."));
        }
        for u in &self.hw.usb {
            let base = format!("{} {} ({})", u.vendor, u.product, u.id);
            match &u.missing_driver {
                Some(d) => dot(ui, BAD, format!("{base}\n{} {d}", l.t("Sürücü gerekli:", "Driver needed:"))),
                None => dot(ui, OK, base),
            }
        }
    }

    fn bluetooth(&mut self, ui: &mut egui::Ui) {
        let l = self.cfg.language;
        ui.heading("Bluetooth");
        ui.label(l.t(
            "Bluetooth token'ı ya da okuyucuyu önce işletim sisteminden eşleyin ve üreticisinin sürücüsünü kurun. Cihaz PC/SC okuyucusu olarak göründüğünde USB token gibi kullanılır.",
            "Pair the Bluetooth token or reader in your operating system first and install its vendor driver. Once it appears as a PC/SC reader it works just like a USB token.",
        ));
        ui.horizontal(|ui| {
            let busy = self.ble_task.running();
            if ui.add_enabled(!busy, primary(l.t("Cihaz ara (8 sn)", "Scan (8 s)"))).clicked() {
                self.ble_task.start(ui.ctx(), || ble::scan(8));
                self.rescan(ui.ctx());
            }
            if busy {
                ui.spinner();
            }
        });
        match &self.ble {
            None => {}
            Some(Err(e)) => dot(ui, BAD, e),
            Some(Ok(v)) if v.is_empty() => {
                ui.label(l.t("Adı görünen cihaz bulunamadı.", "No named devices found."));
            }
            Some(Ok(v)) => {
                for d in v {
                    let first = d.name.split([' ', '-', '_']).next().unwrap_or("").to_lowercase();
                    let bridged = self.hw.readers.iter().any(|r| r.name.to_lowercase().contains(&first));
                    let rssi = d.rssi.map(|r| format!(" · {r} dBm")).unwrap_or_default();
                    let conn = if d.connected { l.t(" · bağlı", " · connected") } else { "" };
                    let head = format!("{} · {}{rssi}{conn}", d.name, d.address);
                    match &d.known {
                        Some(k) if bridged => dot(ui, OK, format!("{head}\n{k} – {}", l.t("kullanıma hazır", "ready"))),
                        Some(k) => dot(ui, WARN, format!("{head}\n{k} – {}", l.t(
                            "PC/SC okuyucusu olarak görünmüyor: eşleyin ve üretici sürücüsünü kurun",
                            "not visible as a PC/SC reader: pair it and install the vendor driver",
                        ))),
                        None => dot(ui, Color32::GRAY, head),
                    }
                }
            }
        }
    }

    fn drivers(&mut self, ui: &mut egui::Ui) {
        let l = self.cfg.language;
        ui.heading(l.t("Sürücüler (PKCS#11)", "Drivers (PKCS#11)"));
        ui.horizontal(|ui| {
            if ui.button(l.t("Sürücü ekle…", "Add driver…")).clicked()
                && let Some(p) = rfd::FileDialog::new()
                    .add_filter("PKCS#11", &["dll", "so", "dylib"])
                    .pick_file()
            {
                self.edit(|c| {
                    if !c.custom_modules.contains(&p) {
                        c.custom_modules.push(p);
                    }
                });
                self.rescan(ui.ctx());
            }
            self.refresh_button(ui);
        });
        ui.small(l.t(
            "Sürücüler bilgisayarınızda kod çalıştırır; yalnızca üreticisinden aldığınız dosyaları ekleyin.",
            "Drivers run code on your computer; only add files you got from the vendor.",
        ));
        let list = catalog::installed(&self.cfg);
        if list.is_empty() {
            ui.colored_label(WARN, l.t("Kurulu sürücü bulunamadı.", "No installed drivers found."));
        }
        for m in list {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    let mut on = m.enabled;
                    if ui.checkbox(&mut on, RichText::new(&m.vendor).strong()).changed() {
                        let p = m.path.clone();
                        self.edit(|c| {
                            c.disabled_modules.retain(|d| *d != p);
                            if !on {
                                c.disabled_modules.push(p);
                            }
                        });
                        self.rescan(ui.ctx());
                    }
                    if m.custom && ui.button(l.t("Kaldır", "Remove")).clicked() {
                        self.edit(|c| c.custom_modules.retain(|p| *p != m.path));
                        self.rescan(ui.ctx());
                    }
                });
                ui.small(m.path.display().to_string());
                let st = self.hw.modules.iter().find(|s| s.module.path == m.path);
                match st.filter(|_| m.enabled).map(|s| &s.result) {
                    Some(Ok(n)) => dot(ui, OK, format!("{} · {n} token", l.t("Yüklendi", "Loaded"))),
                    Some(Err(e)) => dot(ui, BAD, e),
                    None => {}
                }
            });
        }
        egui::CollapsingHeader::new(format!("{} ({})", l.t("Desteklenen sürücüler", "Supported drivers"), CATALOG.drivers.len()))
            .show(ui, |ui| {
                egui::Grid::new("catalog").striped(true).num_columns(2).show(ui, |ui| {
                    for d in &CATALOG.drivers {
                        ui.label(&d.vendor).on_hover_text(d.files().join("\n"));
                        ui.label(&d.region);
                        ui.end_row();
                    }
                });
            });
    }

    fn sites(&mut self, ui: &mut egui::Ui) {
        let l = self.cfg.language;
        ui.heading(l.t("Siteler", "Sites"));
        ui.label(l.t(
            "Listede olmayan bir site ilk kez istekte bulunduğunda size sorulur.",
            "You will be asked the first time a site not on this list makes a request.",
        ));
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.new_site).hint_text("https://ornek.gov.tr").desired_width(300.0));
            if ui.button(l.t("İzin ver", "Allow")).clicked() {
                match normalise_origin(&self.new_site) {
                    Some(o) => {
                        self.edit(|c| c.set_site(&o, true));
                        self.new_site.clear();
                        self.message = None;
                    }
                    None => self.message = Some((false, l.t(
                        "Adres https://alan.adi biçiminde olmalı.", "Address must look like https://domain.name").into())),
                }
            }
        });
        let mut change = None;
        egui::Grid::new("sites").striped(true).num_columns(3).spacing([16.0, 8.0]).show(ui, |ui| {
            for s in &self.cfg.sites {
                ui.label(&s.origin);
                let mut a = s.allowed;
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut a, true, l.t("İzinli", "Allowed"));
                    ui.selectable_value(&mut a, false, l.t("Engelli", "Blocked"));
                });
                if a != s.allowed {
                    change = Some((s.origin.clone(), Some(a)));
                }
                if ui.button(l.t("Sil", "Delete")).clicked() {
                    change = Some((s.origin.clone(), None));
                }
                ui.end_row();
            }
        });
        match change {
            Some((o, Some(a))) => self.edit(|c| c.set_site(&o, a)),
            Some((o, None)) => self.edit(|c| c.sites.retain(|s| s.origin != o)),
            None => {}
        }
    }

    fn general(&mut self, ui: &mut egui::Ui) {
        let l = self.cfg.language;
        ui.heading(l.t("Genel", "General"));
        let mut c = self.cfg.clone();
        egui::Grid::new("general").num_columns(2).spacing([24.0, 12.0]).show(ui, |ui| {
            ui.label(l.t("Dil", "Language"));
            ui.horizontal(|ui| {
                ui.selectable_value(&mut c.language, Lang::Tr, "Türkçe");
                ui.selectable_value(&mut c.language, Lang::En, "English");
            });
            ui.end_row();

            ui.label(l.t("Görünüm", "Theme"));
            ui.horizontal(|ui| {
                ui.selectable_value(&mut c.theme, Theme::System, l.t("Sistem", "System"));
                ui.selectable_value(&mut c.theme, Theme::Light, l.t("Açık", "Light"));
                ui.selectable_value(&mut c.theme, Theme::Dark, l.t("Koyu", "Dark"));
            });
            ui.end_row();

            ui.label(l.t("Başlangıç", "Startup"));
            let mut on = self.autostart.unwrap_or(false);
            let text = l.t("Oturum açınca SignMate'i başlat", "Start SignMate when I sign in");
            if ui.add_enabled(self.autostart.is_some(), egui::Checkbox::new(&mut on, text)).changed() {
                let r = autolaunch().and_then(|a| {
                    if on { a.enable() } else { a.disable() }.map_err(|e| e.to_string())
                });
                match r {
                    Ok(()) => self.autostart = Some(on),
                    Err(e) => self.message = Some((false, e)),
                }
            }
            ui.end_row();

            ui.label(l.t("Bağlantı portu", "Port"));
            port_edit(ui, &mut self.ports[0], &mut c.http_port, c.https_port);
            ui.end_row();

            ui.label("HTTPS");
            ui.vertical(|ui| {
                ui.checkbox(&mut c.https_enabled, l.t("Yerel HTTPS'i aç (Safari için gerekli)", "Enable local HTTPS (needed for Safari)"));
                if c.https_enabled {
                    ui.horizontal(|ui| {
                        ui.label("Port");
                        port_edit(ui, &mut self.ports[1], &mut c.https_port, c.http_port);
                        if ui.button(l.t("Sertifikayı kaydet…", "Save certificate…")).clicked() {
                            self.message = export_cert(l);
                        }
                    });
                    ui.small(l.t(
                        "Kaydettiğiniz sertifikayı işletim sisteminde güvenilir olarak işaretleyin. Yalnızca bu bilgisayardaki localhost için geçerlidir.",
                        "Mark the saved certificate as trusted in your operating system. It is only valid for localhost on this computer.",
                    ));
                }
            });
            ui.end_row();

            ui.label(l.t("Onay süresi", "Approval timeout"));
            ui.add(egui::Slider::new(&mut c.prompt_timeout_secs, 30..=600).suffix(l.t(" sn", " s")));
            ui.end_row();

            ui.label(l.t("En büyük istek", "Max request size"));
            ui.add(egui::Slider::new(&mut c.max_request_mb, 1..=512).suffix(" MB"));
            ui.end_row();

            ui.label(l.t("Sertifikalar", "Certificates"));
            ui.checkbox(&mut c.show_expired, l.t("Süresi geçenleri de göster", "Show expired ones too"));
            ui.end_row();

            ui.label(l.t("Günlük", "Log"));
            ui.checkbox(&mut c.audit_log, l.t("İmza günlüğü tut", "Keep a signature log"));
            ui.end_row();
        });
        // Kaydırıcı sürüklenirken her karede yazma.
        if c != self.cfg {
            if ui.input(|i| i.pointer.any_down()) {
                self.cfg = c;
                self.stamp = None;
            } else {
                self.commit_general(ui, c);
            }
        } else if self.stamp.is_none() && !ui.input(|i| i.pointer.any_down()) {
            self.commit_general(ui, c);
        }
    }

    fn commit_general(&mut self, ui: &egui::Ui, n: Config) {
        style(ui.ctx(), n.theme);
        self.edit(|c| {
            // Site ve sürücü listeleri diskte daha yeni olabilir.
            let (sites, custom, disabled) =
                (c.sites.clone(), c.custom_modules.clone(), c.disabled_modules.clone());
            *c = Config { sites, custom_modules: custom, disabled_modules: disabled, ..n };
        });
    }

    fn log(&mut self, ui: &mut egui::Ui) {
        let l = self.cfg.language;
        ui.heading(l.t("İmza günlüğü", "Signature log"));
        ui.horizontal(|ui| {
            if ui.button(l.t("Yenile", "Refresh")).clicked() {
                self.audit = config::audit_read();
            }
            if ui.add_enabled(!self.audit.is_empty(), egui::Button::new(l.t("Temizle", "Clear"))).clicked() {
                let sure = rfd::MessageDialog::new()
                    .set_title(APP)
                    .set_description(l.t("Günlüğün tamamı silinsin mi?", "Delete the whole log?"))
                    .set_buttons(rfd::MessageButtons::YesNo)
                    .show();
                if sure == rfd::MessageDialogResult::Yes {
                    if let Err(e) = config::audit_clear() {
                        self.message = Some((false, e.to_string()));
                    }
                    self.audit = config::audit_read();
                }
            }
        });
        if self.audit.is_empty() {
            ui.label(l.t("Kayıt yok.", "No entries."));
        }
        for a in self.audit.iter().take(500) {
            let ok = a.result == "ok";
            let what = if ok { a.certificate.clone() } else { a.result.clone() };
            dot(ui, if ok { OK } else { WARN }, format!("{} · {} · {what}\n{}", a.time, a.origin, a.documents.join(", ")));
        }
    }
}

/// Odak kaybında doğrular; geçersizse eski değere döner.
fn port_edit(ui: &mut egui::Ui, text: &mut String, value: &mut u16, other: u16) {
    let r = ui.add(egui::TextEdit::singleline(text).desired_width(70.0));
    if r.lost_focus() {
        if let Some(p) = text.trim().parse().ok().filter(|p| *p >= 1024 && *p != other) {
            *value = p;
        }
        *text = value.to_string();
    }
}

fn export_cert(l: Lang) -> Option<(bool, String)> {
    let to = rfd::FileDialog::new().set_file_name("signmate-localhost.crt").save_file()?;
    let r = tls::ensure().and_then(|_| std::fs::copy(tls::cert_path(), &to).map_err(|e| e.to_string()));
    Some(match r {
        Ok(_) => (true, format!("{} {}", l.t("Kaydedildi:", "Saved:"), to.display())),
        Err(e) => (false, e),
    })
}

/// Tarayıcının `Origin` başlığıyla aynı biçim: şema://konak[:port]
fn normalise_origin(s: &str) -> Option<String> {
    let s = s.trim().to_lowercase();
    let (scheme, rest) = s.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    let default = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => return None,
    };
    let host = host.strip_suffix(default).unwrap_or(host);
    let ok = !host.is_empty()
        && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c));
    ok.then(|| format!("{scheme}://{host}"))
}

#[cfg(test)]
mod tests {
    use super::normalise_origin as n;

    #[test]
    fn origins() {
        assert_eq!(n(" https://Ornek.gov.tr/yol?x ").as_deref(), Some("https://ornek.gov.tr"));
        assert_eq!(n("https://a.tr:443").as_deref(), Some("https://a.tr"));
        assert_eq!(n("http://localhost:3000").as_deref(), Some("http://localhost:3000"));
        for bad in ["ornek.gov.tr", "ftp://a", "https://", "https://a b", "https://u@a.tr"] {
            assert!(n(bad).is_none(), "{bad}");
        }
    }
}
