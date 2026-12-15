//! Tek seferlik iş süreci: site izni, sertifika listesi, imza onayı + PIN.
//! PIN bu sürecin dışına çıkmaz; ajan ve tarayıcı yalnızca sonucu görür.

use super::*;
use crate::{
    config::{APP, Config},
    proto::*,
    server::REPLY_MARK,
    token::{self, Entry, PinState, Prepared, SignError},
};
use std::{
    io::{Read, Write},
    sync::mpsc::{Receiver, Sender, channel},
    time::Duration,
};
use zeroize::Zeroize;

pub fn main() {
    let mut text = String::new();
    let job = std::io::stdin()
        .read_to_string(&mut text)
        .ok()
        .and_then(|_| serde_json::from_str::<Job>(&text).ok());
    let cfg = Config::load();
    let reply = match job {
        None => Reply::Error(ApiError::new("internal", "geçersiz iş")),
        Some(Job::Certs) => {
            let certs = token::scan(&cfg).entries.into_iter().map(|e| e.cert);
            Reply::Certs(certs.filter(|c| cfg.show_expired || !c.expired).collect())
        }
        Some(Job::Consent { origin }) => window(&cfg, [480.0, 330.0], |cfg, tx| {
            Box::new(ConsentUi { origin, lang: cfg.language, tx })
        })
        .unwrap_or(Reply::Consent(Consent::Deny)),
        Some(Job::Sign { origin, params }) => match token::prepare(&params) {
            Err(e) => Reply::Error(e),
            Ok(docs) => window(&cfg, [560.0, 640.0], |cfg, tx| {
                Box::new(SignUi::new(origin, params, docs, cfg, tx))
            })
            .unwrap_or_else(|| Reply::Error(ApiError::new("cancelled", "Kullanıcı vazgeçti"))),
        },
    };
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "\n{REPLY_MARK}{}", serde_json::json!(reply));
    let _ = out.flush();
    // Üretici kütüphanelerinin kapanışta takılmasına izin verme.
    std::process::exit(0);
}

/// Pencereyi gösterir; kapatılana ya da yanıt verilene dek bekler.
fn window(
    cfg: &Config,
    size: [f32; 2],
    make: impl FnOnce(&Config, Sender<Reply>) -> Box<dyn eframe::App>,
) -> Option<Reply> {
    let (tx, rx) = channel();
    let app = make(cfg, tx);
    let theme = cfg.theme;
    let opts = eframe::NativeOptions {
        viewport: viewport(APP, size).with_always_on_top().with_maximize_button(false),
        centered: true,
        ..Default::default()
    };
    let res = eframe::run_native(
        APP,
        opts,
        Box::new(move |cc| {
            style(&cc.egui_ctx, theme);
            cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            Ok(app)
        }),
    );
    if let Err(e) = res {
        return Some(Reply::Error(ApiError::new("internal", e.to_string())));
    }
    rx.try_recv().ok()
}

fn close(ui: &egui::Ui) {
    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
}

/// Siteyi vurgulu gösterir; şifresiz bağlantıyı belirtir.
fn origin_box(ui: &mut egui::Ui, origin: &str, lang: Lang) {
    card(ui, |ui| {
        ui.add(egui::Label::new(RichText::new(origin).size(17.0).strong()).wrap());
        let local = ["http://localhost", "http://127.0.0.1"].iter().any(|p| {
            origin.strip_prefix(p).is_some_and(|r| r.is_empty() || r.starts_with(':'))
        });
        if origin.starts_with("http://") && !local {
            ui.colored_label(WARN, lang.t("Bağlantı şifreli değil (http).", "Connection is not encrypted (http)."));
        }
    });
}

// ---------- site izni ----------

struct ConsentUi {
    origin: String,
    lang: Lang,
    tx: Sender<Reply>,
}

impl eframe::App for ConsentUi {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        let l = self.lang;
        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading(l.t("Bu site e-imza kullanmak istiyor", "This site wants to use e-signature"));
            origin_box(ui, &self.origin, l);
            ui.label(l.t(
                "İzin verirseniz site, token'ınızdaki sertifikaları (adınız ve varsa T.C. kimlik numaranız dahil) görebilir ve imza isteği gönderebilir. Her imza için ayrıca onayınız ve PIN'iniz istenir.",
                "If you allow it, the site can see the certificates on your token (including your name and national ID, if present) and request signatures. Every signature still needs your approval and PIN.",
            ));
            ui.add_space(8.0);
            let answer = |ui: &egui::Ui, c| {
                let _ = self.tx.send(Reply::Consent(c));
                close(ui);
            };
            ui.horizontal(|ui| {
                if ui.add(primary(l.t("Her zaman izin ver", "Always allow"))).clicked() {
                    answer(ui, Consent::Always);
                }
                if ui.button(l.t("SignMate kapanana dek", "Until SignMate quits")).clicked() {
                    answer(ui, Consent::Session);
                }
            });
            ui.horizontal(|ui| {
                if ui.button(l.t("Reddet", "Deny")).clicked() {
                    answer(ui, Consent::Deny);
                }
                if ui.button(l.t("Bu siteyi engelle", "Block this site")).clicked() {
                    answer(ui, Consent::Block);
                }
            });
        });
    }
}

// ---------- imza ----------

enum Cmd {
    Scan,
    Sign { index: usize, pin: String },
}

enum Evt {
    /// (sertifika, tuş takımlı okuyucu, PIN durumu)
    Certs(Vec<(Cert, bool, PinState)>),
    Failed { error: SignError, state: PinState },
    Done(SignResult),
}

pub(crate) struct SignUi {
    origin: String,
    params: SignParams,
    docs: Vec<Prepared>,
    lang: Lang,
    tx: Sender<Reply>,
    cmd: Sender<Cmd>,
    evt: Receiver<Evt>,
    certs: Vec<(Cert, bool, PinState)>,
    selected: usize,
    pin: String,
    busy: bool,
    focused: bool,
    error: Option<String>,
}

impl Drop for SignUi {
    fn drop(&mut self) {
        self.pin.zeroize();
    }
}

impl SignUi {
    pub(crate) fn new(
        origin: String,
        params: SignParams,
        docs: Vec<Prepared>,
        cfg: &Config,
        tx: Sender<Reply>,
    ) -> Self {
        let (cmd, rx) = channel();
        let (etx, evt) = channel();
        std::thread::spawn({
            let (cfg, params, docs) = (cfg.clone(), params.clone(), docs.clone());
            move || worker(cfg, params, docs, rx, etx)
        });
        let _ = cmd.send(Cmd::Scan);
        Self {
            origin,
            params,
            docs,
            lang: cfg.language,
            tx,
            cmd,
            evt,
            certs: vec![],
            selected: 0,
            pin: String::new(),
            busy: true,
            focused: false,
            error: None,
        }
    }

    fn poll(&mut self, ui: &egui::Ui) {
        let l = self.lang;
        while let Ok(e) = self.evt.try_recv() {
            self.busy = false;
            match e {
                Evt::Certs(c) => {
                    self.certs = c;
                    self.selected = self.certs.iter().position(|c| !c.0.expired).unwrap_or(0);
                    self.focused = false;
                }
                Evt::Failed { error, state } => {
                    if let Some(c) = self.certs.get_mut(self.selected) {
                        c.2 = state;
                    }
                    self.focused = false;
                    self.error = Some(match error {
                        SignError::WrongPin => l.t("PIN yanlış.", "Wrong PIN.").into(),
                        SignError::PinLocked => {
                            if let Some(c) = self.certs.get_mut(self.selected) {
                                c.2 = PinState::Locked;
                            }
                            l.t("PIN kilitlendi.", "PIN is locked.").into()
                        }
                        SignError::Other(m) => m,
                    });
                }
                Evt::Done(r) => {
                    let _ = self.tx.send(Reply::Signed(r));
                    close(ui);
                }
            }
        }
        if self.busy {
            ui.ctx().request_repaint_after(Duration::from_millis(60));
        }
    }

    fn documents(&self, ui: &mut egui::Ui) {
        let l = self.lang;
        ui.strong(format!("{} ({})", l.t("İmzalanacak belgeler", "Documents to sign"), self.docs.len()));
        egui::ScrollArea::vertical().id_salt("docs").max_height(190.0).show(ui, |ui| {
            for (i, d) in self.docs.iter().enumerate() {
                card(ui, |ui| {
                    ui.add(egui::Label::new(RichText::new(&d.name).strong()).wrap());
                    match &d.content {
                        Some(c) => {
                            ui.small(format!("{} {}", c.len(), l.t("bayt", "bytes")));
                            // Metin tabanlı içerik imzalanmadan önce okunabilsin.
                            let text = std::str::from_utf8(c).ok().filter(|t| !t.contains('\0'));
                            if let Some(t) = text.filter(|t| !t.is_empty()) {
                                egui::CollapsingHeader::new(l.t("İçeriği göster", "Show content"))
                                    .id_salt(i)
                                    .show(ui, |ui| {
                                        let cut: String = t.chars().take(20_000).collect();
                                        ui.add(egui::Label::new(RichText::new(&cut).monospace()).wrap());
                                        if cut.len() < t.len() {
                                            ui.colored_label(WARN, l.t("… devamı var", "… truncated"));
                                        }
                                    });
                            }
                        }
                        None => {
                            ui.colored_label(WARN, l.t(
                                "Site yalnızca özet gönderdi; içerik burada doğrulanamaz.",
                                "The site sent only a hash; the content cannot be verified here.",
                            ));
                        }
                    }
                    let hash = format!("{}: {}", self.params.hash.name(), hex::encode(&d.digest));
                    ui.add(egui::Label::new(RichText::new(hash).monospace().small()).wrap());
                });
            }
        });
    }

    /// Seçili sertifikayla imzalanabilir mi?
    fn certificates(&mut self, ui: &mut egui::Ui) {
        let l = self.lang;
        ui.horizontal(|ui| {
            ui.strong(l.t("Sertifika", "Certificate"));
            if ui.add_enabled(!self.busy, egui::Button::new(l.t("Yenile", "Refresh")).small()).clicked() {
                self.busy = true;
                self.error = None;
                let _ = self.cmd.send(Cmd::Scan);
            }
        });
        if self.certs.is_empty() && !self.busy {
            ui.colored_label(BAD, if self.params.certificate_id.is_some() {
                l.t("İstenen sertifika bulunamadı. Doğru token'ı takıp Yenile'ye basın.", "The requested certificate was not found. Insert the right token and press Refresh.")
            } else {
                l.t("Sertifika bulunamadı. Token'ı takıp Yenile'ye basın.", "No certificate found. Insert your token and press Refresh.")
            });
        }
        egui::ScrollArea::vertical().id_salt("certs").max_height(130.0).show(ui, |ui| {
            for (i, (c, ..)) in self.certs.iter().enumerate() {
                let r = egui::RadioButton::new(self.selected == i, cert_label(c, l));
                if ui.add_enabled(!self.busy && !c.expired, r).clicked() {
                    self.selected = i;
                    self.error = None;
                    self.focused = false;
                }
            }
        });
    }
}

impl eframe::App for SignUi {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        self.show(ui);
    }
}

impl SignUi {
    pub(crate) fn show(&mut self, ui: &mut egui::Ui) {
        self.poll(ui);
        let l = self.lang;
        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading(l.t("İmza isteği", "Signature request"));
            origin_box(ui, &self.origin, l);
            self.documents(ui);
            self.certificates(ui);

            let current = self.certs.get(self.selected).cloned();
            let pinpad = current.as_ref().is_some_and(|c| c.1);
            let state = current.as_ref().map(|c| c.2).unwrap_or_default();
            let usable = current.as_ref().is_some_and(|c| !c.0.expired) && state != PinState::Locked;
            let mut enter = false;
            if pinpad {
                ui.label(l.t("PIN'i okuyucunun tuş takımından gireceksiniz.", "Enter the PIN on the reader's keypad."));
            } else {
                ui.horizontal(|ui| {
                    ui.label("PIN");
                    let edit = egui::TextEdit::singleline(&mut self.pin).password(true).desired_width(220.0);
                    let r = ui.add_enabled(usable && !self.busy, edit);
                    if usable && !self.busy && !self.focused {
                        r.request_focus();
                        self.focused = true;
                    }
                    enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                });
            }
            match state {
                PinState::Ok => {}
                PinState::Low => {
                    ui.colored_label(WARN, l.t("Daha önce yanlış PIN girilmiş.", "A wrong PIN was entered before."));
                }
                PinState::Final => {
                    ui.colored_label(BAD, l.t("SON DENEME HAKKI: yanlış PIN token'ı kilitler.", "LAST ATTEMPT: a wrong PIN will lock the token."));
                }
                PinState::Locked => {
                    ui.colored_label(BAD, l.t("Token'ın PIN'i kilitli. Üreticinin aracıyla PUK kullanarak açın.", "The token's PIN is locked. Unlock it with the PUK using the vendor tool."));
                }
            }
            if let Some(e) = &self.error {
                ui.colored_label(BAD, e);
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let ready = usable && !self.busy && (pinpad || !self.pin.is_empty());
                let go = ui.add_enabled(ready, primary(l.t("İmzala", "Sign"))).clicked();
                if ready && (go || enter) {
                    self.busy = true;
                    self.error = None;
                    let pin = std::mem::take(&mut self.pin);
                    let _ = self.cmd.send(Cmd::Sign { index: self.selected, pin });
                }
                if ui.button(l.t("Vazgeç", "Cancel")).clicked() {
                    close(ui);
                }
                if self.busy {
                    ui.spinner();
                }
            });
        });
    }
}

/// Token işlemleri arayüzü dondurmasın diye ayrı iş parçacığında yürür.
fn worker(cfg: Config, params: SignParams, docs: Vec<Prepared>, rx: Receiver<Cmd>, tx: Sender<Evt>) {
    let mut entries: Vec<Entry> = vec![];
    for cmd in rx {
        let evt = match cmd {
            Cmd::Scan => {
                entries = token::scan(&cfg).entries;
                entries.retain(|e| {
                    (cfg.show_expired || !e.cert.expired)
                        && params.certificate_id.as_ref().is_none_or(|id| *id == e.cert.id)
                });
                // Nitelikli ve geçerli sertifikalar önce
                entries.sort_by_key(|e| (e.cert.expired, !e.cert.qualified));
                Evt::Certs(entries.iter().map(|e| (e.cert.clone(), e.pinpad, e.pin_state())).collect())
            }
            Cmd::Sign { index, pin } => {
                let Some(e) = entries.get(index) else { continue };
                // SecretString düşerken belleği sıfırlar.
                let pin = (!e.pinpad).then(|| cryptoki::types::AuthPin::from(pin));
                match token::sign(e, pin.as_ref(), &params, &docs) {
                    Ok(r) => Evt::Done(r),
                    Err(error) => Evt::Failed { error, state: e.pin_state() },
                }
            }
        };
        if tx.send(evt).is_err() {
            break;
        }
    }
}
