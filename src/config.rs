//! Kalıcı ayarlar, imza günlüğü ve veri dizini.

use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
    time::SystemTime,
};

pub const APP: &str = "SignMate";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    Tr,
    En,
}

impl Lang {
    /// İki dilli metin seçimi.
    pub fn t<'a>(self, tr: &'a str, en: &'a str) -> &'a str {
        match self {
            Lang::Tr => tr,
            Lang::En => en,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Site {
    pub origin: String,
    pub allowed: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub language: Lang,
    pub theme: Theme,
    pub http_port: u16,
    pub https_enabled: bool,
    pub https_port: u16,
    pub max_request_mb: u32,
    /// Onay penceresinin yanıtsız kalabileceği süre.
    pub prompt_timeout_secs: u64,
    pub show_expired: bool,
    pub audit_log: bool,
    pub sites: Vec<Site>,
    pub custom_modules: Vec<PathBuf>,
    pub disabled_modules: Vec<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            language: Lang::Tr,
            theme: Theme::System,
            http_port: 47821,
            https_enabled: false,
            https_port: 47822,
            max_request_mb: 64,
            prompt_timeout_secs: 180,
            show_expired: false,
            audit_log: true,
            sites: vec![],
            custom_modules: vec![],
            disabled_modules: vec![],
        }
    }
}

impl Config {
    /// Dosya yoksa varsayılanlar. Bozuksa yedeğe alınır ve varsayılanlarla devam edilir
    /// (siteler için yeniden onay istenir; güvenli taraf budur).
    pub fn load() -> Self {
        let path = path();
        let Ok(text) = fs::read_to_string(&path) else { return Self::default() };
        serde_json::from_str(&text).unwrap_or_else(|_| {
            let _ = fs::rename(&path, path.with_extension("bozuk.json"));
            Self::default()
        })
    }

    pub fn save(&self) -> io::Result<()> {
        write_private(&path(), &serde_json::to_vec_pretty(self)?)
    }

    pub fn site(&self, origin: &str) -> Option<bool> {
        self.sites.iter().find(|s| s.origin == origin).map(|s| s.allowed)
    }

    pub fn set_site(&mut self, origin: &str, allowed: bool) {
        match self.sites.iter_mut().find(|s| s.origin == origin) {
            Some(s) => s.allowed = allowed,
            None => self.sites.push(Site { origin: origin.into(), allowed }),
        }
    }
}

/// `SIGNMATE_HOME` taşınabilir kurulum ve testler içindir.
pub fn dir() -> PathBuf {
    let d = std::env::var_os("SIGNMATE_HOME").map(PathBuf::from).unwrap_or_else(|| {
        directories::ProjectDirs::from("", "", APP)
            .map(|p| p.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    });
    let _ = fs::create_dir_all(&d);
    d
}

pub fn path() -> PathBuf {
    dir().join("config.json")
}

pub fn mtime() -> Option<SystemTime> {
    fs::metadata(path()).and_then(|m| m.modified()).ok()
}

/// Geçici dosyaya yazıp yerine taşır; Unix'te yalnızca sahibi okuyabilir.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, path)
}

/// Aynı anda tek kopya için kilit. Dönen dosya yaşadıkça kilit tutulur.
pub fn lock(name: &str) -> Option<fs::File> {
    let f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir().join(format!("{name}.lock")))
        .ok()?;
    f.try_lock().ok()?;
    Some(f)
}

// ---------- imza günlüğü ----------

#[derive(Clone, Serialize, Deserialize)]
pub struct Audit {
    pub time: String,
    pub origin: String,
    pub documents: Vec<String>,
    pub certificate: String,
    pub result: String,
}

fn audit_path() -> PathBuf {
    dir().join("audit.jsonl")
}

pub fn now() -> String {
    let f = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
    time::OffsetDateTime::now_local()
        .unwrap_or_else(|_| time::OffsetDateTime::now_utc())
        .format(f)
        .unwrap_or_default()
}

pub fn audit_append(a: &Audit) -> io::Result<()> {
    let mut f = fs::OpenOptions::new().create(true).append(true).open(audit_path())?;
    writeln!(f, "{}", serde_json::to_string(a)?)
}

/// En yeni kayıt önce.
pub fn audit_read() -> Vec<Audit> {
    let mut v: Vec<Audit> = fs::read_to_string(audit_path())
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    v.reverse();
    v
}

pub fn audit_clear() -> io::Result<()> {
    match fs::remove_file(audit_path()) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
