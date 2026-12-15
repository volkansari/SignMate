//! Bilinen PKCS#11 sürücüleri ve USB üreticileri (assets/catalog.json).

use crate::config::Config;
use serde::Deserialize;
use std::{collections::HashSet, path::PathBuf, sync::LazyLock};

#[derive(Deserialize)]
pub struct Driver {
    pub vendor: String,
    /// Kullanıldığı ülke/sağlayıcı bilgisi.
    pub region: String,
    #[serde(default)]
    windows: Vec<String>,
    #[serde(default)]
    linux: Vec<String>,
    #[serde(default)]
    macos: Vec<String>,
}

impl Driver {
    pub fn files(&self) -> &[String] {
        if cfg!(windows) {
            &self.windows
        } else if cfg!(target_os = "macos") {
            &self.macos
        } else {
            &self.linux
        }
    }
}

#[derive(Deserialize)]
pub struct UsbVendor {
    /// Onaltılık USB üretici kimliği.
    pub vid: String,
    pub name: String,
    /// Doluysa bu üreticinin cihazları için beklenen sürücü(ler) (`Driver::vendor`).
    #[serde(default)]
    pub drivers: Vec<String>,
}

#[derive(Deserialize)]
pub struct BleDevice {
    /// Reklam adında aranan parça (küçük harf).
    pub pattern: String,
    pub name: String,
}

#[derive(Deserialize)]
pub struct Catalog {
    pub drivers: Vec<Driver>,
    pub usb: Vec<UsbVendor>,
    pub bluetooth: Vec<BleDevice>,
}

pub static CATALOG: LazyLock<Catalog> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../assets/catalog.json")).expect("catalog.json")
});

fn search_dirs() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        // 32 bit derlemede Windows bunu kendiliğinden SysWOW64'e yönlendirir.
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        vec![PathBuf::from(root).join("System32")]
    }
    #[cfg(target_os = "macos")]
    {
        ["/usr/local/lib", "/usr/local/lib/pkcs11", "/opt/homebrew/lib", "/Library/OpenSC/lib"]
            .map(PathBuf::from)
            .to_vec()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let multi = format!("/usr/lib/{}-linux-gnu", std::env::consts::ARCH);
        ["/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64", "/lib", "/lib64", &multi]
            .iter()
            .flat_map(|d| [PathBuf::from(d), PathBuf::from(d).join("pkcs11")])
            .collect()
    }
}

/// `%ProgramFiles%\..` gibi yolları açar.
fn expand(name: &str) -> Option<String> {
    let Some(rest) = name.strip_prefix('%') else {
        return Some(name.into());
    };
    let (var, tail) = rest.split_once('%')?;
    Some(std::env::var(var).ok()? + tail)
}

#[derive(Clone, Debug)]
pub struct Installed {
    pub path: PathBuf,
    pub vendor: String,
    pub enabled: bool,
    pub custom: bool,
}

/// Bu bilgisayarda bulunan sürücüler; özel eklenenler önce, sonra katalog sırasıyla.
pub fn installed(cfg: &Config) -> Vec<Installed> {
    let dirs = search_dirs();
    let mut seen = HashSet::new();
    let mut out = vec![];
    let mut add = |path: PathBuf, vendor: &str, custom: bool| {
        let key = path.canonicalize().unwrap_or_else(|_| path.clone());
        if seen.insert(key) {
            out.push(Installed {
                enabled: !cfg.disabled_modules.contains(&path),
                vendor: vendor.into(),
                path,
                custom,
            });
        }
    };
    for p in &cfg.custom_modules {
        add(p.clone(), "—", true);
    }
    for d in &CATALOG.drivers {
        for f in d.files().iter().filter_map(|f| expand(f)) {
            let p = PathBuf::from(&f);
            if p.is_absolute() {
                if p.is_file() {
                    add(p, &d.vendor, false);
                }
            } else {
                for p in dirs.iter().map(|d| d.join(&f)).filter(|p| p.is_file()) {
                    add(p, &d.vendor, false);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_consistent() {
        let vendors: HashSet<_> = CATALOG.drivers.iter().map(|d| d.vendor.as_str()).collect();
        assert_eq!(vendors.len(), CATALOG.drivers.len(), "yinelenen üretici");
        for u in &CATALOG.usb {
            u16::from_str_radix(&u.vid, 16).unwrap();
            for d in &u.drivers {
                assert!(vendors.contains(d.as_str()), "{d} sürücüsü yok");
            }
        }
        for b in &CATALOG.bluetooth {
            assert_eq!(b.pattern, b.pattern.to_lowercase());
        }
    }
}
