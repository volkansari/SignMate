//! PKCS#11 üzerinden token tarama ve imza. Üretici kütüphaneleri çökebileceği için
//! tarama/imza yalnızca alt süreçlerde (ayarlar / onay penceresi) çalışır, ajanda değil.

use crate::{
    catalog::{self, Installed},
    cms::{self, Hash, KeyAlg},
    config::Config,
    proto::*,
};
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error as P11Error, RvError},
    mechanism::{Mechanism, MechanismType},
    object::{Attribute, AttributeType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
    slot::Slot,
    types::AuthPin,
};
use std::{collections::HashSet, path::Path, time::Duration};
use x509_parser::prelude::*;

#[derive(Clone, Debug, Default)]
pub struct TokenStatus {
    pub label: String,
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub vendor: String,
    pub pin_low: bool,
    pub pin_final: bool,
    pub pin_locked: bool,
    pub certs: Vec<Cert>,
}

#[derive(Clone, Debug)]
pub struct ModuleStatus {
    pub module: Installed,
    /// Takılı token sayısı ya da yükleme hatası.
    pub result: Result<usize, String>,
}

/// İmzada kullanılabilecek bir sertifika ve bulunduğu yer.
pub struct Entry {
    pub cert: Cert,
    der: Vec<u8>,
    key_id: Vec<u8>,
    curve_len: usize,
    ctx: Pkcs11,
    slot: Slot,
    /// PIN okuyucunun tuş takımından giriliyor.
    pub pinpad: bool,
}

/// PIN deneme durumu (token'ın bildirdiği kadarıyla).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum PinState {
    #[default]
    Ok,
    Low,
    Final,
    Locked,
}

impl Entry {
    pub fn pin_state(&self) -> PinState {
        match self.ctx.get_token_info(self.slot) {
            Ok(i) if i.user_pin_locked() => PinState::Locked,
            Ok(i) if i.user_pin_final_try() => PinState::Final,
            Ok(i) if i.user_pin_count_low() => PinState::Low,
            _ => PinState::Ok,
        }
    }
}

#[derive(Default)]
pub struct Scan {
    pub modules: Vec<ModuleStatus>,
    pub tokens: Vec<TokenStatus>,
    pub entries: Vec<Entry>,
}

pub fn scan(cfg: &Config) -> Scan {
    let mut out = Scan::default();
    let mut seen = HashSet::new();
    for module in catalog::installed(cfg).into_iter().filter(|m| m.enabled) {
        let result = scan_module(&module, &mut out.tokens, &mut out.entries, &mut seen);
        out.modules.push(ModuleStatus { module, result });
    }
    out
}

fn scan_module(
    m: &Installed,
    tokens: &mut Vec<TokenStatus>,
    entries: &mut Vec<Entry>,
    seen: &mut HashSet<String>,
) -> Result<usize, String> {
    let ctx = load(&m.path)?;
    let slots = ctx.get_slots_with_token().map_err(p11)?;
    let mut n = 0;
    for slot in slots {
        let Ok(info) = ctx.get_token_info(slot) else { continue };
        if !info.token_initialized() {
            continue;
        }
        n += 1;
        let mut st = TokenStatus {
            label: info.label().trim().into(),
            manufacturer: info.manufacturer_id().trim().into(),
            model: info.model().trim().into(),
            serial: info.serial_number().trim().into(),
            vendor: m.vendor.clone(),
            pin_low: info.user_pin_count_low(),
            pin_final: info.user_pin_final_try(),
            pin_locked: info.user_pin_locked(),
            certs: vec![],
        };
        for (der, key_id) in read_certs(&ctx, slot).unwrap_or_default() {
            let Some((cert, curve_len)) = parse_cert(&der, &st.label) else { continue };
            st.certs.push(cert.clone());
            // Aynı kart birden çok sürücüyle görünebilir: ilk (üreticiye özgü) sürücü kazanır.
            if seen.insert(cert.id.clone()) {
                entries.push(Entry {
                    cert,
                    der,
                    key_id,
                    curve_len,
                    ctx: ctx.clone(),
                    slot,
                    pinpad: info.protected_authentication_path(),
                });
            }
        }
        // Aynı fiziksel token'ı ikinci sürücüden tekrar gösterme.
        let dup = tokens.iter().any(|t| {
            (!st.serial.is_empty() && t.serial == st.serial)
                || (!st.certs.is_empty()
                    && st.certs.iter().all(|c| t.certs.iter().any(|d| d.id == c.id)))
        });
        if !dup {
            tokens.push(st);
        }
    }
    Ok(n)
}

fn load(path: &Path) -> Result<Pkcs11, String> {
    if !path.is_absolute() {
        return Err("Sürücü yolu tam yol olmalı.".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::{
            Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode},
            LibraryLoader::SetDllDirectoryW,
        };
        check_arch(path)?;
        // Sürücünün bağımlılıkları kendi klasöründen gelsin; çalışma dizini aranmasın.
        let dir: Vec<u16> =
            path.parent().unwrap_or(path).as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: `dir` sıfırla biten geçerli bir UTF-16 dizisidir.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            SetDllDirectoryW(dir.as_ptr());
        }
    }
    let ctx = Pkcs11::new(path).map_err(p11)?;
    match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) | Err(P11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
        Err(e) => initialize_null(path).ok_or_else(|| p11(e))?,
    }
    Ok(ctx)
}

/// AKİS gibi sürücüler argüman yapısını reddedip yalnızca `C_Initialize(NULL)` (tek iş
/// parçacığı) kabul eder; cryptoki bunu sunmadığı için aynı kütüphane doğrudan çağrılır.
fn initialize_null(path: &Path) -> Option<()> {
    use cryptoki_sys::{CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_OK, Pkcs11 as Raw};
    // SAFETY: kütüphane `load` içinde zaten yüklendi; aynı modülün durumu paylaşılır ve
    // NULL, PKCS#11'e göre geçerli bir argümandır.
    let rv = unsafe { Raw::new(path).ok()?.C_Initialize.as_ref().ok()?(std::ptr::null_mut()) };
    matches!(rv, CKR_OK | CKR_CRYPTOKI_ALREADY_INITIALIZED).then_some(())
}

/// 32/64 bit uyuşmazlığını anlaşılır bir iletiye çevirir.
#[cfg(windows)]
fn check_arch(path: &Path) -> Result<(), String> {
    let name = |m| match m {
        0x014c => "32 bit (x86)",
        0x8664 => "64 bit (x64)",
        0xaa64 => "ARM64",
        _ => "?",
    };
    let own = if cfg!(target_arch = "x86_64") {
        0x8664
    } else if cfg!(target_arch = "x86") {
        0x014c
    } else {
        0xaa64
    };
    let dll = pe_machine(path).ok_or("Geçerli bir DLL değil.")?;
    if dll == own {
        return Ok(());
    }
    let (d, o) = (name(dll), name(own));
    Err(format!("Sürücü {d}, SignMate ise {o}. SignMate'in {d} sürümünü kurun."))
}

#[cfg(windows)]
fn pe_machine(path: &Path) -> Option<u16> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let mut b = [0; 4];
    f.seek(SeekFrom::Start(0x3c)).ok()?;
    f.read_exact(&mut b).ok()?;
    f.seek(SeekFrom::Start(u32::from_le_bytes(b) as u64)).ok()?;
    f.read_exact(&mut b).ok()?;
    if &b != b"PE\0\0" {
        return None;
    }
    let mut m = [0; 2];
    f.read_exact(&mut m).ok()?;
    Some(u16::from_le_bytes(m))
}

/// (DER, CKA_ID) çiftleri
#[allow(clippy::type_complexity)]
fn read_certs(ctx: &Pkcs11, slot: Slot) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let s = ctx.open_ro_session(slot).map_err(p11)?;
    let mut v = vec![];
    for h in s.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)]).map_err(p11)? {
        let Ok(attrs) = s.get_attributes(h, &[AttributeType::Value, AttributeType::Id]) else {
            continue;
        };
        let (mut der, mut id) = (vec![], vec![]);
        for a in attrs {
            match a {
                Attribute::Value(x) => der = x,
                Attribute::Id(x) => id = x,
                _ => {}
            }
        }
        v.push((der, id));
    }
    Ok(v)
}

/// Son kullanıcı imza sertifikası değilse `None`. İkinci değer EC koordinat uzunluğudur.
fn parse_cert(der: &[u8], token: &str) -> Option<(Cert, usize)> {
    let (_, c) = X509Certificate::from_der(der).ok()?;
    if c.is_ca() {
        return None;
    }
    if let Ok(Some(ku)) = c.key_usage()
        && !ku.value.digital_signature()
        && !ku.value.non_repudiation()
    {
        return None;
    }
    use x509_parser::public_key::PublicKey;
    let (key_algorithm, curve_len) = match c.public_key().parsed().ok()? {
        PublicKey::RSA(_) => (KeyAlg::Rsa, 0),
        PublicKey::EC(p) => (KeyAlg::Ec, p.data().len().saturating_sub(1) / 2),
        _ => return None,
    };
    let name = |n: &X509Name| {
        n.iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok().map(str::to_owned))
            .unwrap_or_else(|| n.to_string())
    };
    let now = ::time::OffsetDateTime::now_utc().unix_timestamp();
    let (nb, na) = (c.validity().not_before.timestamp(), c.validity().not_after.timestamp());
    let cert = Cert {
        id: hex::encode(Hash::Sha256.digest(der)),
        subject: name(c.subject()),
        issuer: name(c.issuer()),
        serial: c.raw_serial_as_string(),
        not_before: nb,
        not_after: na,
        expired: now < nb || now > na,
        qualified: is_qualified(&c),
        key_algorithm,
        token: token.into(),
        certificate: B64.encode(der),
    };
    Some((cert, curve_len))
}

/// qcStatements içinde ETSI QcCompliance ya da BTK nitelikli sertifika beyanı.
fn is_qualified(c: &X509Certificate) -> bool {
    // 0.4.0.1862.1.1
    const ETSI: &[u8] = &[6, 6, 0x04, 0x00, 0x8e, 0x46, 1, 1];
    // 2.16.792.1.61.0.1.5070.1.1
    const BTK: &[u8] = &[6, 11, 0x60, 0x86, 0x18, 1, 0x3d, 0, 1, 0xa7, 0x4e, 1, 1];
    c.extensions().iter().any(|e| {
        e.oid.to_id_string() == "1.3.6.1.5.5.7.1.3"
            && [ETSI, BTK].iter().any(|o| e.value.windows(o.len()).any(|w| w == *o))
    })
}

// ---------- imza ----------

/// Doğrulanmış, imzaya hazır belge.
#[derive(Clone, Debug)]
pub struct Prepared {
    pub name: String,
    pub content: Option<Vec<u8>>,
    pub digest: Vec<u8>,
}

/// İstek doğrulaması; hem sunucuda (erken hata) hem imza sürecinde çağrılır.
pub fn prepare(p: &SignParams) -> Result<Vec<Prepared>, ApiError> {
    let bad = |m: String| ApiError::new("invalid_request", m);
    if p.documents.is_empty() || p.documents.len() > 100 {
        return Err(bad("documents: 1-100 belge olmalı".into()));
    }
    if p.attached && p.format != Format::Cades {
        return Err(bad("attached yalnızca format=cades ile kullanılabilir".into()));
    }
    p.documents
        .iter()
        .map(|d| {
            let name = clean(&d.name);
            if name.is_empty() {
                return Err(bad("belge adı boş".into()));
            }
            let dec = |s: &str| B64.decode(s).map_err(|e| bad(format!("{name}: base64: {e}")));
            match (&d.content, &d.digest) {
                (Some(c), None) => {
                    let c = dec(c)?;
                    Ok(Prepared { digest: p.hash.digest(&c), content: Some(c), name })
                }
                (None, Some(_)) if p.attached => {
                    Err(bad(format!("{name}: attached için content gerekir")))
                }
                (None, Some(h)) => {
                    let digest = dec(h)?;
                    if digest.len() != p.hash.len() {
                        let h = p.hash.name();
                        return Err(bad(format!("{name}: özet uzunluğu {h} ile uyuşmuyor")));
                    }
                    Ok(Prepared { digest, content: None, name })
                }
                _ => Err(bad(format!("{name}: content ya da digest (yalnızca biri) verilmeli"))),
            }
        })
        .collect()
}

/// Kontrol ve yön değiştirme karakterleri onay ekranını yanıltmasın.
pub fn clean(s: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    s.chars().filter(|c| !hidden(*c)).take(200).collect::<String>().trim().into()
}

#[derive(Debug)]
pub enum SignError {
    WrongPin,
    PinLocked,
    Other(String),
}

impl From<P11Error> for SignError {
    fn from(e: P11Error) -> Self {
        use RvError::*;
        match e {
            P11Error::Pkcs11(PinIncorrect | PinInvalid | PinLenRange, _) => Self::WrongPin,
            P11Error::Pkcs11(PinLocked, _) => Self::PinLocked,
            e => Self::Other(p11(e)),
        }
    }
}

pub fn sign(
    e: &Entry,
    pin: Option<&AuthPin>,
    p: &SignParams,
    docs: &[Prepared],
) -> Result<SignResult, SignError> {
    if e.cert.expired {
        return Err(SignError::Other("Sertifika geçerlilik süresi dışında.".into()));
    }
    let session = e.ctx.open_ro_session(e.slot)?;
    match session.login(UserType::User, pin) {
        Err(P11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
        r => r?,
    }
    let res = sign_all(&session, e, pin, p, docs);
    let _ = session.logout();
    res
}

fn sign_all(
    session: &Session,
    e: &Entry,
    pin: Option<&AuthPin>,
    p: &SignParams,
    docs: &[Prepared],
) -> Result<SignResult, SignError> {
    let key = find_key(session, e)?;
    let always = matches!(
        session.get_attributes(key, &[AttributeType::AlwaysAuthenticate]).as_deref(),
        Ok([Attribute::AlwaysAuthenticate(true)])
    );
    let signer = Signer {
        session,
        key,
        entry: e,
        hash: p.hash,
        mechs: e.ctx.get_mechanism_list(e.slot)?,
        reauth: always.then_some(pin),
    };

    let mut signatures = vec![];
    for d in docs {
        let sig = match p.format {
            Format::Raw => signer.sign(d.content.as_deref(), &d.digest)?,
            Format::Cades | Format::Pades => {
                let attrs = cms::signed_attrs(
                    &e.der,
                    &d.digest,
                    p.format == Format::Pades,
                    ::time::OffsetDateTime::now_utc(),
                );
                let s = signer.sign(Some(&attrs), &p.hash.digest(&attrs))?;
                let content = if p.attached { d.content.as_deref() } else { None };
                cms::signed_data(&e.der, p.hash, e.cert.key_algorithm, &attrs, &s, content)
                    .map_err(SignError::Other)?
            }
        };
        signatures.push(Signature { name: d.name.clone(), signature: B64.encode(sig) });
    }
    Ok(SignResult { certificate: e.cert.clone(), format: p.format, hash: p.hash, signatures })
}

fn find_key(s: &Session, e: &Entry) -> Result<ObjectHandle, SignError> {
    let class = Attribute::Class(ObjectClass::PRIVATE_KEY);
    if !e.key_id.is_empty()
        && let Some(k) = s.find_objects(&[class.clone(), Attribute::Id(e.key_id.clone())])?.first()
    {
        return Ok(*k);
    }
    // Kimlik eşleşmiyorsa yalnızca tek anahtar varsa güvenle seçilebilir.
    match s.find_objects(&[class])?[..] {
        [k] => Ok(k),
        _ => Err(SignError::Other("Sertifikanın özel anahtarı token'da bulunamadı.".into())),
    }
}

struct Signer<'a> {
    session: &'a Session,
    key: ObjectHandle,
    entry: &'a Entry,
    hash: Hash,
    mechs: Vec<MechanismType>,
    /// Anahtar her imzada yeniden PIN istiyorsa (CKA_ALWAYS_AUTHENTICATE) kullanılacak PIN.
    reauth: Option<Option<&'a AuthPin>>,
}

impl Signer<'_> {
    fn sign(&self, message: Option<&[u8]>, digest: &[u8]) -> Result<Vec<u8>, SignError> {
        let (combined, combined_type) = match self.hash {
            Hash::Sha256 => (Mechanism::Sha256RsaPkcs, MechanismType::SHA256_RSA_PKCS),
            Hash::Sha384 => (Mechanism::Sha384RsaPkcs, MechanismType::SHA384_RSA_PKCS),
            Hash::Sha512 => (Mechanism::Sha512RsaPkcs, MechanismType::SHA512_RSA_PKCS),
        };
        let rsa = self.entry.cert.key_algorithm == KeyAlg::Rsa;
        let has_plain = self.mechs.contains(&MechanismType::RSA_PKCS);
        let use_combined =
            self.mechs.contains(&combined_type) && (!has_plain || self.reauth.is_some());

        let (mech, data) = match (rsa, message) {
            (true, Some(m)) if use_combined => (combined, m.to_vec()),
            (true, _) if has_plain => (Mechanism::RsaPkcs, cms::digest_info(self.hash, digest)),
            (true, _) => {
                let h = self.hash.name();
                return Err(SignError::Other(format!("Token {h} ile RSA imzayı desteklemiyor.")));
            }
            // Özet eğriden uzunsa en anlamlı baytları kullanılır (FIPS 186-5).
            (false, _) => {
                let n = digest.len().min(self.entry.curve_len);
                (Mechanism::Ecdsa, digest[..n].to_vec())
            }
        };
        let s = self.session;
        let sig = match self.reauth {
            None => s.sign(&mech, self.key, &data)?,
            Some(pin) => {
                s.sign_init(&mech, self.key)?;
                s.login(UserType::ContextSpecific, pin)?;
                s.sign_update(&data)?;
                s.sign_final()?
            }
        };
        if rsa { Ok(sig) } else { cms::ecdsa_der(&sig).map_err(SignError::Other) }
    }
}

fn p11(e: P11Error) -> String {
    match e {
        P11Error::Pkcs11(RvError::TokenNotPresent | RvError::DeviceRemoved, _) => {
            "Token çıkarılmış.".into()
        }
        e => e.to_string(),
    }
}

// ---------- donanım görünümü ----------

#[derive(Clone, Debug, PartialEq)]
pub struct Reader {
    pub name: String,
    pub atr: Option<String>,
}

/// PC/SC okuyucuları (USB ve sürücüsü kurulu Bluetooth okuyucular).
pub fn readers() -> Result<Vec<Reader>, String> {
    let ctx = match pcsc::Context::establish(pcsc::Scope::User) {
        Ok(c) => c,
        // Windows, hiç okuyucu yokken akıllı kart hizmetini durdurur.
        Err(pcsc::Error::NoService | pcsc::Error::ServiceStopped) if cfg!(windows) => {
            return Ok(vec![]);
        }
        Err(e) => return Err(e.to_string()),
    };
    let names = match ctx.list_readers_owned() {
        Ok(n) if n.is_empty() => return Ok(vec![]),
        Ok(n) => n,
        Err(pcsc::Error::NoReadersAvailable) => return Ok(vec![]),
        Err(e) => return Err(e.to_string()),
    };
    let mut states: Vec<_> =
        names.into_iter().map(|n| pcsc::ReaderState::new(n, pcsc::State::UNAWARE)).collect();
    ctx.get_status_change(Duration::ZERO, &mut states).map_err(|e| e.to_string())?;
    let reader = |s: &pcsc::ReaderState| Reader {
        name: s.name().to_string_lossy().into_owned(),
        atr: s.event_state().contains(pcsc::State::PRESENT).then(|| hex::encode_upper(s.atr())),
    };
    Ok(states.iter().map(reader).collect())
}

#[derive(Clone, Debug)]
pub struct UsbDevice {
    pub vendor: String,
    pub product: String,
    pub id: String,
    /// Cihaz tanındı fakat sürücüsü kurulu değil.
    pub missing_driver: Option<String>,
}

pub fn usb_devices(installed: &[Installed]) -> Vec<UsbDevice> {
    use nusb::MaybeFuture;
    let Ok(list) = nusb::list_devices().wait() else { return vec![] };
    list.filter_map(|d| {
        let vid = format!("{:04x}", d.vendor_id());
        let v = catalog::CATALOG.usb.iter().find(|u| u.vid == vid)?;
        let have = v.drivers.is_empty()
            || v.drivers.iter().any(|x| installed.iter().any(|i| i.vendor == *x));
        Some(UsbDevice {
            vendor: v.name.clone(),
            product: d.product_string().unwrap_or("").into(),
            id: format!("{vid}:{:04x}", d.product_id()),
            missing_driver: (!have).then(|| v.drivers.join(" / ")),
        })
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_malformed_requests() {
        for v in [
            json!({"documents": []}),
            json!({"documents": [{"name": "a"}]}),
            json!({"documents": [{"name": "a", "content": "AA==", "digest": "AA=="}]}),
            json!({"documents": [{"name": "a", "digest": "AA=="}]}),
            json!({"documents": [{"name": "\u{202e}", "content": "AA=="}]}),
            json!({"documents": [{"name": "a", "content": "AA=="}], "format": "raw", "attached": true}),
        ] {
            let p: SignParams = serde_json::from_value(v).unwrap();
            assert_eq!(prepare(&p).unwrap_err().code, "invalid_request");
        }
    }

    #[test]
    fn strips_direction_overrides() {
        assert_eq!(clean("fatura\u{202e}fdp.exe\n"), "faturafdp.exe");
    }
}
