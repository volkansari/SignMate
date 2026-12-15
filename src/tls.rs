//! Safari gibi http://127.0.0.1'i engelleyen tarayıcılar için yerel HTTPS sertifikası.
//! CA değildir: güvenilir yapılsa bile yalnızca localhost için geçerlidir.

use crate::config;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair};
use std::{fs, path::PathBuf, time::Duration};

pub fn cert_path() -> PathBuf {
    config::dir().join("localhost-cert.pem")
}

/// (sertifika, anahtar) PEM; yoksa ya da eskimişse üretir.
pub fn ensure() -> Result<(Vec<u8>, Vec<u8>), String> {
    let (cp, kp) = (cert_path(), config::dir().join("localhost-key.pem"));
    let fresh = fs::metadata(&cp)
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().unwrap_or_default() < Duration::from_secs(700 * 86400));
    if fresh && let (Ok(c), Ok(k)) = (fs::read(&cp), fs::read(&kp)) {
        return Ok((c, k));
    }
    let (c, k) = generate().map_err(|e| e.to_string())?;
    config::write_private(&kp, k.as_bytes()).map_err(|e| e.to_string())?;
    config::write_private(&cp, c.as_bytes()).map_err(|e| e.to_string())?;
    Ok((c.into_bytes(), k.into_bytes()))
}

fn generate() -> Result<(String, String), rcgen::Error> {
    let mut p = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])?;
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::days(1);
    p.not_after = now + time::Duration::days(800); // Apple üst sınırı 825 gün
    p.distinguished_name.push(DnType::CommonName, "SignMate localhost");
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate()?;
    Ok((p.self_signed(&key)?.pem(), key.serialize_pem()))
}
