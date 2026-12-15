//! CAdES-BES (CMS SignedData) üretimi. İmza dışarıda (token'da) atıldığı için
//! yapı doğrudan DER olarak kurulur.

use sha2::{Digest as _, Sha256, Sha384, Sha512};
use x509_parser::prelude::{FromDer, X509Certificate};

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize, Default)]
pub enum Hash {
    #[default]
    #[serde(rename = "SHA-256")]
    Sha256,
    #[serde(rename = "SHA-384")]
    Sha384,
    #[serde(rename = "SHA-512")]
    Sha512,
}

impl Hash {
    pub fn digest(self, d: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => Sha256::digest(d).to_vec(),
            Hash::Sha384 => Sha384::digest(d).to_vec(),
            Hash::Sha512 => Sha512::digest(d).to_vec(),
        }
    }
    pub fn len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Hash::Sha256 => "SHA-256",
            Hash::Sha384 => "SHA-384",
            Hash::Sha512 => "SHA-512",
        }
    }
    /// 2.16.840.1.101.3.4.2.{1,2,3}
    fn oid(self) -> Vec<u8> {
        let last = match self {
            Hash::Sha256 => 1,
            Hash::Sha384 => 2,
            Hash::Sha512 => 3,
        };
        tlv(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last])
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum KeyAlg {
    Rsa,
    Ec,
}

const NULL: &[u8] = &[0x05, 0x00];
const OID_DATA: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1];
const OID_SIGNED_DATA: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
const OID_CONTENT_TYPE: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 3];
const OID_MESSAGE_DIGEST: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 4];
const OID_SIGNING_TIME: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 5];
/// id-aa-signingCertificateV2 (1.2.840.113549.1.9.16.2.47)
const OID_SIGNING_CERT_V2: &[u8] = &[0x06, 11, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 2, 47];
const OID_RSA: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];

pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = body.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let b = n.to_be_bytes();
        let b = &b[b.iter().position(|x| *x != 0).unwrap()..];
        v.push(0x80 | b.len() as u8);
        v.extend(b);
    }
    v.extend(body);
    v
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn attr(oid: &[u8], value: &[u8]) -> Vec<u8> {
    seq(&[oid, &tlv(0x31, value)])
}

/// RSASSA-PKCS1-v1_5 için DigestInfo (CKM_RSA_PKCS girdisi).
pub fn digest_info(h: Hash, digest: &[u8]) -> Vec<u8> {
    seq(&[&seq(&[&h.oid(), NULL]), &tlv(0x04, digest)])
}

/// PKCS#11'in ham `r || s` çıktısını DER `ECDSA-Sig-Value` yapısına çevirir.
pub fn ecdsa_der(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err("geçersiz ECDSA imzası".into());
    }
    let int = |b: &[u8]| {
        let start = b.iter().position(|x| *x != 0).unwrap_or(b.len() - 1);
        let mut v = b[start..].to_vec();
        if v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        tlv(0x02, &v)
    };
    let (r, s) = raw.split_at(raw.len() / 2);
    Ok(seq(&[&int(r), &int(s)]))
}

/// İmzalanacak öznitelikler, SET OF (0x31) olarak kodlanmış. İmza bunun özeti üzerine atılır.
///
/// `pades`: PDF içine gömülecek imzalarda signing-time özniteliği yasaktır (ETSI EN 319 142-1).
pub fn signed_attrs(
    cert_der: &[u8],
    digest: &[u8],
    pades: bool,
    now: time::OffsetDateTime,
) -> Vec<u8> {
    // ESSCertIDv2 içindeki varsayılan özet SHA-256'dır; DEFAULT değer DER'de yazılmaz.
    let ess_id = seq(&[&tlv(0x04, &Sha256::digest(cert_der))]);
    let mut attrs = vec![
        attr(OID_CONTENT_TYPE, OID_DATA),
        attr(OID_MESSAGE_DIGEST, &tlv(0x04, digest)),
        attr(OID_SIGNING_CERT_V2, &seq(&[&seq(&[&ess_id])])),
    ];
    if !pades {
        attrs.push(attr(OID_SIGNING_TIME, &der_time(now)));
    }
    attrs.sort(); // DER: SET OF öğeleri sıralı olmalı
    tlv(0x31, &attrs.concat())
}

/// RFC 5652 §11.3: 2050'ye kadar UTCTime, sonrası GeneralizedTime.
fn der_time(t: time::OffsetDateTime) -> Vec<u8> {
    let t = t.to_offset(time::UtcOffset::UTC);
    let rest = format!(
        "{:02}{:02}{:02}{:02}{:02}Z",
        u8::from(t.month()), t.day(), t.hour(), t.minute(), t.second()
    );
    if t.year() < 2050 {
        tlv(0x17, format!("{:02}{rest}", t.year() % 100).as_bytes())
    } else {
        tlv(0x18, format!("{:04}{rest}", t.year()).as_bytes())
    }
}

/// `content` verilirse imza içeriği de taşır (attached), verilmezse ayrık (detached) olur.
pub fn signed_data(
    cert_der: &[u8],
    h: Hash,
    alg: KeyAlg,
    attrs: &[u8],
    signature: &[u8],
    content: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| e.to_string())?;
    let version = tlv(0x02, &[1]);
    let digest_alg = seq(&[&h.oid()]);
    let sig_alg = match alg {
        KeyAlg::Rsa => seq(&[OID_RSA, NULL]),
        // ecdsa-with-SHA{256,384,512}: 1.2.840.10045.4.3.{2,3,4}
        KeyAlg::Ec => {
            let n = match h {
                Hash::Sha256 => 2,
                Hash::Sha384 => 3,
                Hash::Sha512 => 4,
            };
            seq(&[&tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, n])])
        }
    };
    let mut attrs_implicit = attrs.to_vec();
    attrs_implicit[0] = 0xa0; // [0] IMPLICIT

    let signer = seq(&[
        &version,
        &seq(&[cert.tbs_certificate.issuer.as_raw(), &tlv(0x02, cert.raw_serial())]),
        &digest_alg,
        &attrs_implicit,
        &sig_alg,
        &tlv(0x04, signature),
    ]);
    let encap = match content {
        Some(c) => seq(&[OID_DATA, &tlv(0xa0, &tlv(0x04, c))]),
        None => seq(&[OID_DATA]),
    };
    let sd = seq(&[
        &version,
        &tlv(0x31, &digest_alg),
        &encap,
        &tlv(0xa0, cert_der),
        &tlv(0x31, &signer),
    ]);
    Ok(seq(&[OID_SIGNED_DATA, &tlv(0xa0, &sd)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_lengths() {
        assert_eq!(tlv(4, &[0; 127])[..2], [4, 127]);
        assert_eq!(tlv(4, &[0; 128])[..3], [4, 0x81, 128]);
        assert_eq!(tlv(4, &[0; 256])[..4], [4, 0x82, 1, 0]);
    }

    #[test]
    fn ecdsa_integers_are_minimal_and_positive() {
        assert_eq!(ecdsa_der(&[0, 1, 0x80, 0]).unwrap(), [0x30, 8, 2, 1, 1, 2, 3, 0, 0x80, 0]);
        assert_eq!(ecdsa_der(&[0, 0, 0, 5]).unwrap(), [0x30, 6, 2, 1, 0, 2, 1, 5]);
        assert!(ecdsa_der(&[1, 2, 3]).is_err());
    }

    #[test]
    fn sha256_digest_info_prefix() {
        // RFC 8017 §9.2 not 1
        let p = hex::decode("3031300d060960864801650304020105000420").unwrap();
        assert_eq!(digest_info(Hash::Sha256, &[7; 32])[..19], p[..]);
    }

    #[test]
    fn pades_omits_signing_time() {
        let t = time::OffsetDateTime::UNIX_EPOCH;
        let has = |v: Vec<u8>| v.windows(OID_SIGNING_TIME.len()).any(|w| w == OID_SIGNING_TIME);
        assert!(has(signed_attrs(b"x", &[0; 32], false, t)));
        assert!(!has(signed_attrs(b"x", &[0; 32], true, t)));
    }
}
