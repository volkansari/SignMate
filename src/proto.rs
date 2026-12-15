//! Tarayıcı <-> ajan <-> alt süreç mesajları.

use crate::cms::{Hash, KeyAlg};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// Yalnızca imza değeri (XAdES/JWS gibi biçimleri sunucuda kurmak için).
    Raw,
    #[default]
    Cades,
    /// PDF'e gömülecek ayrık CMS (signing-time içermez).
    Pades,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Document {
    pub name: String,
    /// base64; `digest` ile birlikte verilemez.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// base64 özet değeri.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignParams {
    pub documents: Vec<Document>,
    #[serde(default)]
    pub format: Format,
    #[serde(default)]
    pub hash: Hash,
    /// Yalnızca CAdES: içeriği imza dosyasına göm.
    #[serde(default)]
    pub attached: bool,
    /// Yalnızca bu sertifika kullanılabilsin.
    #[serde(default)]
    pub certificate_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cert {
    /// Sertifikanın SHA-256 parmak izi.
    pub id: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: i64,
    pub not_after: i64,
    pub expired: bool,
    pub qualified: bool,
    pub key_algorithm: KeyAlg,
    pub token: String,
    /// base64 DER
    pub certificate: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Signature {
    pub name: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignResult {
    pub certificate: Cert,
    pub format: Format,
    pub hash: Hash,
    pub signatures: Vec<Signature>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

/// Ajanın alt sürece stdin'den yolladığı iş.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "job", rename_all = "lowercase")]
pub enum Job {
    /// Siteye izin verilsin mi?
    Consent { origin: String },
    /// Sertifikaları listele (penceresiz).
    Certs,
    Sign { origin: String, params: SignParams },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reply {
    Consent(Consent),
    Certs(Vec<Cert>),
    Signed(SignResult),
    Error(ApiError),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Consent {
    /// Ajan kapanana dek.
    Session,
    Always,
    Deny,
    Block,
}
