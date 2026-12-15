//! SoftHSM ile gerçek PKCS#11 imzası; sonuç OpenSSL ile doğrulanır.
//!
//! SIGNMATE_TEST_MODULE=<softhsm2 kütüphanesi> SOFTHSM2_CONF=<...> cargo test -- --ignored

use crate::{cms::Hash, config::Config, proto::*, token};
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    mechanism::Mechanism,
    object::{Attribute, AttributeType, CertificateType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
    types::AuthPin,
};
use std::{path::Path, process::Command};

const PIN: &str = "1234";

/// rcgen'in sertifikayı token anahtarıyla imzalamasını sağlar.
struct TokenKey<'a> {
    s: &'a Session,
    key: ObjectHandle,
    public: Vec<u8>,
    rsa: bool,
}

impl rcgen::PublicKeyData for TokenKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        if self.rsa { &rcgen::PKCS_RSA_SHA256 } else { &rcgen::PKCS_ECDSA_P256_SHA256 }
    }
}

impl rcgen::SigningKey for TokenKey<'_> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(if self.rsa {
            self.s.sign(&Mechanism::Sha256RsaPkcs, self.key, msg).unwrap()
        } else {
            let raw = self.s.sign(&Mechanism::Ecdsa, self.key, &Hash::Sha256.digest(msg)).unwrap();
            crate::cms::ecdsa_der(&raw).unwrap()
        })
    }
}

fn provision(module: &Path) {
    let ctx = Pkcs11::new(module).unwrap();
    ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)).unwrap();
    let slot = ctx.get_all_slots().unwrap()[0];
    let so = AuthPin::from("so-pin".to_owned());
    ctx.init_token(slot, &so, "SignMate test").unwrap();
    let slot = ctx.get_slots_with_initialized_token().unwrap()[0];
    {
        let s = ctx.open_rw_session(slot).unwrap();
        s.login(UserType::So, Some(&so)).unwrap();
        s.init_pin(&AuthPin::from(PIN.to_owned())).unwrap();
    }
    let s = ctx.open_rw_session(slot).unwrap();
    s.login(UserType::User, Some(&AuthPin::from(PIN.to_owned()))).unwrap();
    for rsa in [true, false] {
        let id = vec![rsa as u8 + 1];
        let (mech, mut public) = if rsa {
            (
                Mechanism::RsaPkcsKeyPairGen,
                vec![
                    Attribute::ModulusBits(2048.into()),
                    Attribute::PublicExponent(vec![1, 0, 1]),
                ],
            )
        } else {
            // prime256v1
            let oid = hex::decode("06082a8648ce3d030107").unwrap();
            (Mechanism::EccKeyPairGen, vec![Attribute::EcParams(oid)])
        };
        public.extend([Attribute::Token(true), Attribute::Verify(true), Attribute::Id(id.clone())]);
        let private = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Sign(true),
            Attribute::Id(id.clone()),
        ];
        let (pk, key) = s.generate_key_pair(&mech, &public, &private).unwrap();
        let int = |b: Vec<u8>| {
            let pad = b[0] & 0x80 != 0;
            crate::cms::tlv(2, &[if pad { vec![0] } else { vec![] }, b].concat())
        };
        let public = if rsa {
            let a = s.get_attributes(pk, &[AttributeType::Modulus]).unwrap();
            let [Attribute::Modulus(n)] = &a[..] else { panic!() };
            crate::cms::tlv(0x30, &[int(n.clone()), int(vec![1, 0, 1])].concat())
        } else {
            let a = s.get_attributes(pk, &[AttributeType::EcPoint]).unwrap();
            let [Attribute::EcPoint(p)] = &a[..] else { panic!() };
            p[2..].to_vec() // OCTET STRING başlığı
        };
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.distinguished_name.push(
            rcgen::DnType::CommonName,
            if rsa { "Şule Öğüt RSA" } else { "Şule Öğüt EC" },
        );
        p.key_usages = vec![rcgen::KeyUsagePurpose::ContentCommitment];
        let cert = p.self_signed(&TokenKey { s: &s, key, public, rsa }).unwrap();
        s.create_object(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Subject(vec![0x30, 0]),
            Attribute::Id(id),
            Attribute::Value(cert.der().to_vec()),
        ])
        .unwrap();
    }
}

fn openssl(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("openssl").current_dir(dir).args(args).output().unwrap();
    let text = [o.stdout, o.stderr].map(|b| String::from_utf8_lossy(&b).into_owned()).concat();
    assert!(o.status.success(), "openssl {args:?}: {text}");
    text
}

#[test]
#[ignore = "SoftHSM ve openssl gerektirir"]
fn signs_and_openssl_verifies() {
    let module = std::path::PathBuf::from(std::env::var_os("SIGNMATE_TEST_MODULE").unwrap());
    provision(&module);
    let dir = std::env::temp_dir().join(format!("signmate-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config { custom_modules: vec![module], ..Default::default() };
    let scan = token::scan(&cfg);
    assert_eq!(scan.entries.len(), 2, "{:?}", scan.modules);

    let content = b"imzalanacak belge \xc4\x9f";
    std::fs::write(dir.join("doc"), content).unwrap();
    let pin = AuthPin::from(PIN.to_owned());

    for e in &scan.entries {
        assert!(e.cert.subject.starts_with("Şule Öğüt"));
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            e.cert.certificate.as_bytes().chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n"));
        std::fs::write(dir.join("cert.pem"), pem).unwrap();
        std::fs::write(dir.join("pub.pem"), openssl(&dir, &["x509", "-in", "cert.pem", "-pubkey", "-noout"])).unwrap();

        for hash in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
            for (format, attached, by_digest) in [
                (Format::Raw, false, false),
                (Format::Raw, false, true),
                (Format::Cades, false, false),
                (Format::Cades, true, false),
                (Format::Pades, false, true),
            ] {
                let params = SignParams {
                    documents: vec![Document {
                        name: "doc".into(),
                        content: (!by_digest).then(|| B64.encode(content)),
                        digest: by_digest.then(|| B64.encode(hash.digest(content))),
                    }],
                    format,
                    hash,
                    attached,
                    certificate_id: None,
                };
                let docs = token::prepare(&params).unwrap();
                let r = token::sign(e, Some(&pin), &params, &docs).unwrap();
                std::fs::write(dir.join("sig"), B64.decode(&r.signatures[0].signature).unwrap()).unwrap();
                if format == Format::Raw {
                    // P-256 + SHA-384/512: özet kısaltma kuralını da sınar
                    let h = format!("-{}", hash.name().replace('-', "").to_lowercase());
                    openssl(&dir, &["dgst", &h, "-verify", "pub.pem", "-signature", "sig", "doc"]);
                } else {
                    let mut args = vec!["cms", "-verify", "-binary", "-inform", "DER", "-in", "sig",
                        "-CAfile", "cert.pem", "-purpose", "any", "-cades", "-out", "out"];
                    if !attached {
                        args.extend(["-content", "doc"]);
                    }
                    openssl(&dir, &args);
                    assert_eq!(std::fs::read(dir.join("out")).unwrap(), content);
                }
            }
        }
        let params = SignParams {
            documents: vec![Document { name: "doc".into(), content: Some("AA==".into()), digest: None }],
            format: Format::Raw,
            hash: Hash::Sha256,
            attached: false,
            certificate_id: None,
        };
        let bad = AuthPin::from("9999".to_owned());
        let r = token::sign(e, Some(&bad), &params, &token::prepare(&params).unwrap());
        assert!(matches!(r, Err(token::SignError::WrongPin)), "{r:?}");
    }
    let _ = std::fs::remove_dir_all(dir);
    prompt_signs_with_keyboard(&cfg);
}

/// İmza penceresini görünmez bir egui bağlamında klavyeyle sürer.
fn prompt_signs_with_keyboard(cfg: &Config) {
    use crate::ui::prompt::SignUi;
    use eframe::egui::{Context, Event, Key, Modifiers, RawInput};

    let params: SignParams =
        serde_json::from_value(serde_json::json!({"documents": [{"name": "a.txt", "content": "AA=="}]}))
            .unwrap();
    let docs = token::prepare(&params).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let mut ui = SignUi::new("https://ornek.gov.tr".into(), params, docs, cfg, tx);
    let ctx = Context::default();
    let mut frame = |events: Vec<Event>| {
        let input = RawInput { events, focused: true, ..Default::default() };
        ctx.run_ui(input, |u| ui.show(u)).textures_delta.clear();
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let key = |pressed| Event::Key {
        key: Key::Enter,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: Modifiers::NONE,
    };
    // Önce yanlış, sonra doğru PIN; yanlış PIN pencereyi kapatmamalı.
    for pin in ["9999", PIN] {
        for _ in 0..40 {
            frame(vec![]);
        }
        assert!(rx.try_recv().is_err());
        frame(vec![Event::Text(pin.into())]);
        frame(vec![key(true), key(false)]);
    }
    for _ in 0..60 {
        frame(vec![]);
        if let Ok(reply) = rx.try_recv() {
            // Süreçler arası biçimden de geçir
            let json = serde_json::to_string(&reply).unwrap();
            let Reply::Signed(r) = serde_json::from_str(&json).unwrap() else { panic!("{json}") };
            assert_eq!(r.signatures[0].name, "a.txt");
            return;
        }
    }
    panic!("imza penceresi yanıt vermedi");
}
