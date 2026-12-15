# SignMate

Web sitelerinin, bilgisayarınızdaki USB ya da Bluetooth e-imza token'ı ile belge imzalatmasını
sağlayan masaüstü ajanı. Rust ile yazılmıştır; Windows, macOS ve Linux'ta çalışır.

*A desktop agent that lets web pages request electronic signatures from USB and Bluetooth
tokens. The interface is available in Turkish and English.*

- Bildirim alanında (sağ altta, saatin yanında) simgesi durur; tüm ayarlar penceresinden yapılır.
- Her site için izin, her imza için onay ve PIN ister. PIN tarayıcıya hiç gitmez.
- TÜBİTAK AKİS, SafeNet eToken, Thales IDPrime, SafeSign, CardOS, Feitian, Bit4id, Certum,
  Rutoken, YubiKey, OpenSC ve benzeri 42 sürücü ailesini kendiliğinden bulur.
  Listede olmayan PKCS#11 sürücüsü elle eklenebilir.
- Ham imza, CAdES-BES (ayrık/bütünleşik) ve PDF'e gömülmeye uygun CMS (PAdES) üretir.

## Kurulum

[Releases](../../releases) sayfasından sisteminize uygun dosyayı indirin:

| Sistem | Dosya |
|---|---|
| Windows 10/11 | `…-windows-x64-setup.exe` (ARM için `arm64`) |
| Windows, yalnızca 32 bit token sürücüsü varsa | `…-windows-x86-setup.exe` |
| macOS 11+ (Apple Silicon ve Intel) | `…-macos-universal.dmg` |
| Debian/Ubuntu | `…-linux-x64.deb` ya da `arm64` |
| Diğer Linux | `…-linux-….tar.gz` (`pcscd` ve `libayatana-appindicator3` gerekir) |

Token'ınızın **üretici sürücüsü ayrıca kurulu olmalıdır**. SignMate sürücü dağıtmaz; eksikse
Durum sekmesinde hangisinin gerektiğini söyler.

Paketler kod imzalama sertifikasıyla imzalı değildir; Windows SmartScreen ve macOS Gatekeeper
ilk açılışta uyarır. İndirdiğiniz dosyayı `SHA256SUMS` ile doğrulayabilirsiniz.

Windows simgeyi gizliyorsa saatin yanındaki **^** okuna basıp SignMate'i görev çubuğuna sürükleyin.
GNOME'da tepsi simgesi için *AppIndicator* eklentisi gerekir; yoksa ayarlar penceresi doğrudan açılır.

## Bluetooth

Bluetooth üzerinden akıllı kart için üreticiler arasında ortak bir standart yoktur. SignMate bu
yüzden cihaza doğrudan bağlanmaz: token'ı ya da okuyucuyu işletim sisteminden eşleyip üreticinin
sürücüsünü kurduğunuzda cihaz PC/SC okuyucusu olarak görünür ve USB token gibi kullanılır.
Bluetooth sekmesi çevredeki cihazları bulur, bilinen imza okuyucularını tanır ve hazır olup
olmadıklarını gösterir. Masaüstü sürücüsü olmayan Bluetooth cihazlar kullanılamaz.

## Web sitesine ekleme

[`sdk/signmate.js`](sdk/signmate.js) dosyasını sitenize koyun:

```html
<script src="/signmate.js"></script>
<script>
  const sm = new SignMate();

  async function imzala(dosya) {
    if (!(await sm.available())) return alert("SignMate'i kurun ya da başlatın.");
    try {
      const { signatures, certificate } = await sm.sign({
        documents: [await SignMate.document(dosya.name, dosya)],
        format: "cades",
      });
      // signatures[0].signature: base64 .p7s
    } catch (e) {
      if (e.code !== "cancelled") alert(e.message);
    }
  }
</script>
```

Siteniz `https` olmalıdır. Chrome ve Edge, sayfanın yerel ajana bağlanması için kullanıcıdan bir
kez izin ister. Safari `http://127.0.0.1` adresini engeller; kullanıcı Genel sekmesinden yerel
HTTPS'i açıp sertifikayı güvenilir yapmalıdır.

### API

Adres `http://127.0.0.1:47821`. Yöntemler `POST /v1/<yöntem>` ile ya da `/v1/ws` WebSocket'i
üzerinden `{"id", "method", "params"}` iletisiyle çağrılır.

| Yöntem | Açıklama |
|---|---|
| `GET /v1/status` | `{name, version, api}`; izin gerektirmez |
| `certificates` | Token'daki imza sertifikaları |
| `sign` | Onay ve PIN penceresini açar, imzaları döndürür |

`sign` parametreleri:

| Alan | Değer |
|---|---|
| `documents` | 1–100 öğe: `{name, content}` ya da `{name, digest}` (base64) |
| `format` | `cades` (varsayılan), `pades`, `raw` |
| `hash` | `SHA-256` (varsayılan), `SHA-384`, `SHA-512` |
| `attached` | `true` ise içerik CAdES dosyasına gömülür |
| `certificateId` | Yalnızca bu sertifikayla imzalansın |

- `digest` gönderirseniz kullanıcı içeriği göremez ve pencerede uyarılır; mümkünse `content` kullanın.
- `pades`, PDF'in `ByteRange` özeti için gömülmeye hazır ayrık CMS üretir. PDF'i hazırlamak ve
  imzayı yerleştirmek sunucunuzun işidir.
- `raw`, XAdES gibi biçimleri sunucuda kurmak içindir. RSA için PKCS#1 v1.5, EC için DER kodlu ECDSA döner.
- Zaman damgası (CAdES-T ve üstü) ile sertifika zinciri/iptal denetimi yapılmaz; sunucuda ekleyin.
- İmzayı ve sertifikayı **mutlaka sunucuda doğrulayın**.

Hata kodları: `denied`, `cancelled`, `timeout`, `busy`, `invalid_request`, `driver_crashed`,
`origin_required`, `unknown_method`, `internal`; istemci ayrıca `unavailable` üretir.
WebSocket, token takılıp çıkarıldığında `{"event": "tokensChanged"}` yollar.

## Güvenlik

- Sunucu yalnızca `127.0.0.1`'i dinler; `Host` denetimi DNS rebinding'i, `Origin` denetimi izinsiz siteleri engeller.
- Üretici sürücüleri ajanın içinde değil, her iş için açılan ayrı süreçte yüklenir. PIN o sürecin dışına çıkmaz ve saklanmaz.
- `Origin` başlığını tarayıcı koyar. Bilgisayarda zaten çalışan bir program onu taklit edebilir;
  yine de sizin onayınız ve PIN'iniz olmadan imza atamaz.
- Ayarlar ve imza günlüğü kullanıcı klasöründedir. Günlük; zaman, site, belge adı ve sertifika sahibini tutar, kapatılabilir.

## Derleme

Rust 1.95+ gerekir.

```sh
cargo build --release
cargo test
```

- **Windows:** Visual Studio Build Tools (C++).
- **Debian/Ubuntu:** `libgtk-3-dev libayatana-appindicator3-dev libpcsclite-dev libdbus-1-dev libudev-dev libxkbcommon-dev`
- **macOS:** Xcode komut satırı araçları; paket için `packaging/macos.sh`.

Gerçek PKCS#11 imzasını OpenSSL ile doğrulayan test SoftHSM ister:

```sh
SOFTHSM2_CONF=… SIGNMATE_TEST_MODULE=/usr/lib/softhsm/libsofthsm2.so cargo test -- --ignored
```

Yeni bir token eklemek için [`assets/catalog.json`](assets/catalog.json) dosyasına sürücü adını yazmak yeterlidir.

## Lisans

[MIT](LICENSE)
