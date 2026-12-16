# SignMate uygulaması (Flutter)

| Platform | Token erişimi | Durum |
|---|---|---|
| Android 8+ | AKİS USB token, TÜBİTAK MA3 API ile | Gerçek token ile henüz denenmedi |
| Windows, macOS, Linux | Kurulu [SignMate ajanı](../README.md) üzerinden | Ajan çalışıyor olmalı |
| iOS | Yok | Uygulama açılır, imza atamaz: MA3 API yalnızca Java ve .NET için var |

Android sürümü ayrıca tarayıcıdaki sitelere `http://127.0.0.1:47821` üzerinden imza verir;
[`signmate.js`](../sdk/signmate.js) değişmeden çalışır. Masaüstünden farkları:

- İstek gelince bildirim çıkar; kullanıcı dokununca onay ve PIN ekranı açılır.
- WebSocket yoktur, dolayısıyla `onTokensChanged` olay üretmez.
- `raw` biçimi için `content` gerekir; yalnızca `digest` kabul edilmez.
- İstek en çok 32 MB olabilir.

## Android derlemesi

MA3 API'yi TÜBİTAK BİLGEM'den edinin (ma3.info@tubitak.gov.tr). Lisansı gereği depoya **eklemeyin**.
Dosyaları `app/android/ma3` altına (ya da `MA3_DIR` ile gösterdiğiniz klasöre) koyun:

```
libs/    MA3 paketinin lib/BENI_OKU.txt dosyasındaki "Android İmza" jar'ları
         (android-support-v4 hariç) ile gtijni, pscjni, cryptolib, Assd_api
assets/  lisans.xml
         MA3-LISANS.txt   (paketteki "MA3 API KULLANICI LISANS SOZLESMESI.txt")
```

`ma3api-*.jar` dosyalarının TÜBİTAK imzasını `jarsigner -verify` ile denetleyin.

```sh
flutter build apk --release
```

Flutter 3.24+, JDK 17 ve Android SDK 35 gerekir. Yayınlamadan önce `android/app/build.gradle`
içinde kendi imza anahtarınızı tanımlayın; Google Play için `targetSdk` değerini yükseltmeniz de gerekir.

## Testler

```sh
OPENSSL=/usr/bin/openssl flutter test
```

`OPENSSL` verilirse üretilen CAdES/PAdES imzaları OpenSSL ile doğrulanır.

Diğer platformları [`app.yml`](../.github/workflows/app.yml) iş akışı derler.
