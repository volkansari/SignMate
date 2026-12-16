/// CAdES-BES (CMS SignedData) üretimi; masaüstü ajanındaki src/cms.rs ile aynı yapı.
library;

import 'dart:typed_data';

import 'package:crypto/crypto.dart' as c;

enum Hash {
  sha256('SHA-256', c.sha256, 32, 1),
  sha384('SHA-384', c.sha384, 48, 2),
  sha512('SHA-512', c.sha512, 64, 3);

  const Hash(this.label, this._hash, this.size, this._id);
  final String label;
  final c.Hash _hash;
  final int size;
  final int _id;

  Uint8List digest(List<int> d) => Uint8List.fromList(_hash.convert(d).bytes);
  Uint8List get oid => _oid([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, _id]);

  /// ecdsa-with-SHA{256,384,512}
  Uint8List get ecdsaOid => _oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, _id + 1]);
}

Uint8List tlv(int tag, List<int> body) {
  final b = BytesBuilder(copy: false)..addByte(tag);
  final n = body.length;
  if (n < 0x80) {
    b.addByte(n);
  } else {
    final len = <int>[];
    for (var x = n; x > 0; x >>= 8) {
      len.insert(0, x & 0xff);
    }
    b
      ..addByte(0x80 | len.length)
      ..add(len);
  }
  b.add(body);
  return b.takeBytes();
}

Uint8List _cat(List<List<int>> parts) {
  final b = BytesBuilder(copy: false);
  parts.forEach(b.add);
  return b.takeBytes();
}

Uint8List _oid(List<int> b) => tlv(0x06, b);
Uint8List _pkcs(List<int> b) => _oid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, ...b]);
Uint8List _seq(List<List<int>> parts) => tlv(0x30, _cat(parts));
Uint8List _attr(List<int> oid, List<int> value) => _seq([oid, tlv(0x31, value)]);

final _null = [0x05, 0x00];
final _data = _pkcs([7, 1]);
final _signedData = _pkcs([7, 2]);
final _contentType = _pkcs([9, 3]);
final _messageDigest = _pkcs([9, 4]);
final _signingTime = _pkcs([9, 5]);
final _signingCertV2 = _pkcs([9, 16, 2, 47]);
final _rsa = _pkcs([1, 1]);

/// İmzalanacak öznitelikler (SET OF). PAdES'te signing-time yasaktır (EN 319 142-1).
Uint8List signedAttrs(Uint8List cert, List<int> digest, {required bool pades, required DateTime now}) {
  final essId = _seq([tlv(0x04, Hash.sha256.digest(cert))]);
  final attrs = [
    _attr(_contentType, _data),
    _attr(_messageDigest, tlv(0x04, digest)),
    _attr(_signingCertV2, _seq([_seq([essId])])),
    if (!pades) _attr(_signingTime, _time(now)),
  ]..sort(_compare); // DER: SET OF sıralı olmalı
  return tlv(0x31, _cat(attrs));
}

int _compare(Uint8List a, Uint8List b) {
  for (var i = 0; i < a.length && i < b.length; i++) {
    if (a[i] != b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/// RFC 5652 §11.3: 2050'ye kadar UTCTime, sonrası GeneralizedTime.
Uint8List _time(DateTime t) {
  final u = t.toUtc();
  String p(int n, [int w = 2]) => n.toString().padLeft(w, '0');
  final rest = '${p(u.month)}${p(u.day)}${p(u.hour)}${p(u.minute)}${p(u.second)}Z';
  return u.year < 2050
      ? tlv(0x17, '${p(u.year % 100)}$rest'.codeUnits)
      : tlv(0x18, '${p(u.year, 4)}$rest'.codeUnits);
}

/// `content` verilirse içerik imza dosyasına gömülür.
Uint8List signedData({
  required Uint8List cert,
  required bool rsa,
  required Hash hash,
  required Uint8List attrs,
  required Uint8List signature,
  Uint8List? content,
}) {
  final version = tlv(0x02, [1]);
  final digestAlg = _seq([hash.oid]);
  final implicit = Uint8List.fromList(attrs)..[0] = 0xa0;
  final signer = _seq([
    version,
    _issuerAndSerial(cert),
    digestAlg,
    implicit,
    rsa ? _seq([_rsa, _null]) : _seq([hash.ecdsaOid]),
    tlv(0x04, signature),
  ]);
  return _seq([
    _signedData,
    tlv(
        0xa0,
        _seq([
          version,
          tlv(0x31, digestAlg),
          content == null ? _seq([_data]) : _seq([_data, tlv(0xa0, tlv(0x04, content))]),
          tlv(0xa0, cert),
          tlv(0x31, signer),
        ])),
  ]);
}

/// Sertifikadaki baytlarıyla birebir alınır (yeniden kodlanmaz).
Uint8List _issuerAndSerial(Uint8List cert) {
  final tbs = _children(_children(cert)[0]);
  final i = tbs[0][0] == 0xa0 ? 1 : 0; // [0] version
  return _seq([tbs[i + 2], tbs[i]]);
}

List<Uint8List> _children(Uint8List der) {
  (int, int) header(int at) {
    final l = der[at + 1];
    if (l < 0x80) return (at + 2, l);
    var n = 0;
    for (var k = 0; k < (l & 0x7f); k++) {
      n = (n << 8) | der[at + 2 + k];
    }
    return (at + 2 + (l & 0x7f), n);
  }

  final (start, size) = header(0);
  final out = <Uint8List>[];
  for (var p = start; p < start + size;) {
    final (body, n) = header(p);
    out.add(Uint8List.sublistView(der, p, body + n));
    p = body + n;
  }
  return out;
}
