/// İstek doğrulaması ve imza sonucu; masaüstü ajanının API'siyle uyumludur.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'cms.dart';

class ApiException implements Exception {
  ApiException(this.code, this.message);
  final String code;
  final String message;
  Map<String, Object?> toJson() => {'code': code, 'message': message};
  @override
  String toString() => message;
}

ApiException _bad(String m) => ApiException('invalid_request', m);

enum Format { cades, pades, raw }

class Document {
  Document(this.name, this.content, this.digest);
  final String name;
  final Uint8List? content;
  final Uint8List digest;
}

/// Karttaki sertifika. `info`, siteye aynen giden alanlardır.
class Cert {
  Cert(this.der, this.info);
  final Uint8List der;
  final Map<String, Object?> info;
  String get id => info['id']! as String;
  String get subject => info['subject']! as String;
  bool get expired => info['expired']! as bool;
  bool get qualified => info['qualified']! as bool;
  bool get rsa => info['keyAlgorithm'] == 'RSA';
}

/// `message`'ı karttaki anahtarla, `hash` özetiyle imzalar. ECDSA çıktısı DER'dir.
typedef Signer = Future<Uint8List> Function(Hash hash, Uint8List message);

class SignRequest {
  SignRequest(
    this.documents, {
    this.format = Format.cades,
    this.hash = Hash.sha256,
    this.attached = false,
    this.certificateId,
  });

  final List<Document> documents;
  final Format format;
  final Hash hash;
  final bool attached;
  final String? certificateId;

  factory SignRequest.parse(Object? json) {
    final o = _object(json, {'documents', 'format', 'hash', 'attached', 'certificateId'});
    final hash = Hash.values.where((h) => h.label == (o['hash'] ?? 'SHA-256')).firstOrNull;
    final format = Format.values.where((f) => f.name == (o['format'] ?? 'cades')).firstOrNull;
    if (hash == null) throw _bad('hash: ${o['hash']}');
    if (format == null) throw _bad('format: ${o['format']}');
    final attached = o['attached'] ?? false;
    if (attached is! bool) throw _bad('attached: true ya da false olmalı');
    if (attached && format != Format.cades) {
      throw _bad('attached yalnızca format=cades ile kullanılabilir');
    }
    final id = o['certificateId'];
    if (id is! String?) throw _bad('certificateId: metin olmalı');
    final docs = o['documents'];
    if (docs is! List || docs.isEmpty || docs.length > 100) {
      throw _bad('documents: 1-100 belge olmalı');
    }
    return SignRequest(
      [for (final d in docs) _document(d, hash, format, attached)],
      format: format,
      hash: hash,
      attached: attached,
      certificateId: id,
    );
  }

  static Document _document(Object? json, Hash hash, Format format, bool attached) {
    final o = _object(json, {'name', 'content', 'digest'});
    final raw = o['name'];
    if (raw is! String) throw _bad('belge adı eksik');
    final name = clean(raw);
    if (name.isEmpty) throw _bad('belge adı boş');
    Uint8List? dec(String k) {
      final v = o[k];
      if (v == null) return null;
      if (v is! String) throw _bad('$name: $k metin olmalı');
      try {
        return base64.decode(v);
      } on FormatException catch (e) {
        throw _bad('$name: base64: ${e.message}');
      }
    }

    final content = dec('content');
    final digest = dec('digest');
    if ((content == null) == (digest == null)) {
      throw _bad('$name: content ya da digest (yalnızca biri) verilmeli');
    }
    if (digest != null) {
      if (attached) throw _bad('$name: attached için content gerekir');
      // MA3 özeti kendisi hesaplar; hazır özet üzerine ham imza atılamaz.
      if (format == Format.raw) throw _bad("$name: Android'de raw için content gerekir");
      if (digest.length != hash.size) {
        throw _bad('$name: özet uzunluğu ${hash.label} ile uyuşmuyor');
      }
    }
    return Document(name, content, digest ?? hash.digest(content!));
  }

  static Map<String, Object?> _object(Object? json, Set<String> keys) {
    if (json is! Map<String, Object?>) throw _bad('nesne bekleniyordu');
    for (final k in json.keys) {
      if (!keys.contains(k)) throw _bad('bilinmeyen alan: $k');
    }
    return json;
  }

  Future<Map<String, Object?>> sign(Cert cert, Signer signer) async {
    final out = <Map<String, Object?>>[];
    for (final d in documents) {
      final Uint8List value;
      if (format == Format.raw) {
        value = await signer(hash, d.content!);
      } else {
        final attrs = signedAttrs(cert.der, d.digest, pades: format == Format.pades, now: DateTime.now());
        value = signedData(
          cert: cert.der,
          rsa: cert.rsa,
          hash: hash,
          attrs: attrs,
          signature: await signer(hash, attrs),
          content: attached ? d.content : null,
        );
      }
      out.add({'name': d.name, 'signature': base64.encode(value)});
    }
    return {
      'certificate': cert.info,
      'format': format.name,
      'hash': hash.label,
      'signatures': out,
    };
  }
}

final _hidden = RegExp('[\\u0000-\\u001f\\u007f-\\u009f\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u2069\\ufeff]');

/// Kontrol ve yön değiştirme karakterleri onay ekranını yanıltmasın.
String clean(String s) => String.fromCharCodes(s.replaceAll(_hidden, '').runes.take(200)).trim();
