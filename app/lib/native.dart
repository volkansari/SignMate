/// Platforma özgü token erişimi.
/// Android: MA3 API (Kotlin kanalı). Masaüstü: kurulu SignMate ajanı. iOS: henüz yok.
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import 'cms.dart';
import 'protocol.dart';
import 'server.dart';

/// Android kanalı. Hatalar `PlatformException` olarak gelir.
abstract final class Native {
  static const _ch = MethodChannel('signmate');

  static Future<List<Cert>> open() async {
    final l = (await _ch.invokeListMethod<Map<Object?, Object?>>('open'))!;
    return [
      for (final m in l)
        Cert(m['der']! as Uint8List, {
          ...(m['info']! as Map<Object?, Object?>).cast<String, Object?>(),
          'certificate': base64.encode(m['der']! as Uint8List),
        }),
    ];
  }

  static Future<void> login(String pin) => _ch.invokeMethod('login', pin);

  /// Dönen imza, sertifikanın açık anahtarıyla Kotlin tarafında doğrulanmıştır.
  static Future<Uint8List> sign(String certId, Hash hash, Uint8List message) async =>
      (await _ch.invokeMethod<Uint8List>('sign', {'cert': certId, 'hash': hash.name, 'message': message}))!;

  static Future<void> close() => _ch.invokeMethod('close');

  static Future<bool> agentWanted() async => (await _ch.invokeMethod<bool>('agentWanted'))!;
  static Future<void> agent(bool on) => _ch.invokeMethod('agent', on);
  static Future<void> notify(String title, String text) =>
      _ch.invokeMethod('notify', {'title': title, 'text': text});

  /// Bildirimi kaldırır ve tarayıcıya geri döner.
  static Future<void> leave() => _ch.invokeMethod('leave');

  /// Ekran görüntüsünü ve üste binen pencereleri engeller.
  static Future<void> secure(bool on) => _ch.invokeMethod('secure', on);
  static Future<Map<String, bool>> sites() async =>
      (await _ch.invokeMapMethod<String, bool>('sites'))!;
  static Future<void> setSite(String origin, bool? allowed) =>
      _ch.invokeMethod('setSite', {'origin': origin, 'allowed': allowed});
  static Future<String> license() async => (await _ch.invokeMethod<String>('license'))!;
}

/// Masaüstünde imzayı kurulu ajan atar; izin ve PIN penceresini de o açar.
Future<Uint8List> signWithAgent(String name, Uint8List content, {int port = agentPort}) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 3);
  try {
    final r = await client.post('127.0.0.1', port, '/v1/sign');
    r.headers
      ..set('Origin', 'app://signmate')
      ..contentType = ContentType.json;
    r.write(jsonEncode({
      'documents': [
        {'name': name, 'content': base64.encode(content)},
      ],
    }));
    final res = await r.close();
    final body = jsonDecode(await utf8.decodeStream(res));
    if (body case {'error': {'code': final String c, 'message': final String m}}) throw ApiException(c, m);
    if (body case {'signatures': [{'signature': final String s}]}) return base64.decode(s);
    throw ApiException('internal', 'Ajandan beklenmeyen yanıt geldi.');
  } on SocketException {
    throw ApiException('unavailable', "SignMate ajanı çalışmıyor. Önce SignMate'i kurup başlatın.");
  } on FormatException {
    throw ApiException('internal', 'Ajandan beklenmeyen yanıt geldi.');
  } finally {
    client.close(force: true);
  }
}
