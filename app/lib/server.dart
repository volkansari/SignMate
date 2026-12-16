/// Android'de tarayıcının bağlandığı yerel sunucu (yalnızca 127.0.0.1).
/// Masaüstü ajanının `POST /v1/<yöntem>` arayüzüyle uyumludur; WebSocket yoktur.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'protocol.dart';

const agentPort = 47821;
const appVersion = '0.1.0';

typedef Dispatch = Future<Map<String, Object?>> Function(String origin, String method, Object? params);

class LocalServer {
  LocalServer._(this._http, this._dispatch, this._maxBody) {
    _http.listen(_serve, onError: (_) {});
  }

  static Future<LocalServer> start(Dispatch dispatch,
          {int port = agentPort, int maxBody = 32 * 1024 * 1024}) async =>
      LocalServer._(await HttpServer.bind(InternetAddress.loopbackIPv4, port), dispatch, maxBody);

  final HttpServer _http;
  final Dispatch _dispatch;
  final int _maxBody;

  int get port => _http.port;
  Future<void> stop() => _http.close(force: true);

  Future<void> _serve(HttpRequest r) async {
    final res = r.response;
    try {
      final h = res.headers
        ..contentType = ContentType.json
        ..set('Vary', 'Origin')
        ..set('Cache-Control', 'no-store')
        ..set('X-Content-Type-Options', 'nosniff')
        ..set('X-Frame-Options', 'DENY');
      final origin = r.headers.value('origin');
      if (origin != null) {
        h
          ..set('Access-Control-Allow-Origin', origin)
          ..set('Access-Control-Allow-Methods', 'GET, POST')
          ..set('Access-Control-Allow-Headers', 'content-type')
          ..set('Access-Control-Allow-Private-Network', 'true');
      }
      final (status, body) = await _handle(r, origin);
      res.statusCode = status;
      if (body != null) res.write(jsonEncode(body));
      await res.close();
    } catch (_) {
      // istemci ayrıldı
    }
  }

  Future<(int, Object?)> _handle(HttpRequest r, String? origin) async {
    // DNS rebinding koruması
    final host = r.headers.value('host');
    if (host != '127.0.0.1:$port' && host != 'localhost:$port') return (421, null);
    if (r.method == 'OPTIONS') return (204, null);
    final path = r.uri.path;
    final status = {'name': 'SignMate', 'version': appVersion, 'api': 1};
    if (r.method == 'GET') return path == '/v1/status' ? (200, status) : (404, null);
    if (r.method != 'POST' || !path.startsWith('/v1/')) return (404, null);
    try {
      if (origin == null || !origin.contains('://') || origin.length > 300) {
        throw ApiException('origin_required', 'Geçerli bir Origin başlığı gerekli');
      }
      // JSON türü zorunluluğu, tarayıcıyı CORS ön denetimine mecbur bırakır.
      if (r.headers.contentType?.mimeType != 'application/json') {
        throw ApiException('invalid_request', 'Content-Type: application/json olmalı');
      }
      final body = BytesBuilder(copy: false);
      var tooBig = false;
      await for (final chunk in r.timeout(const Duration(seconds: 15))) {
        // Yanıtın ulaşması için fazlası okunur ama saklanmaz.
        tooBig = tooBig || body.length + chunk.length > _maxBody;
        if (!tooBig) body.add(chunk);
      }
      if (tooBig) throw ApiException('invalid_request', 'İstek çok büyük');
      final Object? params;
      try {
        params = body.isEmpty ? null : jsonDecode(utf8.decode(body.takeBytes()));
      } on FormatException catch (e) {
        throw ApiException('invalid_request', e.message);
      }
      final method = path.substring(4);
      return (200, method == 'status' ? status : await _dispatch(origin, method, params));
    } on ApiException catch (e) {
      final code = switch (e.code) {
        'invalid_request' => 400,
        'unknown_method' => 404,
        'busy' => 409,
        'denied' || 'origin_required' || 'cancelled' => 403,
        'timeout' => 504,
        _ => 500,
      };
      return (code, {'error': e.toJson()});
    } catch (e) {
      return (500, {'error': ApiException('internal', '$e').toJson()});
    }
  }
}
