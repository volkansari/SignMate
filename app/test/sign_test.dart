import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:signmate/cms.dart';
import 'package:signmate/native.dart';
import 'package:signmate/protocol.dart';
import 'package:signmate/server.dart';

/// Gerçek HTTP (flutter_test normalde engeller).
class _RealHttp extends HttpOverrides {}

Matcher _api(String code) => throwsA(isA<ApiException>().having((e) => e.code, 'code', code));

void main() {
  HttpOverrides.global = _RealHttp();
  final openssl = Platform.environment['OPENSSL'];

  test('OpenSSL üretilen CMS imzalarını doğrular', () async {
    final dir = Directory.systemTemp.createTempSync('signmate');
    addTearDown(() => dir.deleteSync(recursive: true));
    void run(List<String> a) {
      final r = Process.runSync(openssl!, a, workingDirectory: dir.path);
      expect(r.exitCode, 0, reason: '${a.join(' ')}\n${r.stderr}');
    }

    File file(String n) => File('${dir.path}/$n');
    final content = utf8.encode('Merhaba');
    file('doc').writeAsBytesSync(content);
    for (final (rsa, key) in [
      (true, ['rsa:2048']),
      (false, ['ec', '-pkeyopt', 'ec_paramgen_curve:P-384']),
    ]) {
      run([
        ...['req', '-x509', '-newkey', ...key, '-nodes', '-keyout', 'key', '-out', 'pem'],
        ...['-days', '2', '-subj', '/C=TR/O=SignMate/CN=Deneme'],
      ]);
      run(['x509', '-in', 'pem', '-outform', 'DER', '-out', 'cert']);
      final cert = Cert(file('cert').readAsBytesSync(), {'keyAlgorithm': rsa ? 'RSA' : 'EC'});
      for (final hash in Hash.values) {
        for (final (format, attached) in [('cades', false), ('cades', true), ('pades', false)]) {
          final req = SignRequest.parse({
            'documents': [
              {'name': 'a', 'content': base64.encode(content)}
            ],
            'format': format,
            'hash': hash.label,
            'attached': attached,
          });
          final res = await req.sign(cert, (h, m) async {
            file('msg').writeAsBytesSync(m);
            run(['dgst', '-${h.name}', '-sign', 'key', '-out', 'sig', 'msg']);
            return file('sig').readAsBytesSync();
          });
          final sig = (res['signatures']! as List).single as Map;
          file('p7s').writeAsBytesSync(base64.decode(sig['signature'] as String));
          run([
            ...['cms', '-verify', '-inform', 'DER', '-in', 'p7s', '-CAfile', 'pem', '-purpose', 'any', '-cades', '-binary', '-out', 'out'],
            if (!attached) ...['-content', 'doc'],
          ]);
          expect(file('out').readAsBytesSync(), content);
        }
      }
    }
  }, skip: openssl == null ? 'OPENSSL tanımlı değil' : false);

  test('bozuk istekler reddedilir', () {
    for (final j in [
      '[]',
      '{"documents":[]}',
      '{"documents":[{"name":"a"}]}',
      '{"documents":[{"name":"a","content":"AA==","digest":"AA=="}]}',
      '{"documents":[{"name":"a","digest":"AA=="}]}',
      '{"documents":[{"name":"\\u202e","content":"AA=="}]}',
      '{"documents":[{"name":"a","content":"AA=="}],"format":"raw","attached":true}',
      '{"documents":[{"name":"a","content":"AA=="}],"hash":"SHA-1"}',
      '{"documents":[{"name":"a","content":"AA=="}],"extra":1}',
      '{"documents":[{"name":"a","content":5}]}',
    ]) {
      expect(() => SignRequest.parse(jsonDecode(j)), _api('invalid_request'), reason: j);
    }
    expect(clean('fatura${String.fromCharCode(0x202e)}fdp.exe\n'), 'faturafdp.exe');
  });

  test('sunucu Host, Origin, tür ve boyut denetler', () async {
    final s = await LocalServer.start((o, m, p) async => {'o': o, 'm': m, 'p': p}, port: 0, maxBody: 100);
    addTearDown(s.stop);
    Future<(int, String, HttpHeaders)> send(String verb, String path,
        {String? body, Map<String, String> h = const {}}) async {
      final c = HttpClient();
      final r = await c.open(verb, '127.0.0.1', s.port, path);
      h.forEach((k, v) => r.headers.set(k, v));
      if (body != null) r.write(body);
      final res = await r.close();
      final out = (res.statusCode, await utf8.decodeStream(res), res.headers);
      c.close();
      return out;
    }

    const type = {'content-type': 'application/json'};
    const site = {...type, 'origin': 'https://a.b'};
    expect((await send('GET', '/v1/status')).$2, contains('"SignMate"'));
    expect((await send('GET', '/v1/status', h: {'host': 'evil.example'})).$1, 421);
    expect((await send('POST', '/v1/sign', body: '{}', h: type)).$2, contains('origin_required'));
    expect((await send('POST', '/v1/sign', body: '{}', h: {...type, 'origin': 'null'})).$2, contains('origin_required'));
    expect((await send('POST', '/v1/sign', body: '{}', h: {...site, 'content-type': 'text/plain'})).$1, 400);
    expect((await send('POST', '/v1/sign', body: 'x' * 101, h: site)).$1, 400);
    expect((await send('OPTIONS', '/v1/sign', h: {'origin': 'https://a.b'})).$1, 204);
    final ok = await send('POST', '/v1/sign', body: '{"k":1}', h: site);
    expect(ok.$1, 200);
    expect(ok.$3.value('access-control-allow-origin'), 'https://a.b');
    expect(jsonDecode(ok.$2), {
      'o': 'https://a.b',
      'm': 'sign',
      'p': {'k': 1}
    });
  });

  test('masaüstü istemcisi ajanla konuşur', () async {
    final s = await LocalServer.start((o, m, p) async {
      if (SignRequest.parse(p).documents.single.name == 'x') throw ApiException('denied', 'yok');
      return {
        'signatures': [
          {'name': 'a', 'signature': base64.encode([1, 2])}
        ]
      };
    }, port: 0);
    addTearDown(s.stop);
    final data = Uint8List.fromList([9]);
    expect(await signWithAgent('a', data, port: s.port), [1, 2]);
    await expectLater(signWithAgent('x', data, port: s.port), _api('denied'));
  });
}
