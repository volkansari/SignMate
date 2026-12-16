/// Onay ekranının yürüttüğü işler ve Android'deki web ajanı.
library;

import 'dart:async';

import 'package:flutter/foundation.dart';

import 'native.dart';
import 'protocol.dart';
import 'server.dart';

/// `request` yoksa yalnızca sertifikalar listelenir. `origin` yoksa istek uygulamanın kendisindendir.
class Job {
  Job({this.origin, this.needsConsent = false, this.request});
  final String? origin;
  final bool needsConsent;
  final SignRequest? request;
  final _done = Completer<Map<String, Object?>>();

  bool get finished => _done.isCompleted;
  void complete(Map<String, Object?> r) {
    if (!finished) _done.complete(r);
  }

  void fail(String code, String message) {
    if (!finished) _done.completeError(ApiException(code, message));
  }

  void cancel() => fail('cancelled', 'Kullanıcı iptal etti');
}

class Agent extends ChangeNotifier {
  static const _timeout = Duration(seconds: 180);
  static const _cooldown = Duration(seconds: 30);

  Job? job;
  String? error;
  Map<String, bool> sites = {};
  final _session = <String>{};
  final _denied = <String, DateTime>{};
  LocalServer? _server;

  bool get running => _server != null;

  Future<void> init() async {
    sites = await Native.sites();
    if (await Native.agentWanted()) await start();
    notifyListeners();
  }

  Future<void> start() async {
    try {
      _server ??= await LocalServer.start(_dispatch);
      error = null;
      await Native.agent(true);
    } catch (e) {
      await _server?.stop();
      _server = null;
      error = 'Ajan başlatılamadı: $e';
    }
    notifyListeners();
  }

  Future<void> stop() async {
    await _server?.stop();
    _server = null;
    await Native.agent(false);
    notifyListeners();
  }

  Future<void> setSite(String origin, bool? allowed) async {
    allowed == null ? sites.remove(origin) : sites[origin] = allowed;
    await Native.setSite(origin, allowed);
    notifyListeners();
  }

  void allowSession(String origin) => _session.add(origin);
  void deny(String origin) => _denied[origin] = DateTime.now();

  /// Aynı anda tek iş yürür.
  Future<Map<String, Object?>> run(Job j) async {
    if (job != null) throw ApiException('busy', 'Başka bir işlem sürüyor');
    job = j;
    notifyListeners();
    final timer = Timer(_timeout, () => j.fail('timeout', 'Süre doldu'));
    try {
      return await j._done.future;
    } finally {
      timer.cancel();
      job = null;
      notifyListeners();
    }
  }

  Future<Map<String, Object?>> _dispatch(String origin, String method, Object? params) async {
    final request = switch (method) {
      'certificates' => null,
      'sign' => SignRequest.parse(params),
      _ => throw ApiException('unknown_method', 'Bilinmeyen yöntem: $method'),
    };
    final allowed = sites[origin] ?? (_session.contains(origin) ? true : null);
    // Reddedilen site ekranı art arda açtıramasın.
    final last = _denied[origin];
    final cooling = last != null && DateTime.now().difference(last) < _cooldown;
    if (allowed == false || (allowed == null && cooling)) {
      throw ApiException('denied', 'Bu siteye izin verilmedi');
    }
    if (job != null) throw ApiException('busy', 'Başka bir işlem sürüyor');
    final result = run(Job(origin: origin, needsConsent: allowed == null, request: request));
    // Android arka plandan ekran açtırmaz; kullanıcı bildirime dokunur.
    unawaited(Native.notify(request == null ? 'Sertifika isteği' : 'İmza isteği', '$origin – açmak için dokunun')
        .catchError((_) {}));
    try {
      return await result;
    } finally {
      unawaited(Native.leave().catchError((_) {}));
    }
  }
}
