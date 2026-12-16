/// Site izni, sertifika seçimi ve PIN ekranı (Android).
library;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'jobs.dart';
import 'native.dart';
import 'protocol.dart';

class Prompt extends StatefulWidget {
  const Prompt(this.job, this.agent, {super.key});
  final Job job;
  final Agent agent;

  @override
  State<Prompt> createState() => _PromptState();
}

class _PromptState extends State<Prompt> {
  late bool _consent = widget.job.needsConsent;
  List<Cert>? _certs;
  Cert? _selected;
  String? _message;
  bool _busy = false;
  bool _locked = false;
  final _pin = TextEditingController();

  Job get job => widget.job;

  @override
  void initState() {
    super.initState();
    Native.secure(true).ignore();
    if (!_consent) _connect();
  }

  @override
  void dispose() {
    _pin.dispose();
    Native.close().ignore();
    Native.secure(false).ignore();
    super.dispose();
  }

  Future<void> _connect() async {
    setState(() {
      _consent = false;
      _busy = true;
      _message = null;
      _certs = null;
    });
    try {
      final certs = await Native.open();
      final req = job.request;
      if (req == null) return job.complete({'certificates': [for (final c in certs) c.info]});
      final usable = [
        for (final c in certs)
          if (!c.expired && (req.certificateId == null || req.certificateId == c.id)) c
      ];
      if (!mounted) return;
      setState(() {
        if (usable.isEmpty) {
          _message = "Token'da kullanılabilir imza sertifikası yok.";
        } else {
          _certs = usable;
          _selected = usable.first;
        }
      });
    } on PlatformException catch (e) {
      if (mounted) setState(() => _message = e.message ?? e.code);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _sign() async {
    final pin = _pin.text;
    final cert = _selected!;
    _pin.clear();
    if (pin.isEmpty) return;
    setState(() {
      _busy = true;
      _message = null;
    });
    try {
      await Native.login(pin);
      job.complete(await job.request!.sign(cert, (hash, message) {
        // Süre dolduysa ya da iptal edildiyse kartta imza atılmasın.
        if (job.finished) throw ApiException('cancelled', 'İptal edildi');
        return Native.sign(cert.id, hash, message);
      }));
    } on PlatformException catch (e) {
      if (mounted) {
        setState(() {
          _locked = e.code == 'pin_locked';
          _message = e.message ?? e.code;
        });
      }
    } on ApiException {
      // iş zaten bitti
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => PopScope(
        canPop: false,
        onPopInvokedWithResult: (_, __) => job.cancel(),
        child: Scaffold(
          appBar: AppBar(title: Text(_consent ? 'Site izni' : 'İmza'), automaticallyImplyLeading: false),
          body: ListView(
            padding: const EdgeInsets.all(20),
            children: _consent ? _consentView(context) : _signView(context),
          ),
        ),
      );

  List<Widget> _consentView(BuildContext context) {
    final origin = job.origin!;
    final agent = widget.agent;
    void denied() => job.fail('denied', 'Bu siteye izin verilmedi');
    return [
      Text(origin, style: Theme.of(context).textTheme.titleLarge),
      const SizedBox(height: 12),
      const Text('Bu site sertifikanızı görebilecek ve imza isteyebilecek. Her imza için ayrıca PIN sorulur.'),
      const SizedBox(height: 20),
      FilledButton(
          onPressed: () {
            agent.allowSession(origin);
            _connect();
          },
          child: const Text('Bu oturum için izin ver')),
      FilledButton.tonal(
          onPressed: () {
            agent.setSite(origin, true);
            _connect();
          },
          child: const Text('Her zaman izin ver')),
      OutlinedButton(
          onPressed: () {
            agent.deny(origin);
            denied();
          },
          child: const Text('Reddet')),
      TextButton(
          onPressed: () {
            agent.setSite(origin, false);
            denied();
          },
          child: const Text('Bu siteyi engelle')),
    ];
  }

  List<Widget> _signView(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final error = TextStyle(color: Theme.of(context).colorScheme.error);
    final req = job.request;
    final certs = _certs;
    return [
      Text('İsteyen: ${job.origin ?? 'bu telefon'}', style: t.titleMedium),
      const SizedBox(height: 8),
      if (req != null) ...[
        for (final d in req.documents) Text('• ${d.name}'),
        if (req.documents.any((d) => d.content == null))
          Text('Site yalnızca özet gönderdi; belgenin içeriği denetlenemiyor.', style: error),
      ],
      const SizedBox(height: 16),
      if (certs != null) ...[
        Text('Sertifika', style: t.titleMedium),
        for (final c in certs)
          ListTile(
            contentPadding: EdgeInsets.zero,
            selected: c == _selected,
            leading: Icon(c == _selected ? Icons.radio_button_checked : Icons.radio_button_off),
            title: Text(c.subject),
            subtitle: Text(c.qualified ? 'Nitelikli sertifika' : 'Nitelikli değil'),
            onTap: _busy ? null : () => setState(() => _selected = c),
          ),
        TextField(
          controller: _pin,
          enabled: !_busy && !_locked,
          obscureText: true,
          enableSuggestions: false,
          autocorrect: false,
          keyboardType: TextInputType.number,
          decoration: const InputDecoration(labelText: 'PIN'),
          onSubmitted: (_) => _sign(),
        ),
        const SizedBox(height: 12),
      ],
      if (_message != null) Text(_message!, style: error),
      if (_busy)
        const Padding(
            padding: EdgeInsets.symmetric(vertical: 16),
            child: Row(children: [
              CircularProgressIndicator(),
              SizedBox(width: 16),
              Expanded(child: Text("Lütfen bekleyin, token'ı çıkarmayın.")),
            ])),
      const SizedBox(height: 8),
      if (certs != null)
        FilledButton(onPressed: _busy || _locked ? null : _sign, child: const Text('İmzala'))
      else if (!_busy)
        FilledButton(onPressed: _connect, child: const Text('Yeniden dene')),
      TextButton(onPressed: job.cancel, child: const Text('İptal')),
    ];
  }
}
