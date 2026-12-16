import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import 'cms.dart';
import 'jobs.dart';
import 'native.dart';
import 'prompt.dart';
import 'protocol.dart';

final agent = Agent();
final messenger = GlobalKey<ScaffoldMessengerState>();

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  if (Platform.isAndroid) agent.init();
  runApp(const App());
}

class App extends StatelessWidget {
  const App({super.key});

  @override
  Widget build(BuildContext context) {
    ThemeData theme(Brightness b) => ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF0F62C4), brightness: b));
    return MaterialApp(
      title: 'SignMate',
      scaffoldMessengerKey: messenger,
      theme: theme(Brightness.light),
      darkTheme: theme(Brightness.dark),
      home: ListenableBuilder(
        listenable: agent,
        builder: (_, __) {
          final job = agent.job;
          return job == null ? const Home() : Prompt(job, agent, key: ObjectKey(job));
        },
      ),
    );
  }
}

class Home extends StatelessWidget {
  const Home({super.key});

  static const _maxFile = 64 * 1024 * 1024;

  Future<void> _sign() async {
    try {
      final picked = (await FilePicker.platform.pickFiles())?.files.single;
      if (picked == null) return;
      if (picked.size > _maxFile) throw ApiException('invalid_request', "Dosya 64 MB'den büyük.");
      final content = await File(picked.path!).readAsBytes();
      final name = clean(picked.name);
      final signature = Platform.isAndroid ? await _signOnPhone(name, content) : await signWithAgent(name, content);
      // Mobilde dosyayı eklenti yazar, masaüstünde yalnızca yol döner.
      final path = await FilePicker.platform.saveFile(fileName: '$name.p7s', bytes: signature);
      if (path == null) return;
      if (!Platform.isAndroid && !Platform.isIOS) await File(path).writeAsBytes(signature);
      _snack('İmza kaydedildi.');
    } on ApiException catch (e) {
      if (e.code != 'cancelled') _snack(e.message);
    } catch (e) {
      _snack('İşlem başarısız: $e');
    }
  }

  Future<Uint8List> _signOnPhone(String name, Uint8List content) async {
    final res = await agent.run(Job(
        request: SignRequest([Document(name.isEmpty ? 'belge' : name, content, Hash.sha256.digest(content))])));
    final first = (res['signatures']! as List).first as Map<String, Object?>;
    return base64.decode(first['signature']! as String);
  }

  void _snack(String s) => messenger.currentState?.showSnackBar(SnackBar(content: Text(s)));

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    return Scaffold(
      appBar: AppBar(title: const Text('SignMate')),
      body: ListView(padding: const EdgeInsets.all(20), children: [
        Text('Dosya imzala', style: t.titleLarge),
        const SizedBox(height: 8),
        if (Platform.isIOS)
          const Text("iPhone ve iPad'de token ile imza henüz desteklenmiyor: "
              'TÜBİTAK MA3 API yalnızca Java ve .NET için yayımlanıyor.')
        else ...[
          const Text('CAdES imzası ayrı bir .p7s dosyasına kaydedilir.'),
          const SizedBox(height: 12),
          FilledButton.icon(onPressed: _sign, icon: const Icon(Icons.draw), label: const Text('Dosya seç')),
        ],
        if (Platform.isAndroid) ..._android(context, t),
      ]),
    );
  }

  List<Widget> _android(BuildContext context, TextTheme t) => [
        const SizedBox(height: 28),
        Text('Web siteleri', style: t.titleLarge),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          title: const Text('Tarayıcıdan imzaya izin ver'),
          subtitle: const Text('Siteler istek gönderince bildirim gelir.'),
          value: agent.running,
          onChanged: (on) => on ? agent.start() : agent.stop(),
        ),
        if (agent.error != null)
          Text(agent.error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
        for (final MapEntry(key: origin, value: ok) in agent.sites.entries)
          ListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(origin),
            subtitle: Text(ok ? 'İzinli' : 'Engelli'),
            trailing: IconButton(
                tooltip: 'Sil', icon: const Icon(Icons.delete), onPressed: () => agent.setSite(origin, null)),
          ),
        const SizedBox(height: 28),
        Text('Bu uygulama TÜBİTAK BİLGEM - MA3 API Elektronik İmza Kütüphanesi kullanır.', style: t.bodySmall),
        Align(
          alignment: Alignment.centerLeft,
          child: TextButton(
            child: const Text('MA3 API lisans sözleşmesi'),
            onPressed: () async {
              final text = await Native.license();
              if (!context.mounted) return;
              showDialog<void>(
                  context: context,
                  builder: (_) => AlertDialog(content: SingleChildScrollView(child: Text(text))));
            },
          ),
        ),
      ];
}
