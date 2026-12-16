package io.github.volkansari.signmate

import android.app.Application
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.embedding.engine.dart.DartExecutor

/** Dart motoru uygulamaya aittir: ekran kapansa da hizmet açıkken yerel sunucu çalışır. */
class App : Application() {
    val bridge by lazy { Bridge(this) }
    val engine: FlutterEngine by lazy {
        FlutterEngine(this).also {
            bridge.attach(it.dartExecutor.binaryMessenger)
            it.dartExecutor.executeDartEntrypoint(DartExecutor.DartEntrypoint.createDefault())
        }
    }
}
