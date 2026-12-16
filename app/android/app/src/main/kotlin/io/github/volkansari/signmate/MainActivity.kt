package io.github.volkansari.signmate

import android.Manifest
import android.content.Context
import android.os.Build
import android.os.Bundle
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine

class MainActivity : FlutterActivity() {
    private val bridge get() = (application as App).bridge

    override fun provideFlutterEngine(context: Context): FlutterEngine =
        (context.applicationContext as App).engine

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        bridge.activityChanged(this)
        if (Build.VERSION.SDK_INT >= 33 && savedInstanceState == null) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 0)
        }
    }

    override fun onDestroy() {
        bridge.activityGone(this)
        super.onDestroy()
    }
}
