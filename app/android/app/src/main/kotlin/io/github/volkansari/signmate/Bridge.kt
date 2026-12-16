package io.github.volkansari.signmate

import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import tr.gov.tubitak.uekae.esya.api.smartcard.pkcs11.LoginException
import java.util.concurrent.Executors

/** Dart'taki `Native` sınıfının karşılığı. */
class Bridge(private val app: App) {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private val usb = app.getSystemService(UsbManager::class.java)
    private val sites = app.getSharedPreferences("sites", Context.MODE_PRIVATE)
    private val prefs = app.getSharedPreferences("app", Context.MODE_PRIVATE)
    private var activity: Activity? = null
    private var secure = false
    private var card: AkisCard? = null // yalnızca worker'da
    private var pending: MethodChannel.Result? = null // USB izni bekleyen "open"

    fun attach(messenger: BinaryMessenger) {
        MethodChannel(messenger, "signmate").setMethodCallHandler(::handle)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                val r = pending ?: return
                pending = null
                val device = AkisCard.findReader(app)
                if (device != null && usb.hasPermission(device)) open(device, r)
                else r.error("no_permission", "USB izni verilmedi.", null)
            }
        }
        val filter = IntentFilter(PERMISSION)
        if (Build.VERSION.SDK_INT >= 33) app.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else app.registerReceiver(receiver, filter)
    }

    fun activityChanged(a: Activity) {
        activity = a
        applySecure()
    }

    fun activityGone(a: Activity) {
        if (activity !== a) return
        activity = null
        pending?.error("no_activity", "Ekran kapandı.", null)
        pending = null
    }

    private fun handle(call: MethodCall, r: MethodChannel.Result) {
        when (call.method) {
            "open" -> {
                val device = AkisCard.findReader(app)
                    ?: return r.error("no_token", "Token bulunamadı. USB token'ı (gerekirse OTG çeviriciyle) takın.", null)
                if (usb.hasPermission(device)) return open(device, r)
                pending?.error("no_permission", "Yeni istek geldi.", null)
                pending = r
                usb.requestPermission(device, permissionIntent())
            }
            "login" -> onCard(r) { it.login(call.arguments as String); null }
            "sign" -> onCard(r) {
                it.sign(call.argument("cert")!!, call.argument("hash")!!, call.argument("message")!!)
            }
            "close" -> worker.execute {
                card?.close()
                card = null
                main.post { r.success(null) }
            }
            "agentWanted" -> r.success(prefs.getBoolean("agent", false))
            "agent" -> {
                val on = call.arguments as Boolean
                prefs.edit().putBoolean("agent", on).apply()
                val i = Intent(app, AgentService::class.java)
                try {
                    if (on) app.startForegroundService(i) else app.stopService(i)
                    r.success(null)
                } catch (e: IllegalStateException) { // arka planda başlatma kısıtı
                    r.error("service", e.message, null)
                }
            }
            "notify" -> {
                AgentService.request(app, call.argument("title")!!, call.argument("text")!!)
                r.success(null)
            }
            "leave" -> {
                AgentService.clearRequest(app)
                activity?.moveTaskToBack(true)
                r.success(null)
            }
            "secure" -> {
                secure = call.arguments as Boolean
                applySecure()
                r.success(null)
            }
            "sites" -> r.success(sites.all)
            "setSite" -> {
                val origin = call.argument<String>("origin")!!
                val ok = call.argument<Boolean>("allowed")
                sites.edit().run { if (ok == null) remove(origin) else putBoolean(origin, ok) }.apply()
                r.success(null)
            }
            "license" -> r.success(app.assets.open("MA3-LISANS.txt").use { it.readBytes().toString(Charsets.UTF_8) })
            else -> r.notImplemented()
        }
    }

    private fun applySecure() {
        val w = activity?.window ?: return
        val flag = WindowManager.LayoutParams.FLAG_SECURE
        w.setFlags(if (secure) flag else 0, flag)
        if (Build.VERSION.SDK_INT >= 31) w.setHideOverlayWindows(secure)
    }

    private fun permissionIntent(): PendingIntent {
        // Sistem sonucu niyete ekleyeceği için MUTABLE olmalı; niyet bu pakete kilitli.
        val flags = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
        return PendingIntent.getBroadcast(app, 0, Intent(PERMISSION).setPackage(app.packageName), flags)
    }

    private fun open(device: UsbDevice, r: MethodChannel.Result) {
        val a = activity ?: return r.error("no_activity", "Ekran kapalı.", null)
        background(r) {
            card?.close()
            card = null
            AkisCard.open(a, device, permissionIntent()).also { card = it }.describe()
        }
    }

    private fun onCard(r: MethodChannel.Result, f: (AkisCard) -> Any?) =
        background(r) { f(card ?: throw IllegalStateException("token bağlı değil")) }

    private fun background(r: MethodChannel.Result, f: () -> Any?) = worker.execute {
        try {
            val v = f()
            main.post { r.success(v) }
        } catch (e: LoginException) {
            val (code, msg) = when {
                e.isPinLocked -> "pin_locked" to "PIN kilitlendi. PUK ile açılması gerekir."
                e.isFinalTry -> "pin_final" to "PIN yanlış. SON DENEME: bir kez daha yanlış girilirse kart kilitlenir."
                else -> "pin_wrong" to "PIN yanlış."
            }
            main.post { r.error(code, msg, null) }
        } catch (e: Throwable) { // MA3 eksik sınıfta LinkageError da atabilir
            val msg = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
            main.post { r.error("card", "Token hatası: $msg", null) }
        }
    }

    private companion object {
        const val PERMISSION = "io.github.volkansari.signmate.USB_PERMISSION"
    }
}
