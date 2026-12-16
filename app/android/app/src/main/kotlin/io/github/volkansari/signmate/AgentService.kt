package io.github.volkansari.signmate

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder

/** Yerel sunucu Dart'ta çalışır; bu hizmet süreci ayakta tutar. */
class AgentService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val n = builder(this, "agent", "Ajan durumu", NotificationManager.IMPORTANCE_LOW)
            .setContentTitle("SignMate çalışıyor").setContentText("Siteler imza isteyebilir")
            .setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1, n)
        }
        // Sistem süreci yeniden başlattıysa Dart'ı da başlatır.
        (application as App).engine
        return START_STICKY
    }

    companion object {
        private fun builder(c: Context, id: String, name: String, importance: Int): Notification.Builder {
            c.getSystemService(NotificationManager::class.java)
                .createNotificationChannel(NotificationChannel(id, name, importance))
            val open = PendingIntent.getActivity(
                c, 0, Intent(c, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            return Notification.Builder(c, id).setSmallIcon(R.drawable.ic_status).setContentIntent(open)
        }

        fun request(c: Context, title: String, text: String) =
            c.getSystemService(NotificationManager::class.java).notify(2,
                builder(c, "request", "İmza istekleri", NotificationManager.IMPORTANCE_HIGH)
                    .setContentTitle(title).setContentText(text).setCategory(Notification.CATEGORY_CALL)
                    .setAutoCancel(true).build())

        fun clearRequest(c: Context) = c.getSystemService(NotificationManager::class.java).cancel(2)
    }
}
