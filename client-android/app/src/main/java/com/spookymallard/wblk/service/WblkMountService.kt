package com.spookymallard.wblk.service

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
import androidx.core.app.NotificationCompat
import com.spookymallard.wblk.MainActivity
import com.spookymallard.wblk.R
import com.spookymallard.wblk.nativecore.WblkNative
import com.spookymallard.wblk.provider.WblkDocumentsProvider

class WblkMountService : Service() {

    companion object {
        private const val CHANNEL_ID = "wblk_mount_channel"
        private const val NOTIF_ID = 1001
        private const val ACTION_REFRESH = "com.spookymallard.wblk.REFRESH"
        private const val ACTION_STOP_ALL = "com.spookymallard.wblk.STOP_ALL"

        fun syncState(context: Context) {
            val mounted = WblkNative.mountedDrives()
            if (mounted.isEmpty()) {
                context.stopService(Intent(context, WblkMountService::class.java))
            } else {
                val intent = Intent(context, WblkMountService::class.java).apply {
                    action = ACTION_REFRESH
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP_ALL) {
            WblkNative.nativeUnmountAll()
            WblkDocumentsProvider.notifyRootsChanged(this)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        val mounted = WblkNative.mountedDrives()
        val notif = buildNotification(mounted.size)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIF_ID, notif)
        }
        return START_STICKY
    }

    private fun buildNotification(count: Int): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, WblkMountService::class.java).apply { action = ACTION_STOP_ALL },
            PendingIntent.FLAG_IMMUTABLE,
        )
        val text = if (count == 1) {
            "1 encrypted drive active in Android Files"
        } else {
            "$count encrypted drives active in Android Files"
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_wblk_drive)
            .setContentTitle("Wireless Block Bridge")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Unmount All", stopIntent)
            .build()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(NotificationManager::class.java)
            if (mgr.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "WBLK Drive Bridge",
                    NotificationManager.IMPORTANCE_LOW,
                )
                mgr.createNotificationChannel(ch)
            }
        }
    }
}
