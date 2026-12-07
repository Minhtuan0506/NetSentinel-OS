package com.lanwan.sentinel

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import com.lanwan.sentinel.data.SentinelRepository
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class SentinelApplication : Application() {

    lateinit var repository: SentinelRepository
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this
        installCrashGuard()
        repository = SentinelRepository(applicationContext)
        runCatching { createNotificationChannels() }
    }

    private fun installCrashGuard() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching {
                val sw = StringWriter()
                throwable.printStackTrace(PrintWriter(sw))
                val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
                val report = "Time: $stamp\nVersion: ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})\nThread: ${thread.name}\n\n${sw.toString().take(4000)}"
                File(filesDir, CRASH_LOG_FILE).writeText(report)
            }
            if (previous != null) {
                previous.uncaughtException(thread, throwable)
            } else {
                android.os.Process.killProcess(android.os.Process.myPid())
            }
        }
    }

    fun readLastCrashReport(): String? = runCatching {
        val f = File(filesDir, CRASH_LOG_FILE)
        if (f.exists()) f.readText().takeIf { it.isNotBlank() } else null
    }.getOrNull()

    fun clearLastCrashReport() {
        runCatching { File(filesDir, CRASH_LOG_FILE).delete() }
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            val shieldChannel = NotificationChannel(
                CHANNEL_SHIELD,
                "DPI Firewall & Collector",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Trạng thái dịch vụ giám sát gói tin DPI và thu thập Syslog/NetFlow"
            }
            val alertChannel = NotificationChannel(
                CHANNEL_ALERTS,
                "Cảnh báo An ninh LAN/WAN",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Cảnh báo thiết bị lạ, tấn công ARP, rò rỉ dữ liệu DLP, xâm nhập"
            }
            nm.createNotificationChannel(shieldChannel)
            nm.createNotificationChannel(alertChannel)
        }
    }

    companion object {
        const val CHANNEL_SHIELD = "netsentinel_shield"
        const val CHANNEL_ALERTS = "netsentinel_alerts"
        private const val CRASH_LOG_FILE = "last_crash.txt"

        @Volatile
        lateinit var instance: SentinelApplication
            private set
    }
}
