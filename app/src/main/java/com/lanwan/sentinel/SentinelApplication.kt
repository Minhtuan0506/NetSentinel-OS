package com.lanwan.sentinel

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import com.lanwan.sentinel.data.SentinelRepository

class SentinelApplication : Application() {

    lateinit var repository: SentinelRepository
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this
        repository = SentinelRepository(applicationContext)
        runCatching { createNotificationChannels() }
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

        @Volatile
        lateinit var instance: SentinelApplication
            private set
    }
}
