package com.lanwan.sentinel

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import com.lanwan.sentinel.data.SentinelRepository
import com.lanwan.sentinel.engine.dpi.ShieldPackManager
import com.lanwan.sentinel.engine.lan.LocalNetworkInfoProvider
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class SentinelApplication : Application() {

    lateinit var repository: SentinelRepository
        private set

    val shieldPackManager: ShieldPackManager by lazy {
        ShieldPackManager.fromContext(applicationContext)
    }

    @Volatile
    private var wifiNetworkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
        installCrashGuard()
        repository = SentinelRepository(applicationContext)
        runCatching { createNotificationChannels() }
        runCatching { registerWifiTransportObserver() }
    }

    private fun registerWifiTransportObserver() {
        val cm = applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .build()
        val cb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    LocalNetworkInfoProvider.onWifiNetworkCapabilitiesChanged(
                        networkKey = network.networkHandle.toString(),
                        caps = networkCapabilities
                    )
                }

                override fun onLost(network: Network) {
                    LocalNetworkInfoProvider.onWifiNetworkLost(network.networkHandle.toString())
                }
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    LocalNetworkInfoProvider.onWifiNetworkCapabilitiesChanged(
                        networkKey = network.networkHandle.toString(),
                        caps = networkCapabilities
                    )
                }

                override fun onLost(network: Network) {
                    LocalNetworkInfoProvider.onWifiNetworkLost(network.networkHandle.toString())
                }
            }
        }
        cm.registerNetworkCallback(request, cb)
        wifiNetworkCallback = cb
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

    companion object {
        const val CHANNEL_SHIELD = "netsentinel_shield"
        const val CHANNEL_ALERTS = "netsentinel_alerts"
        private const val CRASH_LOG_FILE = "last_crash.txt"

        @Volatile
        lateinit var instance: SentinelApplication
            private set
    }
}
