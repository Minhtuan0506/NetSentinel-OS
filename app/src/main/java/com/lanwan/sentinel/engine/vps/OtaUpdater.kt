package com.lanwan.sentinel.engine.vps

import android.content.Context
import com.lanwan.sentinel.BuildConfig
import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.model.OtaUpdateInfo
import com.lanwan.sentinel.model.VpsSyncConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * In-App Online OTA Updater over HTTPS (default: https://soc.tuannguyenminh.com).
 * Fetches update.json, compares BuildConfig.VERSION_CODE, downloads signed APK with progress,
 * and verifies SHA-256 checksum before launching the Android package installer.
 */
object OtaUpdater {

    private val json = Json { ignoreUnknownKeys = true }

    data class UpdateCheckResult(
        val hasUpdate: Boolean,
        val info: OtaUpdateInfo? = null,
        val statusMessage: String
    )

    suspend fun checkForUpdate(
        baseUrl: String = VpsSyncConfig.DEFAULT_VPS_URL,
        currentVersionCode: Int = BuildConfig.VERSION_CODE
    ): UpdateCheckResult = withContext(Dispatchers.IO) {
        val check = SecurityConfigValidator.validateHttpsUrl(baseUrl, "URL Cập nhật OTA")
        if (!check.ok) return@withContext UpdateCheckResult(false, null, check.error)

        val endpoint = "${SecurityConfigValidator.normalizeBaseUrl(baseUrl)}/api/v1/sentinel/update.json"
        try {
            val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = false
                connectTimeout = 8_000
                readTimeout = 10_000
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "NetSentinelOS/${BuildConfig.VERSION_NAME}")
            }
            val code = conn.responseCode
            val body = (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.readText().orEmpty()
            conn.disconnect()

            if (code !in 200..299) {
                return@withContext UpdateCheckResult(false, null, "Máy chủ cập nhật trả về HTTP $code")
            }
            val info = parseUpdateManifest(body)
            val urlCheck = SecurityConfigValidator.validateHttpsUrl(info.apkUrl, "URL tải APK")
            if (!urlCheck.ok) {
                return@withContext UpdateCheckResult(false, null, urlCheck.error)
            }
            if (info.versionCode > currentVersionCode) {
                UpdateCheckResult(
                    hasUpdate = true,
                    info = info,
                    statusMessage = "Có bản cập nhật mới: v${info.versionName} (build ${info.versionCode})"
                )
            } else {
                UpdateCheckResult(
                    hasUpdate = false,
                    info = info,
                    statusMessage = "Đang dùng phiên bản mới nhất (v${BuildConfig.VERSION_NAME} • build $currentVersionCode)"
                )
            }
        } catch (e: Exception) {
            UpdateCheckResult(false, null, "Không kiểm tra được cập nhật: ${e.message}")
        }
    }

    fun parseUpdateManifest(rawJson: String): OtaUpdateInfo = json.decodeFromString(rawJson)

    suspend fun downloadAndVerifyApk(
        context: Context,
        info: OtaUpdateInfo,
        onProgress: (Float) -> Unit
    ): Result<File> = withContext(Dispatchers.IO) {
        runCatching {
            val urlCheck = SecurityConfigValidator.validateHttpsUrl(info.apkUrl, "URL tải APK")
            require(urlCheck.ok) { urlCheck.error }

            val outDir = File(context.filesDir, "exports").apply { mkdirs() }
            val tmpFile = File(outDir, "NetSentinelOS_ota.apk.tmp")
            val finalFile = File(outDir, "NetSentinelOS_v${info.versionCode}.apk")

            val conn = (URL(info.apkUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = true
                connectTimeout = 10_000
                readTimeout = 30_000
                setRequestProperty("User-Agent", "NetSentinelOS/${BuildConfig.VERSION_NAME}")
            }
            try {
                val code = conn.responseCode
                if (code !in 200..299) throw IllegalStateException("Tải APK thất bại (HTTP $code)")
                val total = conn.contentLengthLong.coerceAtLeast(1L)
                val digest = MessageDigest.getInstance("SHA-256")
                var downloaded = 0L

                conn.inputStream.use { inp ->
                    FileOutputStream(tmpFile).use { out ->
                        val buf = ByteArray(16384)
                        while (true) {
                            val r = inp.read(buf)
                            if (r <= 0) break
                            out.write(buf, 0, r)
                            digest.update(buf, 0, r)
                            downloaded += r
                            if (downloaded > 120L * 1024L * 1024L) {
                                throw IllegalStateException("File APK vượt giới hạn an toàn 120 MB")
                            }
                            onProgress((downloaded.toFloat() / total.toFloat()).coerceIn(0f, 1f))
                        }
                    }
                }
                val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                if (info.sha256.isNotBlank() && !info.sha256.equals(actualSha, ignoreCase = true)) {
                    tmpFile.delete()
                    throw SecurityException("Sai mã kiểm tra SHA-256 của file APK! Đã hủy cài đặt để bảo vệ thiết bị.")
                }
                if (finalFile.exists()) finalFile.delete()
                tmpFile.renameTo(finalFile)
                onProgress(1f)
                finalFile
            } finally {
                conn.disconnect()
            }
        }
    }
}
