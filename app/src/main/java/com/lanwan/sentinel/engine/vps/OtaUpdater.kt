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
            val (code, body) = try {
                val c = conn.responseCode
                val s = if (c in 200..299) conn.inputStream else conn.errorStream
                val b = if (s != null) {
                    s.use { inp ->
                        val out = java.io.ByteArrayOutputStream()
                        val buf = ByteArray(4096)
                        var total = 0
                        while (total < 64 * 1024) {
                            val r = inp.read(buf)
                            if (r <= 0) break
                            out.write(buf, 0, minOf(r, 64 * 1024 - total))
                            total += r
                        }
                        out.toString("UTF-8")
                    }
                } else ""
                c to b
            } finally {
                conn.disconnect()
            }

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
        runCatching<File> {
            val urlCheck = SecurityConfigValidator.validateHttpsUrl(info.apkUrl, "URL tải APK")
            require(urlCheck.ok) { urlCheck.error }

            val expectedSha = info.sha256.trim()
            if (!expectedSha.matches(Regex("^[0-9a-fA-F]{64}$"))) {
                throw SecurityException("Manifest OTA thiếu mã SHA-256 hợp lệ (64 hex) — đã hủy tải để đảm bảo toàn vẹn!")
            }

            val outDir = File(context.filesDir, "exports").apply { mkdirs() }
            val tmpFile = File(outDir, "NetSentinelOS_ota.apk.tmp")
            val finalFile = File(outDir, "NetSentinelOS_v${info.versionCode}.apk")

            // Reuse already-downloaded verified APK if SHA-256 matches (avoids forced re-download after granting Unknown Sources!)
            if (finalFile.exists() && finalFile.length() > 1024L && sha256OfFile(finalFile).equals(expectedSha, ignoreCase = true)) {
                onProgress(1f)
                return@runCatching finalFile
            }

            // Validate same-host or HTTPS-only redirects manually (max 3 hops) instead of blind instanceFollowRedirects
            var currentUrl = info.apkUrl
            val originHost = URL(info.apkUrl).host
            var conn: HttpURLConnection? = null
            try {
                var hops = 0
                while (hops <= 3) {
                    val c = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                        requestMethod = "GET"
                        instanceFollowRedirects = false
                        connectTimeout = 10_000
                        readTimeout = 30_000
                        setRequestProperty("User-Agent", "NetSentinelOS/${BuildConfig.VERSION_NAME}")
                    }
                    conn = c
                    val code = c.responseCode
                    if (code in setOf(301, 302, 303, 307, 308) && hops < 3) {
                        val loc = c.getHeaderField("Location").orEmpty().trim()
                        c.disconnect()
                        val nextUrl = URL(URL(currentUrl), loc).toString()
                        val nextCheck = SecurityConfigValidator.validateHttpsUrl(nextUrl, "Redirect APK")
                        if (!nextCheck.ok) throw SecurityException("Chặn chuyển hướng OTA không hợp lệ: ${nextCheck.error}")
                        if (!URL(nextUrl).host.equals(originHost, ignoreCase = true)) {
                            throw SecurityException("Chặn chuyển hướng OTA sang tên miền lạ: ${URL(nextUrl).host}")
                        }
                        currentUrl = nextUrl
                        hops++
                        continue
                    }
                    if (code !in 200..299) throw IllegalStateException("Tải APK thất bại (HTTP $code)")
                    val rawLength = c.contentLengthLong
                    val digest = MessageDigest.getInstance("SHA-256")
                    var downloaded = 0L

                    try {
                        c.inputStream.use { inp ->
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
                                    if (rawLength > 0L) {
                                        onProgress((downloaded.toFloat() / rawLength.toFloat()).coerceIn(0f, 0.99f))
                                    } else {
                                        onProgress(-1f)
                                    }
                                }
                                out.fd.sync()
                            }
                        }
                    } catch (ex: Exception) {
                        runCatching { tmpFile.delete() }
                        throw ex
                    }

                    val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                    if (!expectedSha.equals(actualSha, ignoreCase = true)) {
                        runCatching { tmpFile.delete() }
                        throw SecurityException("Sai mã kiểm tra SHA-256 của file APK! Đã hủy cài đặt để bảo vệ thiết bị.")
                    }
                    if (finalFile.exists()) finalFile.delete()
                    if (!tmpFile.renameTo(finalFile)) {
                        tmpFile.copyTo(finalFile, overwrite = true)
                        tmpFile.delete()
                    }
                    if (!finalFile.exists()) throw IllegalStateException("Không thể lưu tệp APK đã tải về")
                    onProgress(1f)
                    return@runCatching finalFile
                }
                throw IllegalStateException("Quá số lần chuyển hướng OTA cho phép")
            } finally {
                conn?.disconnect()
            }
        }
    }

    private fun sha256OfFile(file: File): String = runCatching {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { inp ->
            val buf = ByteArray(16384)
            while (true) {
                val r = inp.read(buf)
                if (r <= 0) break
                md.update(buf, 0, r)
            }
        }
        md.digest().joinToString("") { "%02x".format(it) }
    }.getOrDefault("")
}
