package com.lanwan.sentinel.engine.vps

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.lanwan.sentinel.BuildConfig
import com.lanwan.sentinel.data.SecurityConfigValidator
import com.lanwan.sentinel.model.OtaUpdateInfo
import com.lanwan.sentinel.model.VpsSyncConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/**
 * In-App Online OTA Updater over HTTPS (default: https://soc.tuannguyenminh.com).
 * Fetches update.json, verifies same-host apkUrl & 64-hex SHA-256, compares versionCode
 * (preventing downgrades), downloads signed APK into a unique temp file with early Content-Length
 * cap and fsync, verifies SHA-256 checksum, and prunes older APK files cleanly.
 */
object OtaUpdater {

    private const val MAX_APK_BYTES = 120L * 1024L * 1024L
    private const val MAX_MANIFEST_BYTES = 64 * 1024
    private val SHA256_HEX_REGEX = Regex("^[0-9a-fA-F]{64}$")
    private val SHA256_HEX_LOWER_REGEX = Regex("^[0-9a-f]{64}$")
    private val VERSIONED_APK_REGEX = Regex("^NetSentinelOS_v\\d+\\.apk$")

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

        val cleanBase = SecurityConfigValidator.normalizeBaseUrl(baseUrl)
        val baseHost = runCatching { URL(cleanBase).host }.getOrDefault("")
        val endpoint = "$cleanBase/api/v1/sentinel/update.json"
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
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(4096)
                        var total = 0
                        while (total < MAX_MANIFEST_BYTES) {
                            val r = inp.read(buf)
                            if (r <= 0) break
                            out.write(buf, 0, minOf(r, MAX_MANIFEST_BYTES - total))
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
            val apkHost = runCatching { URL(info.apkUrl).host }.getOrDefault("")
            if (apkHost.isBlank() || !apkHost.equals(baseHost, ignoreCase = true)) {
                return@withContext UpdateCheckResult(
                    hasUpdate = false,
                    info = null,
                    statusMessage = "Chặn OTA: URL tải APK trỏ sang máy chủ khác ($apkHost != $baseHost)"
                )
            }
            if (info.versionCode > currentVersionCode) {
                val expectedSha = info.sha256.trim()
                if (!SHA256_HEX_REGEX.matches(expectedSha)) {
                    return@withContext UpdateCheckResult(
                        hasUpdate = false,
                        info = null,
                        statusMessage = "Manifest OTA thiếu mã kiểm tra SHA-256 hợp lệ (64 hex)!"
                    )
                }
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
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            UpdateCheckResult(false, null, "Không kiểm tra được cập nhật: ${e.message}")
        }
    }

    fun parseUpdateManifest(rawJson: String): OtaUpdateInfo = json.decodeFromString(rawJson)

    suspend fun downloadAndVerifyApk(
        context: Context,
        info: OtaUpdateInfo,
        onProgress: (Float) -> Unit
    ): Result<File> {
        val dl = downloadAndVerifyApkToDir(
            outDir = File(context.filesDir, "exports"),
            info = info,
            currentVersionCode = BuildConfig.VERSION_CODE,
            onProgress = onProgress
        )
        val apkFile = dl.getOrElse { return dl }
        val sigCheck = verifyApkSigningLineage(context, apkFile)
        if (sigCheck.isFailure) {
            runCatching { apkFile.delete() }
            return Result.failure(
                sigCheck.exceptionOrNull()
                    ?: SecurityException("Từ chối cài đặt OTA: chữ ký APK không khớp chứng chỉ gốc!")
            )
        }
        return Result.success(apkFile)
    }

    /**
     * Normalizes a SHA-256 certificate fingerprint string into lowercase bare hex.
     */
    fun normalizeCertDigest(raw: String): String =
        raw.trim().lowercase().replace(":", "").replace(" ", "")

    /**
     * Constant-time fail-closed check verifying that an OTA APK's signing-certificate SHA-256 lineage
     * shares at least one valid SHA-256 digest with the currently installed package (**M21**).
     */
    fun verifyApkSigningDigestMatchesInstalled(
        apkDigests: Set<String>,
        installedDigests: Set<String>
    ): Boolean {
        val normApk = apkDigests.map(::normalizeCertDigest).filter { SHA256_HEX_LOWER_REGEX.matches(it) }
        val normInstalled = installedDigests.map(::normalizeCertDigest).filter { SHA256_HEX_LOWER_REGEX.matches(it) }
        if (normApk.isEmpty() || normInstalled.isEmpty()) return false
        return normApk.any { apkHex ->
            val apkBytes = apkHex.toByteArray(Charsets.US_ASCII)
            normInstalled.any { instHex ->
                MessageDigest.isEqual(apkBytes, instHex.toByteArray(Charsets.US_ASCII))
            }
        }
    }

    /**
     * Extracts signing-certificate SHA-256 lineage from [apkFile] and compares against the installed
     * app package via [PackageManager.GET_SIGNING_CERTIFICATES] (API 28+) / legacy `GET_SIGNATURES` (**M21**).
     */
    @Suppress("DEPRECATION")
    fun verifyApkSigningLineage(context: Context, apkFile: File): Result<Unit> {
        if (!apkFile.exists() || !apkFile.isFile) {
            return Result.failure(SecurityException("Tệp APK OTA không tồn tại"))
        }
        val pm = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        val installedInfo = runCatching { pm.getPackageInfo(context.packageName, flags) }.getOrNull()
            ?: return Result.failure(SecurityException("Không đọc được chứng chỉ ký của ứng dụng đang cài đặt"))
        val archiveInfo = runCatching { pm.getPackageArchiveInfo(apkFile.absolutePath, flags) }.getOrNull()
            ?: return Result.failure(SecurityException("Tệp APK OTA không hợp lệ hoặc bị hỏng chữ ký"))
        if (archiveInfo.packageName != context.packageName) {
            return Result.failure(
                SecurityException("Từ chối APK OTA sai mã gói (${archiveInfo.packageName} != ${context.packageName})")
            )
        }
        val installedDigests = extractSigningSha256Digests(installedInfo)
        val apkDigests = extractSigningSha256Digests(archiveInfo)
        return if (verifyApkSigningDigestMatchesInstalled(apkDigests, installedDigests)) {
            Result.success(Unit)
        } else {
            Result.failure(
                SecurityException("Từ chối cài đặt OTA: chữ ký APK không khớp chứng chỉ gốc của NetSentinel OS!")
            )
        }
    }

    @Suppress("DEPRECATION")
    private fun extractSigningSha256Digests(pkgInfo: PackageInfo): Set<String> {
        val out = LinkedHashSet<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = pkgInfo.signingInfo
            if (signingInfo != null) {
                signingInfo.signingCertificateHistory?.forEach { sig ->
                    out += sha256HexOfBytes(sig.toByteArray())
                }
                signingInfo.apkContentsSigners?.forEach { sig ->
                    out += sha256HexOfBytes(sig.toByteArray())
                }
            }
        }
        if (out.isEmpty()) {
            pkgInfo.signatures?.forEach { sig ->
                out += sha256HexOfBytes(sig.toByteArray())
            }
        }
        return out
    }

    private fun sha256HexOfBytes(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    internal suspend fun downloadAndVerifyApkToDir(
        outDir: File,
        info: OtaUpdateInfo,
        currentVersionCode: Int = BuildConfig.VERSION_CODE,
        onProgress: (Float) -> Unit
    ): Result<File> = withContext(Dispatchers.IO) {
        try {
            val urlCheck = SecurityConfigValidator.validateHttpsUrl(info.apkUrl, "URL tải APK")
            require(urlCheck.ok) { urlCheck.error }

            if (info.versionCode <= currentVersionCode) {
                throw SecurityException(
                    "Từ chối hạ cấp hoặc cài lại cùng phiên bản OTA (build ${info.versionCode} <= $currentVersionCode)"
                )
            }

            val expectedSha = info.sha256.trim()
            if (!SHA256_HEX_REGEX.matches(expectedSha)) {
                throw SecurityException("Manifest OTA thiếu mã SHA-256 hợp lệ (64 hex) — đã hủy tải để đảm bảo toàn vẹn!")
            }

            outDir.mkdirs()
            val finalFile = File(outDir, "NetSentinelOS_v${info.versionCode}.apk")

            // Reuse already-downloaded verified APK if SHA-256 matches (avoids forced re-download after granting Unknown Sources)
            if (finalFile.exists() && finalFile.length() > 1024L && sha256OfFile(finalFile).equals(expectedSha, ignoreCase = true)) {
                pruneOlderApks(outDir, keepFileName = finalFile.name)
                onProgress(1f)
                return@withContext Result.success(finalFile)
            }

            val tmpFile = File.createTempFile("NetSentinelOS_ota_", ".tmp", outDir)
            var currentUrl = info.apkUrl
            val originHost = URL(info.apkUrl).host
            var conn: HttpURLConnection? = null
            var movedToFinal = false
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
                    if (rawLength > MAX_APK_BYTES) {
                        throw IllegalStateException("File APK vượt giới hạn an toàn 120 MB (Content-Length=$rawLength)")
                    }

                    val digest = MessageDigest.getInstance("SHA-256")
                    var downloaded = 0L

                    c.inputStream.use { inp ->
                        FileOutputStream(tmpFile).use { out ->
                            val buf = ByteArray(16384)
                            while (true) {
                                val r = inp.read(buf)
                                if (r <= 0) break
                                downloaded += r
                                if (downloaded > MAX_APK_BYTES) {
                                    throw IllegalStateException("File APK vượt giới hạn an toàn 120 MB")
                                }
                                out.write(buf, 0, r)
                                digest.update(buf, 0, r)
                                if (rawLength > 0L) {
                                    onProgress((downloaded.toFloat() / rawLength.toFloat()).coerceIn(0f, 0.99f))
                                } else {
                                    onProgress(-1f)
                                }
                            }
                            out.flush()
                            out.fd.sync()
                        }
                    }

                    val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                    if (!expectedSha.equals(actualSha, ignoreCase = true)) {
                        throw SecurityException("Sai mã kiểm tra SHA-256 của file APK! Đã hủy cài đặt để bảo vệ thiết bị.")
                    }

                    if (!tmpFile.renameTo(finalFile)) {
                        try {
                            Files.move(
                                tmpFile.toPath(),
                                finalFile.toPath(),
                                StandardCopyOption.REPLACE_EXISTING,
                                StandardCopyOption.ATOMIC_MOVE
                            )
                        } catch (_: Exception) {
                            Files.move(
                                tmpFile.toPath(),
                                finalFile.toPath(),
                                StandardCopyOption.REPLACE_EXISTING
                            )
                        }
                    }
                    movedToFinal = true
                    if (!finalFile.exists()) throw IllegalStateException("Không thể lưu tệp APK đã tải về")
                    pruneOlderApks(outDir, keepFileName = finalFile.name)
                    onProgress(1f)
                    return@withContext Result.success(finalFile)
                }
                throw IllegalStateException("Quá số lần chuyển hướng OTA cho phép")
            } finally {
                conn?.disconnect()
                if (!movedToFinal) {
                    runCatching { if (tmpFile.exists()) tmpFile.delete() }
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun pruneOlderApks(outDir: File, keepFileName: String) {
        runCatching {
            outDir.listFiles()?.forEach { child ->
                if (child.isFile &&
                    child.name != keepFileName &&
                    VERSIONED_APK_REGEX.matches(child.name)
                ) {
                    runCatching { child.delete() }
                }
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
