package com.lanwan.sentinel.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import com.lanwan.sentinel.model.AiProviderConfig
import com.lanwan.sentinel.model.DeviceCredentials
import com.lanwan.sentinel.model.RouterConnectorType
import com.lanwan.sentinel.model.RouterProfile
import com.lanwan.sentinel.model.VpsSyncConfig
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Pure-Kotlin strict security validators for AI Provider & Router profiles.
 * Enforces HTTPS-only, rejects embedded userinfo/query/fragment, enforces length limits.
 */
object SecurityConfigValidator {

    data class ValidationResult(val ok: Boolean, val error: String = "")

    fun validateAiProvider(baseUrl: String, apiKey: String, model: String): ValidationResult {
        val urlCheck = validateHttpsUrl(baseUrl, "URL API AI")
        if (!urlCheck.ok) return urlCheck
        if (apiKey.length > 512) return ValidationResult(false, "API Key quá dài (tối đa 512 ký tự)")
        if (apiKey.any { it == '\r' || it == '\n' }) return ValidationResult(false, "API Key không được chứa ký tự xuống dòng")
        if (model.length > 128) return ValidationResult(false, "Tên Model quá dài (tối đa 128 ký tự)")
        return ValidationResult(true)
    }

    fun validateRouterProfile(profile: RouterProfile): ValidationResult {
        if (profile.name.isBlank() || profile.name.length > 80) {
            return ValidationResult(false, "Tên Router phải từ 1–80 ký tự")
        }
        if (profile.connectorType == RouterConnectorType.MIKROTIK_REST_HTTPS ||
            profile.connectorType == RouterConnectorType.UNIFI_REST_HTTPS
        ) {
            val urlCheck = validateHttpsUrl(profile.urlOrHost, "URL Router/Controller HTTPS")
            if (!urlCheck.ok) return urlCheck
        } else {
            val hostTrim = profile.urlOrHost.trim()
            if (hostTrim.isBlank() || hostTrim.length > 256 ||
                hostTrim.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }
            ) {
                return ValidationResult(false, "IP/Host Router không hợp lệ (không chứa khoảng trắng hoặc ký tự điều khiển)")
            }
        }
        if (profile.port !in 1..65535) return ValidationResult(false, "Cổng kết nối phải trong 1..65535")
        if (profile.mac.isNotBlank()) {
            val norm = OuiDatabase.normalizeMac(profile.mac)
            if (!norm.matches(Regex("^[0-9A-F]{2}(:[0-9A-F]{2}){5}$"))) {
                return ValidationResult(false, "Địa chỉ MAC không đúng định dạng AA:BB:CC:DD:EE:FF")
            }
        }
        if (profile.username.length > 128 || profile.password.length > 256) {
            return ValidationResult(false, "Username/Password vượt quá giới hạn độ dài")
        }
        if (profile.pinnedCertSha256.isNotBlank()) {
            val cleanPin = profile.pinnedCertSha256.trim().lowercase().replace(":", "").replace(" ", "")
            if (!cleanPin.matches(Regex("^[0-9a-f]{64}$"))) {
                return ValidationResult(false, "Mã pin SHA-256 chứng chỉ TLS phải gồm đúng 64 ký tự hex")
            }
        }
        return ValidationResult(true)
    }

    fun validateHttpsUrl(rawUrl: String, fieldName: String = "URL"): ValidationResult {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return ValidationResult(false, "$fieldName không được để trống")
        if (trimmed.length > 256) return ValidationResult(false, "$fieldName quá dài (tối đa 256 ký tự)")
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return ValidationResult(false, "$fieldName sai cú pháp URI")
        }
        if (!"https".equals(uri.scheme, ignoreCase = true)) {
            return ValidationResult(false, "$fieldName bắt buộc sử dụng giao thức HTTPS")
        }
        if (uri.host.isNullOrBlank()) {
            return ValidationResult(false, "$fieldName thiếu tên miền hoặc IP máy chủ")
        }
        if (uri.rawUserInfo != null) {
            return ValidationResult(false, "$fieldName không được chứa username/password trong URL")
        }
        if (uri.rawQuery != null) {
            return ValidationResult(false, "$fieldName không được chứa query string (?)")
        }
        if (uri.rawFragment != null) {
            return ValidationResult(false, "$fieldName không được chứa fragment (#)")
        }
        if (uri.port != -1 && uri.port !in 1..65535) {
            return ValidationResult(false, "$fieldName có số cổng không hợp lệ (${uri.port})")
        }
        return ValidationResult(true)
    }

    fun validateVpsToken(token: String): ValidationResult {
        if (token.length > 512) return ValidationResult(false, "VPS Token quá dài (tối đa 512 ký tự)")
        if (token.any { it == '\r' || it == '\n' }) {
            return ValidationResult(false, "VPS Token không được chứa ký tự xuống dòng")
        }
        return ValidationResult(true)
    }

    fun normalizeBaseUrl(rawUrl: String): String = rawUrl.trim().trimEnd('/')
}

/**
 * Result ADT distinguishing clean absence (`NotFound`) from genuine decryption/integrity failure (`DecryptError`),
 * preventing transient Keystore glitches from causing silent credential wipes on subsequent saves.
 */
sealed class VaultLoadResult<out T> {
    data class Found<T>(val data: T) : VaultLoadResult<T>()
    data object NotFound : VaultLoadResult<Nothing>()
    data class DecryptError(val error: String, val cause: Throwable? = null) : VaultLoadResult<Nothing>()
}

internal interface VaultKeyProvider {
    fun getKey(alias: String): SecretKey?
    fun getOrCreateKey(alias: String, forceRecreate: Boolean = false): SecretKey
    fun deleteKey(alias: String)
}

internal class AndroidKeystoreVaultKeyProvider : VaultKeyProvider {
    override fun getKey(alias: String): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(alias)) return null
        return ks.getKey(alias, null) as? SecretKey
    }

    override fun getOrCreateKey(alias: String, forceRecreate: Boolean): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (forceRecreate && ks.containsAlias(alias)) {
            runCatching { ks.deleteEntry(alias) }
        }
        val existing = if (ks.containsAlias(alias)) ks.getKey(alias, null) as? SecretKey else null
        if (existing != null) return existing

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    override fun deleteKey(alias: String) {
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    }
}

/**
 * Hardware-backed Android Keystore AES-256-GCM Encrypted Credential Vault (v2.6.1 hardened / D7).
 * Stores AI keys, Router credentials, VPS sync tokens, and Device SSH/SNMP/ONVIF credentials
 * strictly inside `noBackupFilesDir`, each isolated under its own Keystore alias (with seamless
 * read fallback & migration from legacy `netsentinel-vault-v1`):
 *   - ai-provider.enc   -> netsentinel-vault-ai-v1
 *   - routers.enc       -> netsentinel-vault-routers-v1
 *   - vps-sync.enc      -> netsentinel-vault-vps-v1
 *   - device-creds.enc  -> netsentinel-vault-devcreds-v1
 *
 * Refuses to overwrite any file that previously failed to decrypt (`corruptedOrLockedFiles`)
 * until explicit `wipeAllSecrets()`. Never writes secrets in plaintext or logs.
 */
class CredentialVault internal constructor(
    private val vaultDirProvider: () -> File,
    private val keyProvider: VaultKeyProvider
) {
    constructor(context: Context) : this(
        vaultDirProvider = { context.noBackupFilesDir },
        keyProvider = AndroidKeystoreVaultKeyProvider()
    )

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
    }

    private val vaultDir: File get() = vaultDirProvider()
    private val aiFile: File get() = File(vaultDir, FILE_AI)
    private val routersFile: File get() = File(vaultDir, FILE_ROUTERS)
    private val deviceCredsFile: File get() = File(vaultDir, FILE_DEVCREDS)
    private val vpsFile: File get() = File(vaultDir, FILE_VPS)

    private val corruptedOrLockedFiles = LinkedHashSet<String>()

    @Volatile
    var lastVaultError: String? = null
        private set

    @Synchronized
    fun isFileLocked(fileName: String): Boolean = fileName in corruptedOrLockedFiles

    @Synchronized
    fun lockedFiles(): Set<String> = corruptedOrLockedFiles.toSet()

    private fun isKeyInvalidationError(err: Throwable): Boolean =
        err is KeyPermanentlyInvalidatedException ||
            err is UnrecoverableKeyException ||
            err.cause is KeyPermanentlyInvalidatedException ||
            err.cause is UnrecoverableKeyException

    private fun isPermanentCryptoError(err: Throwable): Boolean =
        isKeyInvalidationError(err) ||
            err is AEADBadTagException ||
            err is BadPaddingException ||
            err.cause is AEADBadTagException ||
            err.cause is BadPaddingException

    private fun encryptAndWrite(file: File, keyAlias: String, plaintext: String) {
        if (file.name in corruptedOrLockedFiles) {
            val msg = "Từ chối ghi đè '${file.name}' vì lỗi giải mã trước đó — dùng Xóa sạch Kho khóa để đặt lại an toàn"
            lastVaultError = msg
            throw IllegalStateException(msg)
        }
        try {
            doEncryptAndWrite(file, keyAlias, plaintext, forceRecreate = false)
            lastVaultError = null
        } catch (firstErr: Exception) {
            // ONLY recreate THIS file's dedicated alias if its key was permanently invalidated;
            // sibling vault files keep their own independent aliases untouched!
            if (!isKeyInvalidationError(firstErr)) {
                lastVaultError = firstErr.message ?: "Lỗi ghi kho khóa Keystore"
                throw firstErr
            }
            try {
                doEncryptAndWrite(file, keyAlias, plaintext, forceRecreate = true)
                lastVaultError = "Khóa Keystore ($keyAlias) đã được tạo lại do thay đổi bảo mật thiết bị"
            } catch (secondErr: Exception) {
                lastVaultError = secondErr.message ?: firstErr.message ?: "Lỗi mã hóa Keystore"
                throw secondErr
            }
        }
    }

    private fun doEncryptAndWrite(file: File, keyAlias: String, plaintext: String, forceRecreate: Boolean) {
        val key = keyProvider.getOrCreateKey(keyAlias, forceRecreate)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))

        val blob = ByteArray(1 + iv.size + ciphertext.size)
        blob[0] = iv.size.toByte()
        System.arraycopy(iv, 0, blob, 1, iv.size)
        System.arraycopy(ciphertext, 0, blob, 1 + iv.size, ciphertext.size)

        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, "${file.name}.${UUID.randomUUID().toString().take(8)}.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(blob)
                fos.flush()
                runCatching { fos.fd.sync() }
            }
            // Atomic replacement without prematurely deleting target file
            if (!tmp.renameTo(file)) {
                try {
                    Files.move(
                        tmp.toPath(),
                        file.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE
                    )
                } catch (_: Exception) {
                    Files.move(
                        tmp.toPath(),
                        file.toPath(),
                        StandardCopyOption.REPLACE_EXISTING
                    )
                }
            }
        } catch (e: Exception) {
            runCatching { if (tmp.exists()) tmp.delete() }
            throw e
        }
    }

    private fun decryptWithKeyAndRetry(alias: String, iv: ByteArray, ciphertext: ByteArray): Result<String> {
        var lastErr: Throwable? = null
        for (attempt in 0..1) {
            try {
                val key = keyProvider.getKey(alias)
                    ?: return Result.failure(IllegalStateException("Không tìm thấy khóa Keystore '$alias'"))
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                val plainBytes = cipher.doFinal(ciphertext)
                return Result.success(String(plainBytes, Charsets.UTF_8))
            } catch (e: Exception) {
                lastErr = e
                // Retry once ONLY on transient Keystore exceptions; never retry permanent crypto/tag errors
                if (attempt == 0 && !isPermanentCryptoError(e)) {
                    continue
                }
                break
            }
        }
        return Result.failure(lastErr ?: IllegalStateException("Lỗi giải mã Keystore '$alias'"))
    }

    private fun readAndDecryptResult(file: File, primaryAlias: String): VaultLoadResult<String> {
        if (!file.exists()) return VaultLoadResult.NotFound
        val blob = try {
            file.readBytes()
        } catch (e: Exception) {
            corruptedOrLockedFiles.add(file.name)
            val msg = "Không đọc được file mã hóa '${file.name}': ${e.message}"
            lastVaultError = msg
            return VaultLoadResult.DecryptError(msg, e)
        }
        if (blob.size < 14) {
            corruptedOrLockedFiles.add(file.name)
            val msg = "File mã hóa '${file.name}' bị cụt dữ liệu (${blob.size} bytes)"
            lastVaultError = msg
            return VaultLoadResult.DecryptError(msg)
        }
        val ivLen = blob[0].toInt() and 0xFF
        if (ivLen !in 12..16 || blob.size <= 1 + ivLen) {
            corruptedOrLockedFiles.add(file.name)
            val msg = "Header IV của '${file.name}' không hợp lệ (ivLen=$ivLen)"
            lastVaultError = msg
            return VaultLoadResult.DecryptError(msg)
        }
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ciphertext = blob.copyOfRange(1 + ivLen, blob.size)

        val primaryAttempt = decryptWithKeyAndRetry(primaryAlias, iv, ciphertext)
        if (primaryAttempt.isSuccess) {
            corruptedOrLockedFiles.remove(file.name)
            return VaultLoadResult.Found(primaryAttempt.getOrThrow())
        }

        // Seamless legacy read fallback from shared v1 alias (migrated automatically to primaryAlias on next write)
        if (primaryAlias != LEGACY_KEY_ALIAS) {
            val legacyAttempt = decryptWithKeyAndRetry(LEGACY_KEY_ALIAS, iv, ciphertext)
            if (legacyAttempt.isSuccess) {
                corruptedOrLockedFiles.remove(file.name)
                return VaultLoadResult.Found(legacyAttempt.getOrThrow())
            }
        }

        val err = primaryAttempt.exceptionOrNull()
        corruptedOrLockedFiles.add(file.name)
        val msg = "Lỗi giải mã '${file.name}' (đã khóa ghi đè để bảo vệ dữ liệu): ${err?.message ?: "Keystore decrypt failed"}"
        lastVaultError = msg
        return VaultLoadResult.DecryptError(msg, err)
    }

    private inline fun <T> decodeVaultFile(
        file: File,
        keyAlias: String,
        decode: (String) -> T
    ): VaultLoadResult<T> {
        return when (val raw = readAndDecryptResult(file, keyAlias)) {
            is VaultLoadResult.NotFound -> VaultLoadResult.NotFound
            is VaultLoadResult.DecryptError -> raw
            is VaultLoadResult.Found -> try {
                VaultLoadResult.Found(decode(raw.data))
            } catch (e: Exception) {
                corruptedOrLockedFiles.add(file.name)
                val msg = "Lỗi giải mã JSON '${file.name}' (đã khóa ghi đè): ${e.message}"
                lastVaultError = msg
                VaultLoadResult.DecryptError(msg, e)
            }
        }
    }

    @Synchronized
    fun loadAiProviderResult(): VaultLoadResult<AiProviderConfig> =
        decodeVaultFile(aiFile, KEY_ALIAS_AI) { json.decodeFromString<AiProviderConfig>(it) }

    @Synchronized
    fun loadAiProvider(): AiProviderConfig = when (val res = loadAiProviderResult()) {
        is VaultLoadResult.Found -> res.data
        else -> AiProviderConfig()
    }

    @Synchronized
    fun saveAiProvider(config: AiProviderConfig): Boolean =
        runCatching {
            encryptAndWrite(aiFile, KEY_ALIAS_AI, json.encodeToString(config))
            true
        }.getOrDefault(false)

    @Synchronized
    fun loadRoutersResult(): VaultLoadResult<List<RouterProfile>> =
        decodeVaultFile(routersFile, KEY_ALIAS_ROUTERS) { json.decodeFromString<List<RouterProfile>>(it) }

    @Synchronized
    fun loadRouters(): List<RouterProfile> = when (val res = loadRoutersResult()) {
        is VaultLoadResult.Found -> res.data
        else -> emptyList()
    }

    @Synchronized
    fun saveRouters(routers: List<RouterProfile>): Boolean =
        runCatching {
            encryptAndWrite(routersFile, KEY_ALIAS_ROUTERS, json.encodeToString(routers))
            true
        }.getOrDefault(false)

    @Synchronized
    fun loadDeviceCredentialsResult(): VaultLoadResult<Map<String, DeviceCredentials>> =
        decodeVaultFile(deviceCredsFile, KEY_ALIAS_DEVCREDS) { raw ->
            json.decodeFromString<List<DeviceCredentials>>(raw).associateBy { cred ->
                if (cred.networkProfileId.isBlank()) cred.ip else "${cred.networkProfileId}|${cred.ip}"
            }
        }

    @Synchronized
    fun loadDeviceCredentials(): Map<String, DeviceCredentials> = when (val res = loadDeviceCredentialsResult()) {
        is VaultLoadResult.Found -> res.data
        else -> emptyMap()
    }

    @Synchronized
    fun saveDeviceCredentials(creds: Map<String, DeviceCredentials>): Boolean =
        runCatching {
            encryptAndWrite(deviceCredsFile, KEY_ALIAS_DEVCREDS, json.encodeToString(creds.values.toList()))
            true
        }.getOrDefault(false)

    @Synchronized
    fun loadVpsConfigResult(): VaultLoadResult<VpsSyncConfig> =
        decodeVaultFile(vpsFile, KEY_ALIAS_VPS) { json.decodeFromString<VpsSyncConfig>(it) }

    @Synchronized
    fun loadVpsConfig(): VpsSyncConfig = when (val res = loadVpsConfigResult()) {
        is VaultLoadResult.Found -> res.data
        else -> VpsSyncConfig()
    }

    @Synchronized
    fun saveVpsConfig(config: VpsSyncConfig): Boolean =
        runCatching {
            encryptAndWrite(vpsFile, KEY_ALIAS_VPS, json.encodeToString(config))
            true
        }.getOrDefault(false)

    @Synchronized
    fun wipeAllSecrets() {
        val dir = vaultDir
        listOf(aiFile, routersFile, deviceCredsFile, vpsFile).forEach { f ->
            runCatching { if (f.exists()) f.delete() }
        }
        // Delete any leftover temporary files
        runCatching {
            dir.listFiles()?.forEach { child ->
                if (child.isFile && child.name.endsWith(".tmp")) {
                    runCatching { child.delete() }
                }
            }
        }
        ALL_KEY_ALIASES.forEach { alias ->
            runCatching { keyProvider.deleteKey(alias) }
        }
        corruptedOrLockedFiles.clear()
        lastVaultError = null
    }

    @Synchronized
    fun vaultStatusSummary(): String {
        val aiEnc = if (aiFile.exists()) FILE_AI else "chưa lưu AI"
        val rtrEnc = if (routersFile.exists()) FILE_ROUTERS else "chưa lưu Router"
        val vpsEnc = if (vpsFile.exists()) FILE_VPS else "chưa lưu VPS"
        val devEnc = if (deviceCredsFile.exists()) FILE_DEVCREDS else "chưa lưu DeviceCreds"
        val lockNote = if (corruptedOrLockedFiles.isNotEmpty()) {
            " • CẢNH BÁO khóa lỗi giải mã: ${corruptedOrLockedFiles.joinToString()}"
        } else ""
        return "Android Keystore AES-256-GCM (per-file aliases) • noBackupFilesDir [$aiEnc, $rtrEnc, $vpsEnc, $devEnc]$lockNote"
    }

    companion object {
        internal const val FILE_AI = "ai-provider.enc"
        internal const val FILE_ROUTERS = "routers.enc"
        internal const val FILE_VPS = "vps-sync.enc"
        internal const val FILE_DEVCREDS = "device-creds.enc"

        internal const val LEGACY_KEY_ALIAS = "netsentinel-vault-v1"
        internal const val KEY_ALIAS_AI = "netsentinel-vault-ai-v1"
        internal const val KEY_ALIAS_ROUTERS = "netsentinel-vault-routers-v1"
        internal const val KEY_ALIAS_VPS = "netsentinel-vault-vps-v1"
        internal const val KEY_ALIAS_DEVCREDS = "netsentinel-vault-devcreds-v1"

        private val ALL_KEY_ALIASES = listOf(
            KEY_ALIAS_AI,
            KEY_ALIAS_ROUTERS,
            KEY_ALIAS_VPS,
            KEY_ALIAS_DEVCREDS,
            LEGACY_KEY_ALIAS
        )
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
