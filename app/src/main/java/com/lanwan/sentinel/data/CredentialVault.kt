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
import java.security.KeyStore
import java.security.UnrecoverableKeyException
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
 * Hardware-backed Android Keystore AES-256-GCM Encrypted Credential Vault.
 * Stores AI keys, Router credentials, and Device SSH/SNMP/ONVIF credentials strictly inside noBackupFilesDir:
 *   - ai-provider.enc
 *   - routers.enc
 *   - device-creds.enc
 * Never writes secrets in plaintext or logs.
 */
class CredentialVault(private val context: Context) {

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        coerceInputValues = true
    }

    private val aiFile: File get() = File(context.noBackupFilesDir, "ai-provider.enc")
    private val routersFile: File get() = File(context.noBackupFilesDir, "routers.enc")
    private val deviceCredsFile: File get() = File(context.noBackupFilesDir, "device-creds.enc")
    private val vpsFile: File get() = File(context.noBackupFilesDir, "vps-sync.enc")

    @Volatile
    var lastVaultError: String? = null
        private set

    private fun getOrCreateMasterKey(forceRecreate: Boolean = false): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (forceRecreate && ks.containsAlias(KEY_ALIAS)) {
            runCatching { ks.deleteEntry(KEY_ALIAS) }
        }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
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

    private fun encryptAndWrite(file: File, plaintext: String) {
        try {
            doEncryptAndWrite(file, plaintext, forceRecreate = false)
            lastVaultError = null
        } catch (firstErr: Exception) {
            // ONLY recreate the shared Keystore alias if the key itself was permanently invalidated;
            // NEVER wipe KEY_ALIAS on transient IOException / storage errors (which would destroy sibling .enc files!).
            val isKeyInvalidated = firstErr is KeyPermanentlyInvalidatedException ||
                firstErr is UnrecoverableKeyException ||
                firstErr.cause is KeyPermanentlyInvalidatedException ||
                firstErr.cause is UnrecoverableKeyException
            if (!isKeyInvalidated) {
                lastVaultError = firstErr.message ?: "Lỗi ghi kho khóa Keystore"
                throw firstErr
            }
            try {
                doEncryptAndWrite(file, plaintext, forceRecreate = true)
                lastVaultError = "Khóa Keystore đã được tạo lại do thay đổi bảo mật thiết bị"
            } catch (secondErr: Exception) {
                lastVaultError = secondErr.message ?: firstErr.message ?: "Lỗi mã hóa Keystore"
                throw secondErr
            }
        }
    }

    private fun doEncryptAndWrite(file: File, plaintext: String, forceRecreate: Boolean) {
        val key = getOrCreateMasterKey(forceRecreate)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv // 12 bytes
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))

        val blob = ByteArray(1 + iv.size + ciphertext.size)
        blob[0] = iv.size.toByte()
        System.arraycopy(iv, 0, blob, 1, iv.size)
        System.arraycopy(ciphertext, 0, blob, 1 + iv.size, ciphertext.size)

        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, "${file.name}.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(blob)
                fos.flush()
                runCatching { fos.fd.sync() }
            }
            if (!tmp.renameTo(file)) {
                file.delete()
                if (!tmp.renameTo(file)) {
                    tmp.copyTo(file, overwrite = true)
                    tmp.delete()
                }
            }
        } catch (e: Exception) {
            runCatching { tmp.delete() }
            throw e
        }
    }

    private fun readAndDecrypt(file: File): String? {
        if (!file.exists()) return null
        val blob = file.readBytes()
        if (blob.size < 14) return null
        val ivLen = blob[0].toInt() and 0xFF
        if (ivLen !in 12..16 || blob.size <= 1 + ivLen) return null
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ciphertext = blob.copyOfRange(1 + ivLen, blob.size)
        val key = getOrCreateMasterKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        val plainBytes = cipher.doFinal(ciphertext)
        return String(plainBytes, Charsets.UTF_8)
    }

    @Synchronized
    fun loadAiProvider(): AiProviderConfig {
        return runCatching {
            val raw = readAndDecrypt(aiFile) ?: return AiProviderConfig()
            json.decodeFromString<AiProviderConfig>(raw)
        }.getOrDefault(AiProviderConfig())
    }

    @Synchronized
    fun saveAiProvider(config: AiProviderConfig): Boolean =
        runCatching {
            encryptAndWrite(aiFile, json.encodeToString(config))
            true
        }.getOrDefault(false)

    @Synchronized
    fun loadRouters(): List<RouterProfile> {
        return runCatching {
            val raw = readAndDecrypt(routersFile) ?: return emptyList()
            json.decodeFromString<List<RouterProfile>>(raw)
        }.getOrDefault(emptyList())
    }

    @Synchronized
    fun saveRouters(routers: List<RouterProfile>): Boolean =
        runCatching {
            encryptAndWrite(routersFile, json.encodeToString(routers))
            true
        }.getOrDefault(false)

    @Synchronized
    fun loadDeviceCredentials(): Map<String, DeviceCredentials> {
        return runCatching {
            val raw = readAndDecrypt(deviceCredsFile) ?: return emptyMap()
            json.decodeFromString<List<DeviceCredentials>>(raw).associateBy { cred ->
                if (cred.networkProfileId.isBlank()) cred.ip else "${cred.networkProfileId}|${cred.ip}"
            }
        }.getOrDefault(emptyMap())
    }

    @Synchronized
    fun saveDeviceCredentials(creds: Map<String, DeviceCredentials>): Boolean =
        runCatching {
            encryptAndWrite(deviceCredsFile, json.encodeToString(creds.values.toList()))
            true
        }.getOrDefault(false)

    @Synchronized
    fun loadVpsConfig(): VpsSyncConfig {
        return runCatching {
            val raw = readAndDecrypt(vpsFile) ?: return VpsSyncConfig()
            json.decodeFromString<VpsSyncConfig>(raw)
        }.getOrDefault(VpsSyncConfig())
    }

    @Synchronized
    fun saveVpsConfig(config: VpsSyncConfig): Boolean =
        runCatching {
            encryptAndWrite(vpsFile, json.encodeToString(config))
            true
        }.getOrDefault(false)

    @Synchronized
    fun wipeAllSecrets() {
        runCatching { if (aiFile.exists()) aiFile.delete() }
        runCatching { if (routersFile.exists()) routersFile.delete() }
        runCatching { if (deviceCredsFile.exists()) deviceCredsFile.delete() }
        runCatching { if (vpsFile.exists()) vpsFile.delete() }
    }

    fun vaultStatusSummary(): String {
        val aiEnc = if (aiFile.exists()) "ai-provider.enc" else "chưa lưu AI"
        val rtrEnc = if (routersFile.exists()) "routers.enc" else "chưa lưu Router"
        val vpsEnc = if (vpsFile.exists()) "vps-sync.enc" else "chưa lưu VPS"
        return "Android Keystore AES-256-GCM ($KEY_ALIAS) • noBackupFilesDir [$aiEnc, $rtrEnc, $vpsEnc]"
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "netsentinel-vault-v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
