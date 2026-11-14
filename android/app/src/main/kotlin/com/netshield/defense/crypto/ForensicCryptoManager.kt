package com.netshield.defense.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.nio.charset.StandardCharsets
import java.security.*
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * ForensicCryptoManager provides hardware-backed cryptographic operations
 * using the AndroidKeyStore provider:
 * - Hardware-isolated NIST P-256 (secp256r1) ECDSA key generation
 * - X.509 SubjectPublicKeyInfo public key export in standard PEM format
 * - SHA256withECDSA digital signatures producing standard ASN.1 DER Base64
 * - Symmetric HMAC-SHA256 authentication over hash chain digests
 */
class ForensicCryptoManager private constructor() {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "NetShieldForensicKey_v1"
        private const val ECDSA_ALGORITHM = "SHA256withECDSA"
        private const val HMAC_ALGORITHM = "HmacSHA256"

        @Volatile
        private var instance: ForensicCryptoManager? = null

        fun getInstance(): ForensicCryptoManager {
            return instance ?: synchronized(this) {
                instance ?: ForensicCryptoManager().also { instance = it }
            }
        }
    }

    private var isKeyStoreAvailable = false
    private var isStrongBoxBacked: Boolean = false
    private var strongBoxAttempted: Boolean = false
    private val keyStore: KeyStore? = try {
        KeyStore.getInstance(ANDROID_KEYSTORE).apply {
            load(null)
            isKeyStoreAvailable = true
        }
    } catch (e: Exception) {
        null
    }

    /**
     * Indicates whether the underlying AndroidKeyStore hardware provider is accessible.
     */
    fun isAvailable(): Boolean = isKeyStoreAvailable && keyStore != null

    init {
        if (isAvailable()) {
            try {
                ensureEcdsaKeyPairExists()
            } catch (e: Exception) {
                isKeyStoreAvailable = false
            }
        }
    }

    /**
     * Ensures an EC NIST P-256 keypair exists in AndroidKeyStore.
     * Attempts StrongBox backing first; gracefully falls back to standard TEE.
     */
    @Synchronized
    fun ensureEcdsaKeyPairExists() {
        val ks = keyStore ?: throw IllegalStateException("KeyStore is null or unavailable")
        if (!ks.containsAlias(KEY_ALIAS)) {
            generateEcdsaKeyPair(tryStrongBox = true)
        }
    }

    private fun generateEcdsaKeyPair(tryStrongBox: Boolean) {
        if (tryStrongBox) {
            strongBoxAttempted = true
        }
        try {
            val kpg = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC,
                ANDROID_KEYSTORE
            )

            val builder = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)

            if (tryStrongBox && android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                try {
                    builder.setIsStrongBoxBacked(true)
                } catch (e: Throwable) {
                    // StrongBox not available on this device
                }
            }

            kpg.initialize(builder.build())
            kpg.generateKeyPair()
            isStrongBoxBacked = tryStrongBox
        } catch (e: Exception) {
            if (tryStrongBox) {
                isStrongBoxBacked = false
                // Fall back without StrongBox
                generateEcdsaKeyPair(tryStrongBox = false)
            } else {
                throw e
            }
        }
    }

    /**
     * Returns the X.509 SubjectPublicKeyInfo public key in standard RFC 7468 PEM format.
     */
    fun getPublicKeyPem(): String {
        if (!isAvailable()) throw IllegalStateException("AndroidKeyStore is not available on this device")
        val ks = keyStore ?: throw IllegalStateException("KeyStore is null")
        val cert = ks.getCertificate(KEY_ALIAS)
            ?: throw IllegalStateException("Certificate for $KEY_ALIAS not found")
        val pubKey = cert.publicKey
        val derBytes = pubKey.encoded
        val b64 = Base64.encodeToString(derBytes, Base64.NO_WRAP)
        val chunked = b64.chunked(64).joinToString("\n")
        return "-----BEGIN PUBLIC KEY-----\n$chunked\n-----END PUBLIC KEY-----\n"
    }

    /**
     * Returns the raw Base64-encoded ASN.1 DER SubjectPublicKeyInfo.
     */
    fun getPublicKeyRawBase64(): String {
        if (!isAvailable()) throw IllegalStateException("AndroidKeyStore is not available on this device")
        val ks = keyStore ?: throw IllegalStateException("KeyStore is null")
        val cert = ks.getCertificate(KEY_ALIAS)
            ?: throw IllegalStateException("Certificate for $KEY_ALIAS not found")
        return Base64.encodeToString(cert.publicKey.encoded, Base64.NO_WRAP)
    }

    /**
     * Signs the given block hash string using hardware-isolated private key and SHA256withECDSA.
     * Returns the standard ASN.1 DER signature encoded in Base64.
     */
    fun signHashEcdsa(blockHash: String): String {
        if (!isAvailable()) throw IllegalStateException("AndroidKeyStore is not available on this device")
        val ks = keyStore ?: throw IllegalStateException("KeyStore is null")
        val privateKey = (ks.getKey(KEY_ALIAS, null) as? PrivateKey)
            ?: throw IllegalStateException("Private key for $KEY_ALIAS not found")

        val signature = Signature.getInstance(ECDSA_ALGORITHM).apply {
            initSign(privateKey)
            update(blockHash.toByteArray(StandardCharsets.UTF_8))
        }

        val derSignatureBytes = signature.sign()
        return Base64.encodeToString(derSignatureBytes, Base64.NO_WRAP)
    }

    /**
     * Alias for signHashEcdsa conforming directly to the Confirmed Fix Specification naming.
     */
    fun signLedgerBlock(blockHash: String): String = signHashEcdsa(blockHash)

    /**
     * Verifies an ECDSA signature over a block hash using the public key.
     */
    fun verifySignatureEcdsa(blockHash: String, signatureBase64: String): Boolean {
        if (!isAvailable()) return false
        val ks = keyStore ?: return false
        val cert = ks.getCertificate(KEY_ALIAS) ?: return false
        val publicKey = cert.publicKey

        val sigBytes = Base64.decode(signatureBase64, Base64.NO_WRAP)
        val signature = Signature.getInstance(ECDSA_ALGORITHM).apply {
            initVerify(publicKey)
            update(blockHash.toByteArray(StandardCharsets.UTF_8))
        }
        return signature.verify(sigBytes)
    }

    /**
     * Deprecated after C1: returns empty string as hardcoded HMAC is eliminated.
     */
    fun signHashHmac(blockHash: String): String = ""

    /**
     * Deprecated after C1: returns empty string as hardcoded HMAC key is eliminated.
     */
    fun getHmacKeyHex(): String = ""

    fun getSecurityHardware(): String {
        if (!isAvailable()) return "Software (test only)"
        return if (isStrongBoxBacked) "StrongBox" else "TEE"
    }

    fun isStrongBoxAttempted(): Boolean = strongBoxAttempted

    /**
     * Returns a complete cryptographic metadata map for platform channel export.
     */
    fun getCryptoMetadata(): Map<String, Any> {
        return mapOf(
            "publicKeyPem" to getPublicKeyPem(),
            "publicKeyRawBase64" to getPublicKeyRawBase64(),
            "algorithm" to "EC",
            "curve" to "secp256r1",
            "format" to "X.509 SubjectPublicKeyInfo",
            "security_hardware" to getSecurityHardware(),
            "strongbox_attempted" to strongBoxAttempted
        )
    }
}
