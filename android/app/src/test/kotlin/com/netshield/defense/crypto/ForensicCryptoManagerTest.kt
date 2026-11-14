package com.netshield.defense.crypto

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.InputStream
import java.io.OutputStream
import java.security.*
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.ECGenParameterSpec
import java.util.*

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ForensicCryptoManagerTest {

    class TestCertificate(private val pubKey: PublicKey) : Certificate("X.509") {
        override fun getEncoded(): ByteArray = pubKey.encoded
        override fun verify(key: PublicKey?) {}
        override fun verify(key: PublicKey?, sigProvider: String?) {}
        override fun toString(): String = "TestCertificate"
        override fun getPublicKey(): PublicKey = pubKey
    }

    class TestAndroidKeyStoreSpi : KeyStoreSpi() {
        companion object {
            var keyEntry: KeyStore.PrivateKeyEntry? = null
        }
        override fun engineGetKey(alias: String?, password: CharArray?): Key? = keyEntry?.privateKey
        override fun engineGetCertificateChain(alias: String?): Array<Certificate>? = keyEntry?.certificateChain
        override fun engineGetCertificate(alias: String?): Certificate? = keyEntry?.certificate
        override fun engineGetCreationDate(alias: String?): Date = Date()
        override fun engineSetKeyEntry(alias: String?, key: Key?, password: CharArray?, chain: Array<out Certificate>?) {}
        override fun engineSetKeyEntry(alias: String?, key: ByteArray?, chain: Array<out Certificate>?) {}
        override fun engineSetCertificateEntry(alias: String?, cert: Certificate?) {}
        override fun engineDeleteEntry(alias: String?) {}
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(listOf("NetShieldForensicKey_v1"))
        override fun engineContainsAlias(alias: String?): Boolean = (keyEntry != null && alias == "NetShieldForensicKey_v1")
        override fun engineSize(): Int = if (keyEntry != null) 1 else 0
        override fun engineIsKeyEntry(alias: String?): Boolean = engineContainsAlias(alias)
        override fun engineIsCertificateEntry(alias: String?): Boolean = false
        override fun engineGetCertificateAlias(cert: Certificate?): String? = if (cert == keyEntry?.certificate) "NetShieldForensicKey_v1" else null
        override fun engineStore(stream: OutputStream?, password: CharArray?) {}
        override fun engineLoad(stream: InputStream?, password: CharArray?) {}
    }

    class TestKeyPairGeneratorSpi : KeyPairGeneratorSpi() {
        private val standardKpg: KeyPairGenerator = KeyPairGenerator.getInstance("EC")
        override fun initialize(keysize: Int, random: SecureRandom?) {
            standardKpg.initialize(keysize, random)
        }
        override fun initialize(params: AlgorithmParameterSpec?, random: SecureRandom?) {
            standardKpg.initialize(ECGenParameterSpec("secp256r1"), random)
        }
        override fun generateKeyPair(): KeyPair {
            val kp = standardKpg.generateKeyPair()
            val cert = TestCertificate(kp.public)
            TestAndroidKeyStoreSpi.keyEntry = KeyStore.PrivateKeyEntry(kp.private, arrayOf(cert))
            return kp
        }
    }

    class TestAndroidKeyStoreProvider : Provider("AndroidKeyStore", 1.0, "Test AndroidKeyStore Provider") {
        init {
            put("KeyStore.AndroidKeyStore", TestAndroidKeyStoreSpi::class.java.name)
            put("KeyPairGenerator.EC", TestKeyPairGeneratorSpi::class.java.name)
        }
    }

    companion object {
        @JvmStatic
        @BeforeClass
        fun setupTestKeyStore() {
            Security.removeProvider("AndroidKeyStore")
            Security.insertProviderAt(TestAndroidKeyStoreProvider(), 1)
        }
    }

    @Test
    fun testProductionSignAndVerifyEcdsa() {
        val manager = ForensicCryptoManager.getInstance()
        val testHash = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"

        val signature = manager.signHashEcdsa(testHash)
        assertNotNull("Signature must not be null", signature)
        assertTrue("Signature must not be empty", signature.isNotEmpty())

        val isValid = manager.verifySignatureEcdsa(testHash, signature)
        assertTrue("ECDSA signature must verify with public key", isValid)
    }
}
