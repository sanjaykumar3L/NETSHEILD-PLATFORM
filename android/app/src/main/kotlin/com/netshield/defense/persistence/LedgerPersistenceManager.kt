package com.netshield.defense.persistence

import android.content.Context
import android.util.Log
import com.netshield.defense.crypto.ForensicCryptoManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * LedgerBlock represents a single hash-chained block in the persistent forensic ledger
 * as specified in NetShield Confirmed Fix Specification (Fix 2).
 */
data class LedgerBlock(
    val index: Int = 0,
    val timestamp: Long,
    val detectorName: String,
    val evidence: String,
    val prevHash: String,   // SHA-256 hex of the previous block's blockHash; "0".repeat(64) for the first block
    val blockHash: String,  // SHA-256 of (index|prevHash|timestamp|detectorName|evidence), computed before signing
    val signature: String   // Base64 output of ForensicCryptoManager.signLedgerBlock(blockHash)
) {
    fun toJsonObject(): JSONObject {
        return JSONObject().apply {
            put("index", index)
            put("timestamp", timestamp)
            put("detectorName", detectorName)
            put("evidence", evidence)
            put("prevHash", prevHash)
            put("blockHash", blockHash)
            put("signature", signature)
        }
    }

    fun toMap(): Map<String, Any> {
        return mapOf(
            "index" to index,
            "timestamp" to timestamp,
            "detectorName" to detectorName,
            "evidence" to evidence,
            "prevHash" to prevHash,
            "blockHash" to blockHash,
            "signature" to signature
        )
    }

    companion object {
        fun fromJsonObject(obj: JSONObject): LedgerBlock {
            val idx = obj.optInt("index", 0)
            val ts = obj.optLong("timestamp", System.currentTimeMillis())
            val name = obj.optString("detectorName", obj.optString("event_type", "UNKNOWN"))
            val ev = obj.optString("evidence", obj.optString("payload", ""))
            val prev = obj.optString("prevHash", obj.optString("previous_hash", "0".repeat(64)))
            val hash = obj.optString("blockHash", obj.optString("hash", ""))
            val sig = obj.optString("signature", obj.optString("ecdsa_signature", ""))

            return LedgerBlock(
                index = idx,
                timestamp = ts,
                detectorName = name,
                evidence = ev,
                prevHash = prev,
                blockHash = hash,
                signature = sig
            )
        }
    }
}

/**
 * LedgerPersistenceManager manages local file persistence with cryptographic hash-chaining
 * and digital signatures as specified in NetShield Confirmed Fix Specification (Fix 2).
 *
 * Saved to: /data/data/com.netshield.defense/files/ledger_blocks.json
 */
object LedgerPersistenceManager {
    private const val TAG = "LedgerPersistence"
    private const val FILE_NAME = "ledger_blocks.json"
    private val lock = Any()

    private fun getLedgerFile(context: Context): File {
        return File(context.filesDir, FILE_NAME)
    }

    private fun computeSha256(input: String): String {
        val md = MessageDigest.getInstance("SHA-256")
        val digest = md.digest(input.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    /**
     * Appends a newly created block to private disk storage with cryptographic hash-chaining.
     * Step 2: Reads previous block's blockHash, sets prevHash, computes SHA-256(timestamp + detectorName + evidence + prevHash),
     * signs the blockHash via ForensicCryptoManager, and writes atomically using a temp file.
     */
    fun persistBlock(
        context: Context,
        detectorName: String,
        evidence: String,
        timestamp: Long = System.currentTimeMillis()
    ): LedgerBlock? {
        return synchronized(lock) {
            try {
                val file = getLedgerFile(context)
                val existingBlocks = loadAllBlocksTyped(context)

                val newIndex = existingBlocks.size
                // 1. Determine prevHash: use last block's blockHash, or 64 zeroes if first entry
                val prevHash = if (existingBlocks.isNotEmpty()) {
                    existingBlocks.last().blockHash
                } else {
                    "0".repeat(64)
                }

                // 2. Compute blockHash as SHA-256(index|prevHash|timestamp|detectorName|evidence)
                // Aligned with LedgerBlock.calculateHash canonical formula (H5)
                val rawToHash = "$newIndex|$prevHash|$timestamp|$detectorName|$evidence"
                val blockHash = computeSha256(rawToHash)

                // 3. Call ForensicCryptoManager.signLedgerBlock(blockHash) to produce signature
                val cryptoManager = ForensicCryptoManager.getInstance()
                val signature = cryptoManager.signLedgerBlock(blockHash)

                val newBlock = LedgerBlock(
                    index = newIndex,
                    timestamp = timestamp,
                    detectorName = detectorName,
                    evidence = evidence,
                    prevHash = prevHash,
                    blockHash = blockHash,
                    signature = signature
                )

                // 4. Append to JSON array and atomic write
                val jsonArray = JSONArray()
                existingBlocks.forEach { jsonArray.put(it.toJsonObject()) }
                jsonArray.put(newBlock.toJsonObject())

                val tempFile = File(context.filesDir, "$FILE_NAME.tmp")
                tempFile.writeText(jsonArray.toString(2), StandardCharsets.UTF_8)
                if (!tempFile.renameTo(file)) {
                    tempFile.copyTo(file, overwrite = true)
                    tempFile.delete()
                }

                Log.i(TAG, "LedgerBlock chained successfully (idx: ${existingBlocks.size}, hash: ${blockHash.take(16)}...)")
                newBlock
            } catch (e: Exception) {
                Log.e(TAG, "Failed persisting hash-chained ledger block: ${e.message}", e)
                null
            }
        }
    }

    /**
     * Overload for map-based payloads from Flutter platform channels.
     */
    fun persistBlock(context: Context, blockData: Map<String, Any>): Boolean {
        val name = blockData["detectorName"]?.toString()
            ?: blockData["event_type"]?.toString()
            ?: "INCIDENT"
        val ev = blockData["evidence"]?.toString()
            ?: blockData["payload"]?.toString()
            ?: blockData.toString()
        val ts = (blockData["timestamp"] as? Number)?.toLong() ?: System.currentTimeMillis()

        val block = persistBlock(context, name, ev, ts)
        return block != null
    }

    /**
     * Loads all typed LedgerBlocks from private storage.
     */
    fun loadAllBlocksTyped(context: Context): List<LedgerBlock> {
        return synchronized(lock) {
            try {
                val file = getLedgerFile(context)
                if (!file.exists()) return emptyList()

                val content = file.readText(StandardCharsets.UTF_8)
                if (content.isBlank()) return emptyList()

                val jsonArray = JSONArray(content)
                val list = mutableListOf<LedgerBlock>()
                for (i in 0 until jsonArray.length()) {
                    list.add(LedgerBlock.fromJsonObject(jsonArray.getJSONObject(i)))
                }
                list
            } catch (e: Exception) {
                Log.e(TAG, "Failed reading ledger blocks: ${e.message}", e)
                emptyList()
            }
        }
    }

    /**
     * Loads all persisted blocks as Maps for platform channel export.
     */
    fun loadAllBlocks(context: Context): List<Map<String, Any>> {
        return loadAllBlocksTyped(context).map { it.toMap() }
    }

    /**
     * Verifies the full cryptographic hash-chain integrity of all persisted blocks.
     * Note on circularity (H5): Re-checking ECDSA with the device's own public key verifies
     * internal consistency and detects tampering on disk, but true external tamper-evidence
     * requires verification via verify.py on an independent workstation.
     */
    fun verifyChainIntegrity(context: Context): Boolean {
        return synchronized(lock) {
            val blocks = loadAllBlocksTyped(context)
            if (blocks.isEmpty()) {
                Log.i(TAG, "verifyChainIntegrity: Chain is empty, integrity intact.")
                return true
            }

            val cryptoManager = ForensicCryptoManager.getInstance()
            val genesisPrevHash = "0".repeat(64)

            for (i in blocks.indices) {
                val block = blocks[i]

                // 1. Check prevHash linkage
                if (i == 0) {
                    if (block.prevHash != genesisPrevHash) {
                        Log.e(TAG, "verifyChainIntegrity [FAIL]: Chain-link mismatch at Genesis block 0! Expected $genesisPrevHash, found ${block.prevHash}")
                        return false
                    }
                } else {
                    val prevBlock = blocks[i - 1]
                    if (block.prevHash != prevBlock.blockHash) {
                        Log.e(TAG, "verifyChainIntegrity [FAIL]: Chain-link mismatch at block $i! Expected prevHash=${prevBlock.blockHash}, found=${block.prevHash}")
                        return false
                    }
                }

                // 2. Recompute and verify blockHash using canonical block string formula (H5)
                val rawToHash = "${block.index}|${block.prevHash}|${block.timestamp}|${block.detectorName}|${block.evidence}"
                val computedHash = computeSha256(rawToHash)
                if (!block.blockHash.equals(computedHash, ignoreCase = true)) {
                    Log.e(TAG, "verifyChainIntegrity [FAIL]: Hash mismatch at block $i! Expected $computedHash, found ${block.blockHash}")
                    return false
                }

                // 3. Verify digital signature using public key
                val isSignatureValid = cryptoManager.verifySignatureEcdsa(block.blockHash, block.signature)
                if (!isSignatureValid) {
                    Log.e(TAG, "verifyChainIntegrity [FAIL]: Signature mismatch at block $i! Block hash: ${block.blockHash}")
                    return false
                }
            }

            Log.i(TAG, "verifyChainIntegrity [PASS]: All ${blocks.size} blocks sequentially linked, digested, and signed.")
            true
        }
    }

    /**
     * Clears all persisted blocks from local storage.
     */
    fun clearPersistedLedger(context: Context): Boolean {
        return synchronized(lock) {
            try {
                val file = getLedgerFile(context)
                if (file.exists()) file.delete() else true
            } catch (e: Exception) {
                Log.e(TAG, "Failed clearing persisted ledger: ${e.message}", e)
                false
            }
        }
    }
}
