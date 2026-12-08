package com.spookymallard.wblk.nativecore

import org.json.JSONArray
import org.json.JSONObject

data class RemoteDriveInfo(
    val driveId: Int,
    val label: String,
    val totalBlocks: Long,
    val blockSize: Int,
    val sizeGiB: Double,
    val writable: Boolean,
    val oDirect: Boolean,
)

data class ScanDrivesResult(
    val ok: Boolean,
    val error: String?,
    val serverPubkey: String,
    val sessionFp: String,
    val handshakeMs: Double,
    val drives: List<RemoteDriveInfo>,
)

data class MountDriveResult(
    val ok: Boolean,
    val error: String?,
    val driveId: Int,
    val label: String,
    val fsType: String,
    val totalBytes: Long,
    val rootDocId: String,
)

data class MountedDriveSummary(
    val driveId: Int,
    val label: String,
    val fsType: String,
    val totalBytes: Long,
    val rootDocId: String,
)

data class FsEntryInfo(
    val docId: String,
    val name: String,
    val isDir: Boolean,
    val size: Long,
    val modifiedMs: Long,
)

data class BenchPhaseInfo(
    val name: String,
    val mbPerSec: Double,
    val opsPerSec: Double,
    val avgMs: Double,
    val p95Ms: Double,
    val nacks: Long,
)

data class BenchRunResult(
    val ok: Boolean,
    val error: String?,
    val handshakeMs: Double,
    val phases: List<BenchPhaseInfo>,
)

data class DriveStatsInfo(
    val ok: Boolean,
    val error: String?,
    val blocksRead: Long,
    val blocksWritten: Long,
    val bytesRead: Long,
    val bytesWritten: Long,
    val chunksReceived: Long,
    val chunksSent: Long,
    val nacksSent: Long,
    val nacksReceived: Long,
    val retransmitsSent: Long,
    val authFailures: Long,
    val replaysDropped: Long,
    val rekeys: Long,
    val cacheHits: Long,
    val cacheMisses: Long,
    val prefetchBlocks: Long,
)

object WblkNative {
    init {
        System.loadLibrary("wblk_android")
    }

    external fun nativeScanDrives(
        serverAddr: String,
        pubkey: String,
        tofu: Boolean,
        knownServersPath: String,
    ): String

    external fun nativeMountDrive(
        serverAddr: String,
        driveId: Int,
        pubkey: String,
        tofu: Boolean,
        knownServersPath: String,
    ): String

    external fun nativeUnmountDrive(driveId: Int): Boolean
    external fun nativeUnmountAll(): Boolean
    external fun nativeMountedDrivesJson(): String
    external fun nativeListDir(driveId: Int, docId: String): String
    external fun nativeStatEntry(driveId: Int, docId: String): String
    external fun nativeReadFileChunk(driveId: Int, docId: String, offset: Long, length: Int): ByteArray
    external fun nativeGetStats(driveId: Int): String

    external fun nativeRunBenchmark(
        serverAddr: String,
        driveId: Int,
        pubkey: String,
        tofu: Boolean,
        knownServersPath: String,
        sizeMb: Int,
        windowBlocks: Int,
        prefetch: Boolean,
    ): String

    fun scanDrives(
        serverAddr: String,
        pubkey: String,
        tofu: Boolean,
        knownServersPath: String,
    ): ScanDrivesResult = try {
        val obj = JSONObject(nativeScanDrives(serverAddr, pubkey, tofu, knownServersPath))
        val arr = obj.optJSONArray("drives") ?: JSONArray()
        val drives = buildList {
            for (i in 0 until arr.length()) {
                val d = arr.optJSONObject(i) ?: continue
                add(
                    RemoteDriveInfo(
                        driveId = d.optInt("driveId", 0),
                        label = d.optString("label", "Drive ${d.optInt("driveId", i)}"),
                        totalBlocks = d.optLong("totalBlocks", 0L),
                        blockSize = d.optInt("blockSize", 4096),
                        sizeGiB = d.optDouble("sizeGib", d.optDouble("sizeGiB", 0.0)),
                        writable = d.optBoolean("writable", false),
                        oDirect = d.optBoolean("oDirect", false),
                    )
                )
            }
        }
        ScanDrivesResult(
            ok = obj.optBoolean("ok", false),
            error = obj.optString("error").takeIf { it.isNotEmpty() && it != "null" },
            serverPubkey = obj.optString("serverPubkey"),
            sessionFp = obj.optString("sessionFp"),
            handshakeMs = obj.optDouble("handshakeMs", 0.0),
            drives = drives,
        )
    } catch (t: Throwable) {
        ScanDrivesResult(
            ok = false,
            error = t.message ?: "Failed to parse scanDrives response",
            serverPubkey = "",
            sessionFp = "",
            handshakeMs = 0.0,
            drives = emptyList(),
        )
    }

    fun mountDrive(
        serverAddr: String,
        driveId: Int,
        pubkey: String,
        tofu: Boolean,
        knownServersPath: String,
    ): MountDriveResult = try {
        val obj = JSONObject(nativeMountDrive(serverAddr, driveId, pubkey, tofu, knownServersPath))
        MountDriveResult(
            ok = obj.optBoolean("ok", false),
            error = obj.optString("error").takeIf { it.isNotEmpty() && it != "null" },
            driveId = obj.optInt("driveId", driveId),
            label = obj.optString("label"),
            fsType = obj.optString("fsType"),
            totalBytes = obj.optLong("totalBytes", 0L),
            rootDocId = obj.optString("rootDocId"),
        )
    } catch (t: Throwable) {
        MountDriveResult(
            ok = false,
            error = t.message ?: "Failed to parse mountDrive response",
            driveId = driveId,
            label = "",
            fsType = "",
            totalBytes = 0L,
            rootDocId = "",
        )
    }

    fun mountedDrives(): List<MountedDriveSummary> = try {
        val arr = JSONArray(nativeMountedDrivesJson())
        buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                add(
                    MountedDriveSummary(
                        driveId = o.optInt("driveId", 0),
                        label = o.optString("label"),
                        fsType = o.optString("fsType"),
                        totalBytes = o.optLong("totalBytes", 0L),
                        rootDocId = o.optString("rootDocId"),
                    )
                )
            }
        }
    } catch (_: Throwable) {
        emptyList()
    }

    fun listDir(driveId: Int, docId: String): List<FsEntryInfo> {
        return try {
            val obj = JSONObject(nativeListDir(driveId, docId))
            if (!obj.optBoolean("ok", false)) return emptyList()
            val arr = obj.optJSONArray("entries") ?: JSONArray()
            buildList {
                for (i in 0 until arr.length()) {
                    val e = arr.optJSONObject(i) ?: continue
                    add(parseEntry(e))
                }
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun statEntry(driveId: Int, docId: String): FsEntryInfo? {
        return try {
            val obj = JSONObject(nativeStatEntry(driveId, docId))
            if (!obj.optBoolean("ok", false)) return null
            val e = obj.optJSONObject("entry") ?: return null
            parseEntry(e)
        } catch (_: Throwable) {
            null
        }
    }

    fun connect(
        serverAddr: String,
        driveId: Int,
        pubkey: String,
        tofu: Boolean,
        knownServersPath: String,
    ): MountDriveResult = mountDrive(serverAddr, driveId, pubkey, tofu, knownServersPath)

    fun listDirectory(driveId: Int, docId: String): List<FsEntryInfo> = listDir(driveId, docId)

    fun readFileChunk(driveId: Int, docId: String, offset: Long, length: Int): ByteArray =
        nativeReadFileChunk(driveId, docId, offset, length)

    fun getStats(driveId: Int): DriveStatsInfo {
        val obj = JSONObject(nativeGetStats(driveId))
        val s = obj.optJSONObject("stats") ?: JSONObject()
        return DriveStatsInfo(
            ok = obj.optBoolean("ok", false),
            error = obj.optString("error").takeIf { it.isNotEmpty() && it != "null" },
            blocksRead = s.optLong("blocksRead", 0L),
            blocksWritten = s.optLong("blocksWritten", 0L),
            bytesRead = s.optLong("bytesRead", 0L),
            bytesWritten = s.optLong("bytesWritten", 0L),
            chunksReceived = s.optLong("chunksReceived", 0L),
            chunksSent = s.optLong("chunksSent", 0L),
            nacksSent = s.optLong("nacksSent", 0L),
            nacksReceived = s.optLong("nacksReceived", 0L),
            retransmitsSent = s.optLong("retransmitsSent", 0L),
            authFailures = s.optLong("authFailures", 0L),
            replaysDropped = s.optLong("replaysDropped", 0L),
            rekeys = s.optLong("rekeys", 0L),
            cacheHits = s.optLong("cacheHits", 0L),
            cacheMisses = s.optLong("cacheMisses", 0L),
            prefetchBlocks = s.optLong("prefetchBlocks", 0L),
        )
    }

    fun runBenchmark(
        serverAddr: String,
        driveId: Int,
        pubkey: String,
        tofu: Boolean,
        knownServersPath: String,
        sizeMb: Int,
        windowBlocks: Int,
        prefetch: Boolean,
    ): BenchRunResult = try {
        val obj = JSONObject(
            nativeRunBenchmark(
                serverAddr, driveId, pubkey, tofu, knownServersPath, sizeMb, windowBlocks, prefetch
            )
        )
        val arr = obj.optJSONArray("phases") ?: JSONArray()
        val phases = buildList {
            for (i in 0 until arr.length()) {
                val p = arr.optJSONObject(i) ?: continue
                add(
                    BenchPhaseInfo(
                        name = p.optString("name"),
                        mbPerSec = p.optDouble("mbPerSec", 0.0),
                        opsPerSec = p.optDouble("opsPerSec", 0.0),
                        avgMs = p.optDouble("avgMs", 0.0),
                        p95Ms = p.optDouble("p95Ms", 0.0),
                        nacks = p.optLong("nacks", 0L),
                    )
                )
            }
        }
        BenchRunResult(
            ok = obj.optBoolean("ok", false),
            error = obj.optString("error").takeIf { it.isNotEmpty() && it != "null" },
            handshakeMs = obj.optDouble("handshakeMs", 0.0),
            phases = phases,
        )
    } catch (t: Throwable) {
        BenchRunResult(
            ok = false,
            error = t.message ?: "Failed to parse benchmark response",
            handshakeMs = 0.0,
            phases = emptyList(),
        )
    }

    private fun parseEntry(e: JSONObject): FsEntryInfo = FsEntryInfo(
        docId = e.optString("docId"),
        name = e.optString("name"),
        isDir = e.optBoolean("isDir", false),
        size = e.optLong("size", 0L),
        modifiedMs = e.optLong("modifiedMs", 0L),
    )
}
