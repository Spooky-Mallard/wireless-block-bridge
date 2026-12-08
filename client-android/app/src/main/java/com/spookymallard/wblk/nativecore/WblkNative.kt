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
    val fileMode: Boolean = false,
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
    val fileMode: Boolean = false,
    val writable: Boolean = false,
)

data class MountedDriveSummary(
    val driveId: Int,
    val label: String,
    val fsType: String,
    val totalBytes: Long,
    val rootDocId: String,
    val fileMode: Boolean = false,
    val writable: Boolean = false,
)

data class FsEntryInfo(
    val docId: String,
    val name: String,
    val isDir: Boolean,
    val size: Long,
    val modifiedMs: Long,
    val writable: Boolean = false,
)

data class OpenFileResult(
    val ok: Boolean,
    val error: String?,
    val handleId: Int,
    val size: Long,
)

data class MutateEntryResult(
    val ok: Boolean,
    val error: String?,
    val alreadyExists: Boolean,
    val entry: FsEntryInfo?,
)

data class BasicOpResult(
    val ok: Boolean,
    val error: String?,
)

data class StatFsResult(
    val ok: Boolean,
    val error: String?,
    val totalBytes: Long,
    val freeBytes: Long,
    val availBytes: Long,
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

    external fun nativeOpenFile(
        driveId: Int,
        docId: String,
        read: Boolean,
        write: Boolean,
        create: Boolean,
        truncate: Boolean,
    ): String

    external fun nativeCloseFile(driveId: Int, handleId: Int): Boolean
    external fun nativeReadHandle(driveId: Int, handleId: Int, offset: Long, length: Int): ByteArray
    external fun nativeWriteHandle(driveId: Int, handleId: Int, offset: Long, data: ByteArray, length: Int): Int
    external fun nativeFsyncHandle(driveId: Int, handleId: Int): Boolean
    external fun nativeCreateFile(driveId: Int, parentDocId: String, name: String): String
    external fun nativeMkdir(driveId: Int, parentDocId: String, name: String): String
    external fun nativeDeleteEntry(driveId: Int, docId: String, recursive: Boolean): String
    external fun nativeRenameEntry(driveId: Int, docId: String, newName: String): String
    external fun nativeStatFs(driveId: Int): String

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
                        fileMode = d.optBoolean("fileMode", false),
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
            fileMode = obj.optBoolean("fileMode", false),
            writable = obj.optBoolean("writable", false),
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
            fileMode = false,
            writable = false,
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
                        fileMode = o.optBoolean("fileMode", false),
                        writable = o.optBoolean("writable", false),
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

    fun openFile(
        driveId: Int,
        docId: String,
        read: Boolean,
        write: Boolean,
        create: Boolean,
        truncate: Boolean,
    ): OpenFileResult = try {
        val obj = JSONObject(nativeOpenFile(driveId, docId, read, write, create, truncate))
        OpenFileResult(
            ok = obj.optBoolean("ok", false),
            error = obj.optString("error").takeIf { it.isNotEmpty() && it != "null" },
            handleId = obj.optInt("handleId", 0),
            size = obj.optLong("size", 0L),
        )
    } catch (t: Throwable) {
        OpenFileResult(false, t.message ?: "openFile failed", 0, 0L)
    }

    fun closeFile(driveId: Int, handleId: Int): Boolean =
        nativeCloseFile(driveId, handleId)

    fun readHandle(driveId: Int, handleId: Int, offset: Long, length: Int): ByteArray =
        nativeReadHandle(driveId, handleId, offset, length)

    fun writeHandle(driveId: Int, handleId: Int, offset: Long, data: ByteArray, length: Int): Int =
        nativeWriteHandle(driveId, handleId, offset, data, length)

    fun fsyncHandle(driveId: Int, handleId: Int): Boolean =
        nativeFsyncHandle(driveId, handleId)

    fun createFile(driveId: Int, parentDocId: String, name: String): MutateEntryResult =
        parseMutateResult(nativeCreateFile(driveId, parentDocId, name))

    fun mkdir(driveId: Int, parentDocId: String, name: String): MutateEntryResult =
        parseMutateResult(nativeMkdir(driveId, parentDocId, name))

    fun deleteEntry(driveId: Int, docId: String, recursive: Boolean): BasicOpResult = try {
        val obj = JSONObject(nativeDeleteEntry(driveId, docId, recursive))
        BasicOpResult(
            ok = obj.optBoolean("ok", false),
            error = obj.optString("error").takeIf { it.isNotEmpty() && it != "null" },
        )
    } catch (t: Throwable) {
        BasicOpResult(false, t.message ?: "delete failed")
    }

    fun renameEntry(driveId: Int, docId: String, newName: String): MutateEntryResult =
        parseMutateResult(nativeRenameEntry(driveId, docId, newName))

    fun statFs(driveId: Int): StatFsResult = try {
        val obj = JSONObject(nativeStatFs(driveId))
        StatFsResult(
            ok = obj.optBoolean("ok", false),
            error = obj.optString("error").takeIf { it.isNotEmpty() && it != "null" },
            totalBytes = obj.optLong("totalBytes", 0L),
            freeBytes = obj.optLong("freeBytes", 0L),
            availBytes = obj.optLong("availBytes", 0L),
        )
    } catch (t: Throwable) {
        StatFsResult(false, t.message ?: "statFs failed", 0L, 0L, 0L)
    }

    private fun parseMutateResult(rawJson: String): MutateEntryResult = try {
        val obj = JSONObject(rawJson)
        val e = obj.optJSONObject("entry")
        MutateEntryResult(
            ok = obj.optBoolean("ok", false),
            error = obj.optString("error").takeIf { it.isNotEmpty() && it != "null" },
            alreadyExists = obj.optBoolean("alreadyExists", false),
            entry = e?.let { parseEntry(it) },
        )
    } catch (t: Throwable) {
        MutateEntryResult(false, t.message ?: "parse failed", false, null)
    }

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
        writable = e.optBoolean("writable", false),
    )
}
