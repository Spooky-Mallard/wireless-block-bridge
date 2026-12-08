package com.spookymallard.wblk.ui

import android.app.Application
import android.content.Intent
import android.provider.DocumentsContract
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.spookymallard.wblk.nativecore.BenchPhaseInfo
import com.spookymallard.wblk.nativecore.RemoteDriveInfo
import com.spookymallard.wblk.nativecore.WblkNative
import com.spookymallard.wblk.provider.WblkDocumentsProvider
import com.spookymallard.wblk.service.WblkMountService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class AndroidDriveCardState(
    val info: RemoteDriveInfo,
    val isMounting: Boolean = false,
    val isMounted: Boolean = false,
    val fsType: String? = null,
    val rootDocId: String? = null,
    val error: String? = null,
)

data class KnownServerItem(
    val endpoint: String,
    val pubkey: String,
)

data class AndroidLogItem(
    val timestamp: String,
    val level: String,
    val message: String,
)

data class WblkUiState(
    val serverAddress: String = "192.168.100.118:9876",
    val explicitPubkey: String = "",
    val tofuEnabled: Boolean = true,
    val showSetupDialog: Boolean = false,
    val isScanning: Boolean = false,
    val isConnected: Boolean = false,
    val handshakeMs: Double? = null,
    val activePubkey: String = "",
    val sessionFp: String = "",
    val errorBanner: String? = null,
    val drives: List<AndroidDriveCardState> = emptyList(),
    val knownServers: List<KnownServerItem> = emptyList(),
    val isBenchmarking: Boolean = false,
    val benchDriveId: Int = 0,
    val benchWindow: Int = 64,
    val benchSizeMb: Int = 16,
    val benchPrefetch: Boolean = true,
    val benchPhases: List<BenchPhaseInfo> = emptyList(),
    val logs: List<AndroidLogItem> = emptyList(),
)

class WblkViewModel(app: Application) : AndroidViewModel(app) {
    private val knownFile = File(app.filesDir, "known_servers")
    private val prefs = app.getSharedPreferences("wblk_prefs", Application.MODE_PRIVATE)
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    private val _state = MutableStateFlow(
        WblkUiState(
            serverAddress = prefs.getString("last_server", "192.168.100.118:9876")
                ?: "192.168.100.118:9876",
        )
    )
    val state: StateFlow<WblkUiState> = _state

    init {
        loadKnownServers()
        val hasPinned = _state.value.knownServers.isNotEmpty()
        if (!hasPinned) {
            _state.update { it.copy(showSetupDialog = true) }
        } else {
            scanDrives()
        }
    }

    fun updateServerAddress(addr: String) {
        _state.update { it.copy(serverAddress = addr) }
        prefs.edit().putString("last_server", addr).apply()
    }

    fun updateExplicitPubkey(key: String) {
        _state.update { it.copy(explicitPubkey = key) }
    }

    fun updateTofu(enabled: Boolean) {
        _state.update { it.copy(tofuEnabled = enabled) }
    }

    fun setSetupDialog(open: Boolean) {
        _state.update { it.copy(showSetupDialog = open) }
    }

    fun dismissError() {
        _state.update { it.copy(errorBanner = null) }
    }

    fun setBenchParams(driveId: Int? = null, window: Int? = null, sizeMb: Int? = null, prefetch: Boolean? = null) {
        _state.update { s ->
            s.copy(
                benchDriveId = driveId ?: s.benchDriveId,
                benchWindow = window ?: s.benchWindow,
                benchSizeMb = sizeMb ?: s.benchSizeMb,
                benchPrefetch = prefetch ?: s.benchPrefetch,
            )
        }
    }

    private fun appendLog(level: String, msg: String) {
        val entry = AndroidLogItem(timeFmt.format(Date()), level, msg)
        _state.update { s -> s.copy(logs = (s.logs + entry).takeLast(400)) }
    }

    fun clearLogs() {
        _state.update { it.copy(logs = emptyList()) }
    }

    fun loadKnownServers() {
        val items = if (knownFile.exists()) {
            knownFile.readLines().mapNotNull { raw ->
                val t = raw.trim()
                if (t.isEmpty() || t.startsWith("#")) return@mapNotNull null
                val parts = t.split(Regex("\\s+"))
                if (parts.size >= 2) KnownServerItem(parts[0], parts[1]) else null
            }
        } else {
            emptyList()
        }
        _state.update { it.copy(knownServers = items) }
    }

    fun removeKnownServer(endpoint: String) {
        val remaining = _state.value.knownServers.filterNot { it.endpoint == endpoint }
        val text = buildString {
            append("# Wireless Block Bridge (WBLK) pinned Ed25519 keys\n")
            remaining.forEach { append("${it.endpoint} ${it.pubkey}\n") }
        }
        knownFile.writeText(text)
        loadKnownServers()
        appendLog("WARN", "Removed pinned key for $endpoint")
    }

    fun scanDrives(onResult: ((Boolean, String) -> Unit)? = null) {
        val snap = _state.value
        val addr = snap.serverAddress.trim()
        val key = snap.explicitPubkey.trim()
        if (addr.isEmpty()) return

        _state.update { it.copy(isScanning = true, errorBanner = null) }
        appendLog("INFO", "Handshaking with $addr...")

        viewModelScope.launch(Dispatchers.IO) {
            val res = WblkNative.scanDrives(addr, key, snap.tofuEnabled, knownFile.absolutePath)
            val mountedList = WblkNative.mountedDrives().associateBy { it.driveId }
            loadKnownServers()

            if (!res.ok) {
                val err = res.error ?: "Unknown handshake error"
                appendLog("ERR", err)
                _state.update {
                    it.copy(isScanning = false, isConnected = false, errorBanner = err)
                }
                onResult?.invoke(false, err)
                return@launch
            }

            val cards = res.drives.map { d ->
                val m = mountedList[d.driveId]
                AndroidDriveCardState(
                    info = d,
                    isMounted = m != null,
                    fsType = m?.fsType,
                    rootDocId = m?.rootDocId,
                )
            }
            val msg = "Verified ${cards.size} drive(s) (${String.format(Locale.US, "%.1f", res.handshakeMs)} ms)"
            appendLog("OK", msg)
            _state.update { s ->
                s.copy(
                    isScanning = false,
                    isConnected = true,
                    handshakeMs = res.handshakeMs,
                    activePubkey = res.serverPubkey,
                    sessionFp = res.sessionFp,
                    explicitPubkey = "",
                    drives = cards,
                    benchDriveId = cards.firstOrNull()?.info?.driveId ?: 0,
                )
            }
            onResult?.invoke(true, msg)
        }
    }

    fun mountDrive(driveId: Int) {
        val snap = _state.value
        val addr = snap.serverAddress.trim()
        _state.update { s ->
            s.copy(
                drives = s.drives.map {
                    if (it.info.driveId == driveId) it.copy(isMounting = true, error = null) else it
                }
            )
        }
        appendLog("INFO", "Mounting drive #$driveId into Android Files...")

        viewModelScope.launch(Dispatchers.IO) {
            val res = WblkNative.mountDrive(
                addr,
                driveId,
                snap.explicitPubkey.trim(),
                snap.tofuEnabled,
                knownFile.absolutePath,
            )
            if (!res.ok) {
                val err = res.error ?: "Mount failed"
                appendLog("ERR", "Drive #$driveId: $err")
                _state.update { s ->
                    s.copy(
                        drives = s.drives.map {
                            if (it.info.driveId == driveId) it.copy(isMounting = false, error = err) else it
                        }
                    )
                }
                return@launch
            }

            val app = getApplication<Application>()
            WblkDocumentsProvider.notifyRootsChanged(app)
            WblkMountService.syncState(app)
            appendLog("OK", "Mounted '${res.label}' (${res.fsType}) in Android Files!")

            _state.update { s ->
                s.copy(
                    drives = s.drives.map {
                        if (it.info.driveId == driveId) {
                            it.copy(
                                isMounting = false,
                                isMounted = true,
                                fsType = res.fsType,
                                rootDocId = res.rootDocId,
                            )
                        } else it
                    }
                )
            }
        }
    }

    fun unmountDrive(driveId: Int) {
        viewModelScope.launch(Dispatchers.IO) {
            WblkNative.nativeUnmountDrive(driveId)
            val app = getApplication<Application>()
            WblkDocumentsProvider.notifyRootsChanged(app)
            WblkMountService.syncState(app)
            appendLog("INFO", "Unmounted drive #$driveId")
            _state.update { s ->
                s.copy(
                    drives = s.drives.map {
                        if (it.info.driveId == driveId) {
                            it.copy(isMounted = false, fsType = null, rootDocId = null)
                        } else it
                    }
                )
            }
        }
    }

    fun openInFilesApp(driveId: Int) {
        val app = getApplication<Application>()
        val rootUri = DocumentsContract.buildRootUri(WblkDocumentsProvider.AUTHORITY, "drive-$driveId")
        val viewIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(rootUri, DocumentsContract.Root.MIME_TYPE_ITEM)
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or
                    Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
            )
        }
        try {
            app.startActivity(viewIntent)
        } catch (_: Exception) {
            val fallback = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
                putExtra(DocumentsContract.EXTRA_INITIAL_URI, rootUri)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            try {
                app.startActivity(fallback)
            } catch (e: Exception) {
                appendLog("WARN", "Open Android's 'Files' app and select '${WblkDocumentsProvider.AUTHORITY}' root from the sidebar (${e.message})")
            }
        }
    }

    fun runBenchmark() {
        val snap = _state.value
        if (snap.isBenchmarking) return
        _state.update { it.copy(isBenchmarking = true, benchPhases = emptyList(), errorBanner = null) }
        appendLog("INFO", "Running encrypted benchmark on drive #${snap.benchDriveId}...")

        viewModelScope.launch(Dispatchers.IO) {
            val res = WblkNative.runBenchmark(
                snap.serverAddress.trim(),
                snap.benchDriveId,
                snap.explicitPubkey.trim(),
                snap.tofuEnabled,
                knownFile.absolutePath,
                snap.benchSizeMb,
                snap.benchWindow,
                snap.benchPrefetch,
            )
            if (!res.ok) {
                val err = res.error ?: "Benchmark failed"
                appendLog("ERR", err)
                _state.update { it.copy(isBenchmarking = false, errorBanner = err) }
                return@launch
            }
            appendLog("OK", "Benchmark completed (handshake ${String.format(Locale.US, "%.1f", res.handshakeMs)} ms)")
            _state.update { it.copy(isBenchmarking = false, benchPhases = res.phases) }
        }
    }
}
