package com.spookymallard.wblk

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.spookymallard.wblk.nativecore.BenchPhaseInfo
import com.spookymallard.wblk.ui.*
import java.util.Locale

class MainActivity : ComponentActivity() {
    private val vm: WblkViewModel by viewModels()

    private val notifPerm = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            notifPerm.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        setContent {
            WblkTheme {
                WblkMainScreen(vm)
            }
        }
    }
}

private enum class AndroidTab(val label: String) {
    DRIVES("Drives"),
    BENCH("Bench"),
    SECURITY("Trust"),
    LOGS("Logs"),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun WblkMainScreen(vm: WblkViewModel) {
    val state by vm.state.collectAsState()
    var tab by remember { mutableStateOf(AndroidTab.DRIVES) }

    Scaffold(
        containerColor = WblkColors.BgCanvas,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = WblkColors.BgSidebar),
                title = {
                    Column {
                        Text(
                            "WBLK Bridge",
                            color = WblkColors.TextPrimary,
                            fontWeight = FontWeight.Bold,
                            fontSize = 17.sp,
                        )
                        Text(
                            if (state.isConnected) "AES-256-GCM • ${state.serverAddress}" else "Android SAF Client",
                            color = if (state.isConnected) WblkColors.StatusSuccess else WblkColors.TextSecondary,
                            fontFamily = MonoFont,
                            fontSize = 11.sp,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { vm.setSetupDialog(true) }) {
                        Icon(Icons.Default.Tune, contentDescription = "Setup Connection", tint = WblkColors.AccentPrimary)
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar(containerColor = WblkColors.BgSidebar) {
                AndroidTab.entries.forEach { item ->
                    val icon = when (item) {
                        AndroidTab.DRIVES -> Icons.Default.Storage
                        AndroidTab.BENCH -> Icons.Default.Speed
                        AndroidTab.SECURITY -> Icons.Default.Security
                        AndroidTab.LOGS -> Icons.Default.Terminal
                    }
                    NavigationBarItem(
                        selected = tab == item,
                        onClick = { tab = item },
                        icon = { Icon(icon, contentDescription = item.label) },
                        label = { Text(item.label, fontSize = 11.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = WblkColors.AccentPrimary,
                            selectedTextColor = WblkColors.TextPrimary,
                            unselectedIconColor = WblkColors.TextSecondary,
                            unselectedTextColor = WblkColors.TextSecondary,
                            indicatorColor = WblkColors.BgElevated,
                        ),
                    )
                }
            }
        },
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .background(WblkColors.BgCanvas)
        ) {
            when (tab) {
                AndroidTab.DRIVES -> DrivesTab(vm, state)
                AndroidTab.BENCH -> BenchmarkTab(vm, state)
                AndroidTab.SECURITY -> SecurityTab(vm, state)
                AndroidTab.LOGS -> LogsTab(vm, state)
            }
        }
    }

    if (state.showSetupDialog) {
        SetupDialog(vm, state)
    }
}

@Composable
private fun DrivesTab(vm: WblkViewModel, state: WblkUiState) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            ConsoleCard(highlighted = state.isConnected) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("LINUX / MAC HOST ENDPOINT", color = WblkColors.TextMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = state.serverAddress,
                        onValueChange = { vm.updateServerAddress(it) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        textStyle = LocalTextStyle.current.copy(fontFamily = MonoFont, color = WblkColors.TextPrimary),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        StatusChip(
                            text = if (state.isConnected) {
                                String.format(Locale.US, "Connected • %.1f ms", state.handshakeMs ?: 0.0)
                            } else "Disconnected",
                            color = if (state.isConnected) WblkColors.StatusSuccess else WblkColors.TextMuted,
                        )
                        Button(
                            onClick = { vm.scanDrives() },
                            enabled = !state.isScanning,
                            colors = ButtonDefaults.buttonColors(containerColor = WblkColors.AccentCobalt),
                        ) {
                            Text(if (state.isScanning) "Scanning..." else "Scan Drives")
                        }
                    }
                }
            }
        }

        if (state.errorBanner != null) {
            item {
                ConsoleCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Default.Warning, contentDescription = null, tint = WblkColors.StatusDanger)
                        Text(state.errorBanner, color = WblkColors.TextPrimary, fontFamily = MonoFont, fontSize = 12.sp, modifier = Modifier.weight(1f))
                        TextButton(onClick = { vm.dismissError() }) { Text("Dismiss") }
                    }
                }
            }
        }

        if (state.drives.isEmpty()) {
            item {
                ConsoleCard {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(Icons.Default.Dns, contentDescription = null, tint = WblkColors.AccentPrimary, modifier = Modifier.size(36.dp))
                        Text("Mount Drives Directly in Android Files", color = WblkColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                        Text(
                            "No root or Termux required. Mounted drives appear inside your phone's Files / My Files app via Android's Storage Access Framework.",
                            color = WblkColors.TextSecondary,
                            fontSize = 12.sp,
                        )
                    }
                }
            }
        } else {
            items(state.drives, key = { it.info.driveId }) { card ->
                DriveCard(vm, card)
            }
        }
    }
}

@Composable
private fun DriveCard(vm: WblkViewModel, card: AndroidDriveCardState) {
    ConsoleCard(highlighted = card.isMounted) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Icon(
                    Icons.Default.Storage,
                    contentDescription = null,
                    tint = if (card.isMounted) WblkColors.AccentPrimary else WblkColors.TextSecondary,
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(card.info.label, color = WblkColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
                    Text(
                        String.format(
                            Locale.US,
                            "ID #%d • %.2f GiB • %s",
                            card.info.driveId,
                            card.info.sizeGiB,
                            when {
                                card.info.fileMode && card.info.writable -> "FILE-RW"
                                card.info.fileMode -> "FILE-RO"
                                card.info.oDirect -> "O_DIRECT (RO)"
                                else -> "BUF (RO)"
                            },
                        ),
                        color = WblkColors.TextSecondary,
                        fontFamily = MonoFont,
                        fontSize = 11.sp,
                    )
                }
                StatusChip(
                    text = when {
                        card.isMounting -> "Mounting..."
                        card.isMounted -> "In Files (${card.fsType ?: "NTFS"})"
                        else -> "Offline"
                    },
                    color = when {
                        card.isMounting -> WblkColors.AccentPrimary
                        card.isMounted -> WblkColors.StatusSuccess
                        else -> WblkColors.TextMuted
                    },
                )
            }

            if (card.error != null) {
                Text(card.error, color = WblkColors.StatusDanger, fontFamily = MonoFont, fontSize = 11.sp)
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (card.isMounted) {
                    Button(
                        onClick = { vm.openInFilesApp(card.info.driveId) },
                        colors = ButtonDefaults.buttonColors(containerColor = WblkColors.AccentCobalt),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Open in Files")
                    }
                    OutlinedButton(
                        onClick = { vm.unmountDrive(card.info.driveId) },
                        border = BorderStroke(1.dp, WblkColors.StatusDanger.copy(alpha = 0.5f)),
                    ) {
                        Text("Unmount", color = WblkColors.StatusDanger)
                    }
                } else {
                    Button(
                        onClick = { vm.mountDrive(card.info.driveId) },
                        enabled = !card.isMounting,
                        colors = ButtonDefaults.buttonColors(containerColor = WblkColors.AccentCobalt),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            if (card.isMounting) {
                                if (card.info.fileMode) "Connecting Share..." else "Parsing NTFS & Mounting..."
                            } else {
                                if (card.info.fileMode && card.info.writable) {
                                    "Mount RW in Files App"
                                } else {
                                    "Mount in Files App"
                                }
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun BenchmarkTab(vm: WblkViewModel, state: WblkUiState) {
    val maxSpeed = (state.benchPhases.maxOfOrNull { it.mbPerSec } ?: 20.0).coerceAtLeast(20.0)
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            ConsoleCard(highlighted = state.isBenchmarking) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("ENCRYPTED UDP BENCHMARK", color = WblkColors.TextMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(16, 32, 64).forEach { w ->
                            FilterChip(
                                selected = state.benchWindow == w,
                                onClick = { vm.setBenchParams(window = w) },
                                label = { Text("Win $w") },
                            )
                        }
                        FilterChip(
                            selected = state.benchPrefetch,
                            onClick = { vm.setBenchParams(prefetch = !state.benchPrefetch) },
                            label = { Text("32-Blk Prefetch") },
                        )
                    }
                    Button(
                        onClick = { vm.runBenchmark() },
                        enabled = !state.isBenchmarking,
                        colors = ButtonDefaults.buttonColors(containerColor = WblkColors.AccentCobalt),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (state.isBenchmarking) "Benchmarking Drive #${state.benchDriveId}..." else "Run Benchmark (${state.benchSizeMb} MiB)")
                    }
                }
            }
        }
        items(state.benchPhases) { phase ->
            BenchCard(phase, maxSpeed)
        }
    }
}

@Composable
private fun BenchCard(phase: BenchPhaseInfo, maxSpeed: Double) {
    ConsoleCard {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(phase.name, color = WblkColors.TextPrimary, fontWeight = FontWeight.SemiBold)
                Text(
                    String.format(Locale.US, "%.2f MB/s", phase.mbPerSec),
                    color = WblkColors.AccentPrimary,
                    fontFamily = MonoFont,
                    fontWeight = FontWeight.Bold,
                    fontSize = 16.sp,
                )
            }
            val ratio = (phase.mbPerSec / maxSpeed).toFloat().coerceIn(0.03f, 1f)
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(8.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .background(WblkColors.BgElevated)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(ratio)
                        .fillMaxHeight()
                        .background(WblkColors.AccentPrimary)
                )
            }
            Text(
                String.format(Locale.US, "%.1f ops/s | avg %.2f ms | p95 %.2f ms | NACKs %d", phase.opsPerSec, phase.avgMs, phase.p95Ms, phase.nacks),
                color = WblkColors.TextSecondary,
                fontFamily = MonoFont,
                fontSize = 11.sp,
            )
        }
    }
}

@Composable
private fun SecurityTab(vm: WblkViewModel, state: WblkUiState) {
    val clipboard = LocalClipboardManager.current
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            ConsoleCard {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("WBLK v1 CRYPTOGRAPHIC SUITE", color = WblkColors.TextMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                    Text("X25519 1-RTT • Ed25519 Pinning • HKDF-SHA256 • AES-256-GCM (24B AAD) • 256-Pkt Anti-Replay", color = WblkColors.TextPrimary, fontSize = 12.sp)
                    if (state.activePubkey.isNotEmpty()) {
                        Text("Active Key: ${state.activePubkey}", color = WblkColors.AccentPrimary, fontFamily = MonoFont, fontSize = 11.sp)
                        TextButton(onClick = { clipboard.setText(AnnotatedString(state.activePubkey)) }) {
                            Text("Copy Active PubKey")
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                        Text("Trust on First Use (TOFU)", color = WblkColors.TextPrimary, fontSize = 13.sp)
                        Switch(checked = state.tofuEnabled, onCheckedChange = { vm.updateTofu(it) })
                    }
                }
            }
        }
        item {
            Text("Pinned Servers (${state.knownServers.size})", color = WblkColors.TextPrimary, fontWeight = FontWeight.SemiBold)
        }
        items(state.knownServers, key = { it.endpoint }) { entry ->
            ConsoleCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(entry.endpoint, color = WblkColors.TextPrimary, fontFamily = MonoFont, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text(entry.pubkey, color = WblkColors.TextSecondary, fontFamily = MonoFont, fontSize = 11.sp)
                    }
                    IconButton(onClick = { vm.removeKnownServer(entry.endpoint) }) {
                        Icon(Icons.Default.Delete, contentDescription = "Remove", tint = WblkColors.StatusDanger)
                    }
                }
            }
        }
    }
}

@Composable
private fun LogsTab(vm: WblkViewModel, state: WblkUiState) {
    Column(modifier = Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Activity Console", color = WblkColors.TextPrimary, fontWeight = FontWeight.SemiBold)
            TextButton(onClick = { vm.clearLogs() }) { Text("Clear", color = WblkColors.StatusDanger) }
        }
        ConsoleCard(modifier = Modifier.weight(1f)) {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                items(state.logs) { log ->
                    val col = when (log.level) {
                        "OK" -> WblkColors.StatusSuccess
                        "WARN" -> WblkColors.StatusWarning
                        "ERR" -> WblkColors.StatusDanger
                        else -> WblkColors.TextSecondary
                    }
                    Text(
                        "[${log.timestamp}] [${log.level}] ${log.message}",
                        color = col,
                        fontFamily = MonoFont,
                        fontSize = 11.sp,
                    )
                }
            }
        }
    }
}

@Composable
private fun SetupDialog(vm: WblkViewModel, state: WblkUiState) {
    var testMsg by remember { mutableStateOf<String?>(null) }
    var testOk by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = { vm.setSetupDialog(false) },
        containerColor = WblkColors.BgSurface,
        title = { Text("Setup WBLK Server Connection", color = WblkColors.TextPrimary) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = state.serverAddress,
                    onValueChange = { vm.updateServerAddress(it) },
                    label = { Text("Server IP:Port") },
                    singleLine = true,
                    textStyle = LocalTextStyle.current.copy(fontFamily = MonoFont, color = WblkColors.TextPrimary),
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                    Text("Trust on First Use (TOFU)", color = WblkColors.TextPrimary, fontSize = 13.sp)
                    Switch(checked = state.tofuEnabled, onCheckedChange = { vm.updateTofu(it) })
                }
                if (!state.tofuEnabled) {
                    OutlinedTextField(
                        value = state.explicitPubkey,
                        onValueChange = { vm.updateExplicitPubkey(it) },
                        label = { Text("Server Base64 Pin PubKey") },
                        singleLine = true,
                        textStyle = LocalTextStyle.current.copy(fontFamily = MonoFont, color = WblkColors.TextPrimary),
                    )
                }
                if (testMsg != null) {
                    Text(
                        testMsg!!,
                        color = if (testOk) WblkColors.StatusSuccess else WblkColors.StatusDanger,
                        fontFamily = MonoFont,
                        fontSize = 11.sp,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    vm.scanDrives { ok, msg ->
                        testOk = ok
                        testMsg = msg
                        if (ok) vm.setSetupDialog(false)
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = WblkColors.AccentCobalt),
            ) {
                Text(if (state.isScanning) "Testing..." else "Connect & Pin")
            }
        },
        dismissButton = {
            TextButton(onClick = { vm.setSetupDialog(false) }) { Text("Close") }
        },
    )
}

@Composable
private fun ConsoleCard(
    modifier: Modifier = Modifier,
    highlighted: Boolean = false,
    content: @Composable () -> Unit,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = WblkColors.BgSurface,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, if (highlighted) WblkColors.BorderAccent else WblkColors.BorderSubtle),
    ) {
        Box(modifier = Modifier.padding(14.dp)) {
            content()
        }
    }
}

@Composable
private fun StatusChip(text: String, color: Color) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        modifier = Modifier
            .clip(CircleShape)
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 10.dp, vertical = 4.dp),
    ) {
        Box(modifier = Modifier.size(7.dp).clip(CircleShape).background(color))
        Text(text, color = color, fontSize = 11.sp, fontWeight = FontWeight.Medium)
    }
}
