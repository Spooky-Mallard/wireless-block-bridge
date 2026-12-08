package com.spookymallard.wblk.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily

object WblkColors {
    // Synchronized with design-system/tokens.json
    val BgCanvas = Color(0xFF0E1116)
    val BgSidebar = Color(0xFF12161D)
    val BgSurface = Color(0xFF161B22)
    val BgSurfaceHover = Color(0xFF1D242E)
    val BgElevated = Color(0xFF1F2630)
    val BorderSubtle = Color(0x14FFFFFF)
    val BorderAccent = Color(0x5938BDF8)

    val TextPrimary = Color(0xFFF0F6FC)
    val TextSecondary = Color(0xFF8B949E)
    val TextMuted = Color(0xFF6E7681)

    val AccentPrimary = Color(0xFF38BDF8)
    val AccentCobalt = Color(0xFF2F81F7)
    val StatusSuccess = Color(0xFF3FB950)
    val StatusWarning = Color(0xFFF0B429)
    val StatusDanger = Color(0xFFF85149)
}

val MonoFont = FontFamily.Monospace

private val DarkScheme = darkColorScheme(
    primary = WblkColors.AccentCobalt,
    secondary = WblkColors.AccentPrimary,
    background = WblkColors.BgCanvas,
    surface = WblkColors.BgSurface,
    surfaceVariant = WblkColors.BgElevated,
    onPrimary = Color.White,
    onBackground = WblkColors.TextPrimary,
    onSurface = WblkColors.TextPrimary,
    onSurfaceVariant = WblkColors.TextSecondary,
    error = WblkColors.StatusDanger,
)

@Composable
fun WblkTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = DarkScheme, content = content)
}
