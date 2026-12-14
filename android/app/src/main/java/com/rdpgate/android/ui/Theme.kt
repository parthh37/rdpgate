package com.rdpgate.android.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val Brand = Color(0xFF2563EB)

private val LightColors = lightColorScheme(
    primary = Brand,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDCE6FF),
    onPrimaryContainer = Color(0xFF0B2A6F),
    secondary = Color(0xFF4B5B7A),
    onSecondary = Color.White,
    background = Color(0xFFFBFCFF),
    surface = Color(0xFFFBFCFF),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF9DB8FF),
    onPrimary = Color(0xFF00276E),
    primaryContainer = Color(0xFF1D4ED8),
    onPrimaryContainer = Color(0xFFDCE6FF),
    secondary = Color(0xFFB7C6E6),
    onSecondary = Color(0xFF20304A),
    background = Color(0xFF111318),
    surface = Color(0xFF111318),
)

@Composable
fun RdpGateTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) DarkColors else LightColors,
        content = content,
    )
}

/** Green for "verified" and "access open". */
val goodColor: Color
    @Composable
    get() = if (isSystemInDarkTheme()) Color(0xFF6EE7A0) else Color(0xFF15803D)

/** Amber for warnings that aren't errors. */
val cautionColor: Color
    @Composable
    get() = if (isSystemInDarkTheme()) Color(0xFFFBBF24) else Color(0xFFB45309)
