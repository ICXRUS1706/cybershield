package com.cybershield.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val CyberBg = Color(0xFF0B1120)
val CyberSurface = Color(0xFF111A2E)
val CyberCard = Color(0xFF162238)
val CyberInput = Color(0xFF0E1628)
val CyberAccent = Color(0xFF38BDF8)
val CyberEmerald = Color(0xFF10B981)
val CyberAmber = Color(0xFFF59E0B)
val CyberOrange = Color(0xFFF97316)
val CyberCrimson = Color(0xFFEF4444)
val CyberText = Color(0xFFF1F5F9)
val CyberMuted = Color(0xFF94A3B8)

private val CyberDarkColorScheme = darkColorScheme(
  primary = CyberAccent,
  onPrimary = Color(0xFF06131F),
  primaryContainer = Color(0xFF0C4A6E),
  onPrimaryContainer = Color(0xFFE0F2FE),
  secondary = CyberEmerald,
  onSecondary = Color(0xFF052E16),
  background = CyberBg,
  onBackground = CyberText,
  surface = CyberSurface,
  onSurface = CyberText,
  surfaceVariant = CyberCard,
  onSurfaceVariant = CyberMuted,
  error = CyberCrimson,
  onError = Color.White,
)

@Composable
fun CyberShieldTheme(
  content: @Composable () -> Unit,
) {
  MaterialTheme(
    colorScheme = CyberDarkColorScheme,
    typography = Typography,
    content = content,
  )
}
