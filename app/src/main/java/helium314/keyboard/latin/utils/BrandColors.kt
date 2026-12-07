// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.latin.utils

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.ProvidableCompositionLocal
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

/** CipherBoard brand colours ("Cursor under lock"). Single source for app screens. */
data class BrandPalette(
    val ground: Color,
    val card: Color,
    val ink: Color,
    val secondary: Color,
    val separator: Color,
    val accent: Color,
    val onAccent: Color,
    val accentChip: Color,
    val success: Color,
    val warning: Color,
    val danger: Color,
)

object BrandColors {
    val Light = BrandPalette(
        ground = Color(0xFFF1F3F9),
        card = Color(0xFFFFFFFF),
        ink = Color(0xFF0A1430),
        secondary = Color(0xFF5F6A85),
        separator = Color(0xFFE1E5EE),
        accent = Color(0xFF1F63F0),
        onAccent = Color(0xFFFFFFFF),
        accentChip = Color(0xFFEEF3FF),
        success = Color(0xFF137333),
        warning = Color(0xFF8A5300),
        danger = Color(0xFFC5221F),
    )

    val Dark = BrandPalette(
        ground = Color(0xFF061024),
        card = Color(0xFF0F1D3A),
        ink = Color(0xFFEAF0FF),
        secondary = Color(0xFF8FA0C4),
        separator = Color(0xFF1C2C4E),
        accent = Color(0xFF4D9BFF),
        onAccent = Color(0xFF06122A),
        accentChip = Color(0xFF16305E),
        success = Color(0xFF4ADE80),
        warning = Color(0xFFFBBF24),
        danger = Color(0xFFFF8A80),
    )
}

val LocalBrandPalette: ProvidableCompositionLocal<BrandPalette> = staticCompositionLocalOf { BrandColors.Light }

fun BrandPalette.toColorScheme(dark: Boolean): ColorScheme {
    val base = if (dark) darkColorScheme() else lightColorScheme()
    return base.copy(
        primary = accent,
        onPrimary = onAccent,
        primaryContainer = accentChip,
        onPrimaryContainer = accent,
        secondary = accent,
        onSecondary = onAccent,
        secondaryContainer = accentChip,
        onSecondaryContainer = ink,
        tertiary = accent,
        onTertiary = onAccent,
        background = ground,
        onBackground = ink,
        surface = card,
        onSurface = ink,
        surfaceVariant = ground,
        onSurfaceVariant = secondary,
        surfaceTint = Color.Transparent,
        inverseSurface = ink,
        inverseOnSurface = card,
        inversePrimary = accent,
        outline = secondary,
        outlineVariant = separator,
        error = danger,
        onError = card,
        surfaceBright = card,
        surfaceDim = ground,
        surfaceContainerLowest = card,
        surfaceContainerLow = card,
        surfaceContainer = card,
        surfaceContainerHigh = card,
        surfaceContainerHighest = card,
    )
}
