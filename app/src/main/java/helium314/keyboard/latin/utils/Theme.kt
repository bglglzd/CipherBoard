// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.latin.utils

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.text.font.FontWeight

@Composable
fun Theme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    val material3 = Typography()
    val palette = if (dark) BrandColors.Dark else BrandColors.Light
    CompositionLocalProvider(LocalBrandPalette provides palette) {
        MaterialTheme(
            colorScheme = palette.toColorScheme(dark),
            typography = Typography(
                titleLarge = material3.titleLarge.copy(fontWeight = FontWeight.Bold),
                titleMedium = material3.titleMedium.copy(fontWeight = FontWeight.Bold),
                titleSmall = material3.titleSmall.copy(fontWeight = FontWeight.Bold)
            ),
            //shapes = Shapes(),
            content = content
        )
    }
}

const val previewDark = true
