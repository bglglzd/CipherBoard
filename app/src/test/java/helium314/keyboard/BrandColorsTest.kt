// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toArgb
import helium314.keyboard.latin.utils.BrandColors
import helium314.keyboard.latin.utils.BrandPalette
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class BrandColorsTest {

    @Test
    fun lightAndDarkMatchSpec() {
        BrandColors.Light.assertHex(
            ground = 0xF1F3F9, card = 0xFFFFFF, ink = 0x0A1430, secondary = 0x5F6A85,
            separator = 0xE1E5EE, accent = 0x1F63F0, onAccent = 0xFFFFFF, accentChip = 0xEEF3FF,
        )
        BrandColors.Dark.assertHex(
            ground = 0x061024, card = 0x0F1D3A, ink = 0xEAF0FF, secondary = 0x8FA0C4,
            separator = 0x1C2C4E, accent = 0x4D9BFF, onAccent = 0x06122A, accentChip = 0x16305E,
        )
    }

    @Test
    fun textContrastMeetsAA() {
        for ((name, p) in listOf("light" to BrandColors.Light, "dark" to BrandColors.Dark)) {
            assertAA("$name ink/ground", p.ink, p.ground)
            assertAA("$name ink/card", p.ink, p.card)
            assertAA("$name secondary/card", p.secondary, p.card)
            assertAA("$name accent/accentChip", p.accent, p.accentChip)
            assertAA("$name onAccent/accent", p.onAccent, p.accent)
            for ((tone, c) in listOf("success" to p.success, "warning" to p.warning, "danger" to p.danger)) {
                assertAA("$name $tone/tint", c, c.copy(alpha = 0.13f).compositeOver(p.card))
            }
        }
    }

    private fun BrandPalette.assertHex(
        ground: Int, card: Int, ink: Int, secondary: Int,
        separator: Int, accent: Int, onAccent: Int, accentChip: Int,
    ) {
        assertEquals(ground, this.ground.rgb(), "ground")
        assertEquals(card, this.card.rgb(), "card")
        assertEquals(ink, this.ink.rgb(), "ink")
        assertEquals(secondary, this.secondary.rgb(), "secondary")
        assertEquals(separator, this.separator.rgb(), "separator")
        assertEquals(accent, this.accent.rgb(), "accent")
        assertEquals(onAccent, this.onAccent.rgb(), "onAccent")
        assertEquals(accentChip, this.accentChip.rgb(), "accentChip")
    }

    private fun Color.rgb() = toArgb() and 0xFFFFFF

    private fun assertAA(label: String, fg: Color, bg: Color) {
        val a = fg.luminance() + 0.05
        val b = bg.luminance() + 0.05
        val ratio = maxOf(a, b) / minOf(a, b)
        assertTrue(ratio >= 4.5, "$label contrast $ratio < 4.5")
    }
}
