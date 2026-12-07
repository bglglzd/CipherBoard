// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.secure.home

import androidx.compose.ui.graphics.luminance
import helium314.keyboard.latin.utils.BrandColors
import helium314.keyboard.secure.home.ui.PillTone
import helium314.keyboard.secure.home.ui.pillColors
import kotlin.test.Test
import org.cipherboard.securestorage.KeystoreSecurityLevel
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ContactStatusToneTest {

    @Test
    fun statusMapsToTone() {
        assertEquals(PillTone.SUCCESS, ContactStatus.VERIFIED.tone())
        assertEquals(PillTone.WARNING, ContactStatus.UNVERIFIED.tone())
        assertEquals(PillTone.NEUTRAL, ContactStatus.PAIRING_REQUIRED.tone())
        assertEquals(PillTone.DANGER, ContactStatus.KEY_CHANGED.tone())
        assertEquals(PillTone.DANGER, ContactStatus.SESSION_ERROR.tone())
    }

    @Test
    fun everyPillToneMeetsAAInBothSchemes() {
        for (palette in listOf(BrandColors.Light, BrandColors.Dark)) {
            for (tone in PillTone.entries) {
                val c = pillColors(tone, palette)
                val a = c.content.luminance() + 0.05
                val b = c.container.luminance() + 0.05
                val ratio = maxOf(a, b) / minOf(a, b)
                assertTrue(ratio >= 4.5, "$tone in ${if (palette == BrandColors.Dark) "dark" else "light"}: $ratio")
            }
        }
    }

    @Test
    fun weakKeystoreLevelsAreAWarning() {
        assertEquals(PillTone.ACCENT, KeystoreSecurityLevel.STRONGBOX.pillTone())
        assertEquals(PillTone.ACCENT, KeystoreSecurityLevel.TRUSTED_ENVIRONMENT.pillTone())
        assertEquals(PillTone.WARNING, KeystoreSecurityLevel.SOFTWARE.pillTone())
        assertEquals(PillTone.WARNING, KeystoreSecurityLevel.UNKNOWN.pillTone())
    }
}
