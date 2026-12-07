// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard

import android.content.Context
import androidx.core.content.ContextCompat
import androidx.test.core.app.ApplicationProvider
import helium314.keyboard.keyboard.KeyboardTheme
import helium314.keyboard.latin.R
import helium314.keyboard.latin.common.ColorType
import helium314.keyboard.latin.settings.Defaults
import helium314.keyboard.latin.settings.Settings
import helium314.keyboard.latin.utils.prefs
import helium314.keyboard.settings.SettingsActivity
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class KeyboardDefaultsTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()

    @BeforeTest
    fun cleanPrefs() {
        context.prefs().edit().clear().commit()
        SettingsActivity.forceNight = null
        SettingsActivity.forceTheme = null
    }

    @AfterTest
    fun resetForce() {
        SettingsActivity.forceNight = null
        SettingsActivity.forceTheme = null
    }

    @Test
    fun defaultsUseSoftThemes() {
        assertEquals(KeyboardTheme.THEME_SOFT_LIGHT, Defaults.PREF_THEME_COLORS)
        assertEquals(KeyboardTheme.THEME_SOFT_DARK, Defaults.PREF_THEME_COLORS_NIGHT)
        assertEquals(true, Defaults.PREF_THEME_KEY_BORDERS)
        assertEquals(KeyboardTheme.STYLE_ROUNDED, Defaults.PREF_THEME_STYLE)
    }

    @Test
    fun freshInstallLightThemeUsesBrandAccent() {
        val colors = KeyboardTheme.getColorsForCurrentTheme(context)
        assertEquals(0xFF1F63F0.toInt(), colors.get(ColorType.ACTION_KEY_BACKGROUND))
    }

    @Test
    fun freshInstallNightThemeUsesBrandAccent() {
        SettingsActivity.forceNight = true
        val colors = KeyboardTheme.getColorsForCurrentTheme(context)
        assertEquals(0xFF4D9BFF.toInt(), colors.get(ColorType.ACTION_KEY_BACKGROUND))
    }

    @Test
    fun storedThemeChoiceIsKept() {
        context.prefs().edit().putString(Settings.PREF_THEME_COLORS, KeyboardTheme.THEME_LIGHT).commit()
        val colors = KeyboardTheme.getColorsForCurrentTheme(context)
        assertEquals(
            ContextCompat.getColor(context, R.color.gesture_trail_color_lxx_light),
            colors.get(ColorType.ACTION_KEY_BACKGROUND),
        )
    }
}
