// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard

import android.content.Context
import androidx.core.content.ContextCompat
import androidx.test.core.app.ApplicationProvider
import helium314.keyboard.keyboard.KeyboardTheme
import helium314.keyboard.latin.R
import helium314.keyboard.latin.checkVersionUpgrade
import helium314.keyboard.latin.common.ColorType
import helium314.keyboard.latin.settings.Defaults
import helium314.keyboard.latin.settings.Settings
import helium314.keyboard.latin.utils.prefs
import helium314.keyboard.settings.SettingsActivity
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import org.json.JSONArray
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
    fun languageSwitchKeyIsShownByDefault() {
        // The key still only appears when more than one language is enabled.
        assertEquals(true, Defaults.PREF_SHOW_LANGUAGE_SWITCH_KEY)
    }

    @Test
    fun languageSwitchKeySitsBetweenPeriodAndAction() {
        val json = context.assets.open("layouts/functional/functional_keys.json").bufferedReader().use { it.readText() }
        val bottomRow = JSONArray(json).getJSONArray(1)
        val order = (0 until bottomRow.length()).map { bottomRow.getJSONObject(it).toString() }
        val period = order.indexOfFirst { "\"period\"" in it }
        val language = order.indexOfFirst { "\"language_switch\"" in it }
        val action = order.indexOfFirst { "\"action\"" in it }
        assertEquals(listOf(period + 1, action - 1), listOf(language, language), "bottom row: $order")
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

    @Test
    fun upgradeFromEarlierVersionKeepsPreviousKeyboardLook() {
        context.prefs().edit().putInt(Settings.PREF_VERSION_CODE, 50200).commit()
        checkVersionUpgrade(context)
        val prefs = context.prefs()
        assertEquals(KeyboardTheme.THEME_LIGHT, prefs.getString(Settings.PREF_THEME_COLORS, null))
        assertEquals(KeyboardTheme.THEME_DARK, prefs.getString(Settings.PREF_THEME_COLORS_NIGHT, null))
        assertEquals(KeyboardTheme.STYLE_MATERIAL, prefs.getString(Settings.PREF_THEME_STYLE, null))
        assertEquals(false, prefs.getBoolean(Settings.PREF_THEME_KEY_BORDERS, true))
    }

    @Test
    fun upgradeKeepsAnExplicitChoice() {
        context.prefs().edit()
            .putInt(Settings.PREF_VERSION_CODE, 50200)
            .putString(Settings.PREF_THEME_COLORS, KeyboardTheme.THEME_SOFT_LIGHT)
            .putBoolean(Settings.PREF_THEME_KEY_BORDERS, true)
            .commit()
        checkVersionUpgrade(context)
        assertEquals(KeyboardTheme.THEME_SOFT_LIGHT, context.prefs().getString(Settings.PREF_THEME_COLORS, null))
        assertEquals(true, context.prefs().getBoolean(Settings.PREF_THEME_KEY_BORDERS, false))
    }

    @Test
    fun freshInstallWritesNoThemePrefs() {
        checkVersionUpgrade(context)
        assertEquals(false, context.prefs().contains(Settings.PREF_THEME_COLORS))
        assertEquals(false, context.prefs().contains(Settings.PREF_THEME_STYLE))
    }
}
