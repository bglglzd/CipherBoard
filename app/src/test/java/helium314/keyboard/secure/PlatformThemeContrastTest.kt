// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.secure

import android.content.Context
import android.content.res.Configuration
import android.graphics.Color
import android.view.ContextThemeWrapper
import android.view.View
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.RadioButton
import android.widget.Spinner
import android.widget.TextView
import androidx.core.graphics.ColorUtils
import androidx.test.core.app.ApplicationProvider
import helium314.keyboard.latin.R
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PlatformThemeContrastTest {
    @Test
    fun nativeSecureControlsAreLegibleInLightMode() {
        assertNativeControlContrast(Configuration.UI_MODE_NIGHT_NO)
    }

    @Test
    fun nativeSecureControlsAreLegibleInDarkMode() {
        assertNativeControlContrast(Configuration.UI_MODE_NIGHT_YES)
    }

    @Test
    fun platformThemeUsesBrandColours() {
        mapOf(
            Configuration.UI_MODE_NIGHT_NO to (0xFFF1F3F9.toInt() to 0xFF0A1430.toInt()),
            Configuration.UI_MODE_NIGHT_YES to (0xFF061024.toInt() to 0xFFEAF0FF.toInt()),
        ).forEach { (nightMode, expected) ->
            val context = themedContext(nightMode)
            assertEquals(expected.first, context.resolveColor(android.R.attr.colorBackground), "ground $nightMode")
            assertEquals(expected.first, context.resolveColor(android.R.attr.windowBackground), "window $nightMode")
            assertEquals(expected.second, TextView(context).currentTextColor, "ink $nightMode")
        }
    }

    @Test
    fun platformAccentIsBrandWhileKeyboardAutoAccentFollowsWallpaper() {
        mapOf(
            Configuration.UI_MODE_NIGHT_NO to (0xFF1F63F0.toInt() to android.R.color.system_accent1_600),
            Configuration.UI_MODE_NIGHT_YES to (0xFF4D9BFF.toInt() to android.R.color.system_accent1_500),
        ).forEach { (nightMode, expected) ->
            val context = themedContext(nightMode)
            assertEquals(expected.first, context.resolveColor(android.R.attr.colorAccent), "platform accent $nightMode")
            assertEquals(context.getColor(expected.second), context.getColor(R.color.accent), "keyboard auto accent $nightMode")
        }
    }

    @Test
    fun directionalGlyphsMirrorInRtl() {
        val context = themedContext(Configuration.UI_MODE_NIGHT_NO)
        assertTrue(context.getDrawable(R.drawable.cb_ic_chevron)!!.isAutoMirrored, "chevron must mirror in RTL")
    }

    @Test
    fun statusBarIconsContrastWithTheBrandGround() {
        // Light ground in day mode needs dark status bar icons, the night-blue ground light ones.
        mapOf(Configuration.UI_MODE_NIGHT_NO to true, Configuration.UI_MODE_NIGHT_YES to false).forEach { (mode, light) ->
            val attrs = themedContext(mode).obtainStyledAttributes(intArrayOf(android.R.attr.windowLightStatusBar))
            try {
                assertEquals(light, attrs.getBoolean(0, !light), "windowLightStatusBar, night mode $mode")
            } finally {
                attrs.recycle()
            }
        }
    }

    private fun assertNativeControlContrast(nightMode: Int) {
        val context = themedContext(nightMode)
        val background = context.resolveColor(android.R.attr.colorBackground)
        val primaryControls = listOf(
            "TextView" to TextView(context).currentTextColor,
            "EditText" to EditText(context).currentTextColor,
            "RadioButton" to RadioButton(context).currentTextColor,
            "Spinner item" to spinnerItemTextColor(context),
        )

        primaryControls.forEach { (name, foreground) ->
            assertContrastAtLeast(name, foreground, background, 4.5)
        }

        val hintColor = EditText(context).currentHintTextColor
        assertContrastAtLeast("EditText hint", hintColor, background, 4.5)
    }

    private fun themedContext(nightMode: Int): Context {
        val application = ApplicationProvider.getApplicationContext<Context>()
        val configuration = Configuration(application.resources.configuration).apply {
            uiMode = (uiMode and Configuration.UI_MODE_NIGHT_MASK.inv()) or nightMode
        }
        return ContextThemeWrapper(
            application.createConfigurationContext(configuration),
            R.style.platformActivityTheme,
        )
    }

    private fun spinnerItemTextColor(context: Context): Int {
        val spinner = Spinner(context)
        val view = ArrayAdapter(
            context,
            android.R.layout.simple_spinner_item,
            listOf("Contact"),
        ).getView(0, null, spinner)
        assertTrue(view is TextView, "Platform spinner item must remain a TextView")
        return view.currentTextColor
    }

    private fun Context.resolveColor(attribute: Int): Int {
        val attributes = obtainStyledAttributes(intArrayOf(attribute))
        return try {
            attributes.getColor(0, Color.TRANSPARENT)
        } finally {
            attributes.recycle()
        }
    }

    private fun assertContrastAtLeast(
        name: String,
        foreground: Int,
        background: Int,
        minimum: Double,
    ) {
        val opaqueBackground = if (Color.alpha(background) == 255) {
            background
        } else {
            ColorUtils.compositeColors(background, Color.WHITE)
        }
        val opaqueForeground = if (Color.alpha(foreground) == 255) {
            foreground
        } else {
            ColorUtils.compositeColors(foreground, opaqueBackground)
        }
        val contrast = ColorUtils.calculateContrast(opaqueForeground, opaqueBackground)
        assertTrue(
            contrast >= minimum,
            "$name contrast $contrast is below $minimum " +
                "(foreground=${colorHex(foreground)}, background=${colorHex(background)})",
        )
    }

    private fun colorHex(color: Int): String = String.format("#%08X", color)
}
