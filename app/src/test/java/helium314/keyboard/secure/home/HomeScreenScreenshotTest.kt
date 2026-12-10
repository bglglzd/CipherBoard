// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.secure.home

import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import com.github.takahirom.roborazzi.captureRoboImage
import helium314.keyboard.latin.R
import helium314.keyboard.latin.utils.Theme
import org.cipherboard.securestorage.KeystoreSecurityLevel
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper

/**
 * Renders the home screen with invented data. Plain runs only exercise the layout; run with
 * `-Proborazzi.record=true` to (re)write the PNGs under app/src/test/screenshots/.
 * Nothing here ships in the APK.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "w411dp-h891dp-xxhdpi")
class HomeScreenScreenshotTest {

    @Test fun ready_light_en() = capture("ready_light_en", ready(en), dark = false, locale = "en")
    @Test fun ready_dark_en() = capture("ready_dark_en", ready(en), dark = true, locale = "en")
    @Test fun ready_light_ru() = capture("ready_light_ru", ready(ru), dark = false, locale = "ru")
    @Test fun ready_dark_ru() = capture("ready_dark_ru", ready(ru), dark = true, locale = "ru")

    @Test fun locked_light_en() = capture("locked_light_en", HomeScreenState.Locked(), dark = false, locale = "en")

    @Test fun locked_light_ru() = capture("locked_light_ru", HomeScreenState.Locked(), dark = false, locale = "ru")

    @Test fun create_identity_dark_ru() =
        capture("create_identity_dark_ru", HomeScreenState.IdentityRequired(), dark = true, locale = "ru")

    @Test fun create_identity_dark_en() =
        capture("create_identity_dark_en", HomeScreenState.IdentityRequired(), dark = true, locale = "en")

    @Test fun long_names_ru_fontscale2() = capture(
        "long_names_ru_fontscale2",
        HomeScreenState.Ready(
            owner = OwnerUiModel("Константин Константинопольский-Залесский", FINGERPRINT),
            contacts = listOf(
                contact("long", "Александра Константиновна Преображенская-Ли", ContactStatus.PAIRING_REQUIRED),
            ) + (1..11).map { contact("c$it", "Контакт номер $it", ContactStatus.entries[it % ContactStatus.entries.size]) },
            securityLevel = KeystoreSecurityLevel.STRONGBOX,
        ),
        dark = false,
        locale = "ru",
        fontScale = 2f,
    )

    @Test fun danger_states_dark_en() = capture(
        "danger_states_dark_en",
        HomeScreenState.Ready(
            owner = OwnerUiModel("Kai", FINGERPRINT),
            contacts = listOf(
                contact("mark", "Mark", ContactStatus.KEY_CHANGED),
                contact("sam", "Sam", ContactStatus.SESSION_ERROR),
            ),
            securityLevel = KeystoreSecurityLevel.STRONGBOX,
        ),
        dark = true,
        locale = "en",
    )

    private class Names(val owner: String, val anya: String, val mark: String, val sam: String)

    private val en = Names("Kai", "Anya", "Mark", "Sam")
    private val ru = Names("Кай", "Аня", "Марк", "Сэм")

    private fun ready(names: Names) = HomeScreenState.Ready(
        owner = OwnerUiModel(names.owner, FINGERPRINT),
        contacts = listOf(
            contact("anya", names.anya, ContactStatus.VERIFIED),
            contact("mark", names.mark, ContactStatus.UNVERIFIED),
            contact("sam", names.sam, ContactStatus.PAIRING_REQUIRED),
        ),
        securityLevel = KeystoreSecurityLevel.STRONGBOX,
    )

    private fun contact(token: String, name: String, status: ContactStatus) = ContactUiModel(token, name, status)

    private fun capture(name: String, state: HomeScreenState, dark: Boolean, locale: String, fontScale: Float = 1f) {
        RuntimeEnvironment.setQualifiers("+$locale-${if (dark) "night" else "notnight"}")
        RuntimeEnvironment.setFontScale(fontScale)
        val controller = Robolectric.buildActivity(ComponentActivity::class.java)
        controller.get().setTheme(R.style.platformActivityTheme) // the app's own no-action-bar theme
        val activity = controller.setup().get()
        activity.setContent {
            Theme(dark) {
                HomeScreen(
                    state = state,
                    onUnlock = {},
                    onCreateIdentity = {},
                    onAddContact = {},
                    onOpenContact = {},
                    onKeyboardSettings = {},
                    onMessageFormatSettings = {},
                    onVaultSettings = {},
                    onLockVault = {},
                    onSecurity = {},
                    onLicenses = {},
                    onUpdates = {},
                    showInvalidatedResetConfirmation = false,
                    onRequestInvalidatedReset = {},
                    onDismissInvalidatedReset = {},
                    onConfirmInvalidatedReset = {},
                )
            }
        }
        ShadowLooper.idleMainLooper()
        activity.window.decorView.captureRoboImage("src/test/screenshots/$name.png")
    }

    private companion object {
        // Same shape as the app shows: 32 bytes as hex in groups of eight.
        const val FINGERPRINT = "7F3A91C2 0B5E44D8 A1E06C2B 5D9F0E47 C3B812A6 4E7D90F1 2A6C58B3 E09D4F17"
    }
}
