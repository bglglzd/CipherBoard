// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.secure.update

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import helium314.keyboard.latin.BuildConfig
import helium314.keyboard.latin.R
import helium314.keyboard.latin.utils.LocalBrandPalette
import helium314.keyboard.latin.utils.Theme
import helium314.keyboard.secure.home.ui.GroupCard
import helium314.keyboard.secure.home.ui.LargeTitleScaffold
import helium314.keyboard.secure.home.ui.PrimaryActionButton
import helium314.keyboard.secure.home.ui.RowDivider
import helium314.keyboard.secure.home.ui.SectionHeader
import helium314.keyboard.secure.home.ui.TitleAction

/** Offline update guidance. Network access and APK installation remain outside CipherBoard. */
class UpdateInfoActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            Theme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    UpdateInfoScreen(
                        versionName = BuildConfig.VERSION_NAME,
                        onBack = onBackPressedDispatcher::onBackPressed,
                        onOpenRepository = ::openRepository,
                    )
                }
            }
        }
    }

    private fun openRepository() {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(REPOSITORY_URL)))
        } catch (_: ActivityNotFoundException) {
            Toast.makeText(this, R.string.cipherboard_updates_open_failed, Toast.LENGTH_SHORT).show()
        }
    }

    private companion object {
        const val REPOSITORY_URL = "https://github.com/bglglzd/CipherBoard"
    }
}

@Composable
private fun UpdateInfoScreen(
    versionName: String,
    onBack: () -> Unit,
    onOpenRepository: () -> Unit,
) {
    val setupSteps = listOf(
        R.string.cipherboard_updates_step_install_obtainium,
        R.string.cipherboard_updates_step_add_source,
        R.string.cipherboard_updates_step_stable_releases,
        R.string.cipherboard_updates_step_allow_installs,
    )

    LargeTitleScaffold(
        title = stringResource(R.string.cipherboard_updates_title),
        actions = {
            TitleAction(
                ImageVector.vectorResource(R.drawable.ic_arrow_back),
                stringResource(R.string.spoken_description_action_previous),
                onBack,
            )
            Spacer(Modifier.weight(1f))
        },
    ) {
        item(key = "intro") {
            val palette = LocalBrandPalette.current
            GroupCard {
                Column(Modifier.fillMaxWidth().padding(20.dp)) {
                    Text(
                        stringResource(R.string.cipherboard_updates_offline_notice),
                        style = MaterialTheme.typography.bodyLarge,
                        color = palette.ink,
                    )
                    Spacer(Modifier.height(14.dp))
                    Text(
                        stringResource(R.string.cipherboard_updates_current_version, versionName),
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = palette.ink,
                    )
                }
            }
        }
        item(key = "repository") {
            SectionHeader(stringResource(R.string.cipherboard_updates_repository_title))
            GroupCard {
                Text(
                    stringResource(R.string.cipherboard_updates_repository_url),
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    fontFamily = FontFamily.Monospace,
                    color = LocalBrandPalette.current.ink,
                )
            }
            Spacer(Modifier.height(16.dp))
            PrimaryActionButton(
                stringResource(R.string.cipherboard_updates_open_repository),
                onOpenRepository,
                icon = ImageVector.vectorResource(R.drawable.cb_ic_update),
            )
        }
        item(key = "obtainium") {
            SectionHeader(stringResource(R.string.cipherboard_updates_obtainium_title))
            GroupCard {
                setupSteps.forEachIndexed { index, text ->
                    if (index > 0) RowDivider()
                    Text(
                        text = stringResource(R.string.cipherboard_updates_numbered_step, index + 1, stringResource(text)),
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                        style = MaterialTheme.typography.bodyLarge,
                        color = LocalBrandPalette.current.ink,
                    )
                }
            }
        }
        item(key = "warnings") {
            val palette = LocalBrandPalette.current
            Spacer(Modifier.height(16.dp))
            GroupCard {
                Text(
                    stringResource(R.string.cipherboard_updates_keep_data_warning),
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    color = palette.danger,
                    style = MaterialTheme.typography.bodyLarge,
                )
            }
            Text(
                stringResource(R.string.cipherboard_updates_signature_notice),
                modifier = Modifier.fillMaxWidth().padding(start = 32.dp, end = 32.dp, top = 10.dp),
                color = palette.secondary,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}
