// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.secure.home

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import helium314.keyboard.latin.R
import helium314.keyboard.latin.utils.LocalBrandPalette
import helium314.keyboard.latin.utils.Theme
import helium314.keyboard.secure.home.ui.GroupCard
import helium314.keyboard.secure.home.ui.LargeTitleScaffold
import helium314.keyboard.secure.home.ui.RowDivider
import helium314.keyboard.secure.home.ui.SectionHeader
import helium314.keyboard.secure.home.ui.TitleAction

/** Plain-language statement of CipherBoard's protection boundary and residual risks. */
class SecurityInfoActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            Theme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    SecurityInfoScreen(onBack = onBackPressedDispatcher::onBackPressed)
                }
            }
        }
    }
}

@Composable
private fun SecurityInfoScreen(onBack: () -> Unit) {
    val protections = listOf(
        R.string.cipherboard_security_protect_transport,
        R.string.cipherboard_security_protect_integrity,
        R.string.cipherboard_security_protect_storage,
        R.string.cipherboard_security_protect_plaintext,
        R.string.cipherboard_security_protect_offline,
    )
    val limitations = listOf(
        R.string.cipherboard_security_limit_unlocked_device,
        R.string.cipherboard_security_limit_os,
        R.string.cipherboard_security_limit_apk,
        R.string.cipherboard_security_limit_observation,
        R.string.cipherboard_security_limit_accessibility,
        R.string.cipherboard_security_limit_metadata,
        R.string.cipherboard_security_limit_coercion,
        R.string.cipherboard_security_limit_defects,
    )

    LargeTitleScaffold(
        title = stringResource(R.string.cipherboard_security_title),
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
                        stringResource(R.string.cipherboard_security_intro),
                        style = MaterialTheme.typography.bodyLarge,
                        color = palette.ink,
                    )
                    Spacer(Modifier.height(10.dp))
                    Text(
                        stringResource(R.string.cipherboard_security_pairing_warning),
                        style = MaterialTheme.typography.bodyMedium,
                        color = palette.secondary,
                    )
                }
            }
        }
        item(key = "protections") {
            SectionHeader(stringResource(R.string.cipherboard_security_protects_title))
            BulletCard(protections, LocalBrandPalette.current.success)
        }
        item(key = "limitations") {
            SectionHeader(stringResource(R.string.cipherboard_security_limits_title))
            BulletCard(limitations, LocalBrandPalette.current.warning)
        }
        item(key = "audit") {
            val palette = LocalBrandPalette.current
            Spacer(Modifier.height(24.dp))
            GroupCard {
                Column(Modifier.fillMaxWidth().padding(20.dp)) {
                    Text(
                        stringResource(R.string.cipherboard_security_audit_notice),
                        style = MaterialTheme.typography.bodyLarge,
                        color = palette.danger,
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(
                        stringResource(R.string.cipherboard_security_high_risk),
                        style = MaterialTheme.typography.bodyMedium,
                        color = palette.secondary,
                    )
                }
            }
        }
    }
}

/** One card of statements, each led by a small dot in [dotColor]. */
@Composable
private fun BulletCard(texts: List<Int>, dotColor: Color) {
    GroupCard {
        texts.forEachIndexed { index, text ->
            if (index > 0) RowDivider(startInset = 36.dp)
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp)) {
                Box(Modifier.padding(top = 8.dp).size(8.dp).background(dotColor, CircleShape))
                Spacer(Modifier.width(12.dp))
                Text(
                    stringResource(text),
                    modifier = Modifier.weight(1f),
                    style = MaterialTheme.typography.bodyLarge,
                    color = LocalBrandPalette.current.ink,
                )
            }
        }
    }
}
