// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.secure.home

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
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

/** Offline license, corresponding-source, and upstream attribution viewer. */
class LicenseInfoActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            Theme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    LicenseInfoScreen(onBack = onBackPressedDispatcher::onBackPressed)
                }
            }
        }
    }
}

private data class LicenseDocument(@StringRes val title: Int, val assetName: String)

private val licenseDocuments = listOf(
    LicenseDocument(R.string.cipherboard_licenses_gpl, "licenses/LICENSE"),
    LicenseDocument(R.string.cipherboard_licenses_inventory, "licenses/LICENSES.md"),
    LicenseDocument(R.string.cipherboard_licenses_notices, "licenses/THIRD_PARTY_NOTICES.md"),
    LicenseDocument(R.string.cipherboard_licenses_upstream, "licenses/UPSTREAM.md"),
    LicenseDocument(R.string.cipherboard_licenses_apache, "licenses/LICENSE-Apache-2.0"),
    LicenseDocument(R.string.cipherboard_licenses_mit, "licenses/LICENSE-MIT"),
    LicenseDocument(R.string.cipherboard_licenses_blue_oak, "licenses/LICENSE-BlueOak-1.0.0"),
    LicenseDocument(R.string.cipherboard_licenses_bsd, "licenses/LICENSE-BSD-3-Clause-NOTICES"),
    LicenseDocument(R.string.cipherboard_licenses_cc, "licenses/LICENSE-CC-BY-SA-4.0"),
)

@Composable
private fun LicenseInfoScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    var selected by remember { mutableStateOf(licenseDocuments.first()) }
    val document = remember(selected) {
        runCatching {
            context.assets.open(selected.assetName).bufferedReader(Charsets.UTF_8).use { it.readText() }
        }.getOrElse { context.getString(R.string.cipherboard_licenses_read_failed) }
    }

    LargeTitleScaffold(
        title = stringResource(R.string.cipherboard_licenses_title),
        actions = {
            TitleAction(
                ImageVector.vectorResource(R.drawable.ic_arrow_back),
                stringResource(R.string.spoken_description_action_previous),
                onBack,
            )
            Spacer(Modifier.weight(1f))
        },
    ) {
        item(key = "source-notice") {
            GroupCard {
                Text(
                    stringResource(R.string.cipherboard_licenses_source_notice),
                    modifier = Modifier.fillMaxWidth().padding(20.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    color = LocalBrandPalette.current.secondary,
                )
            }
        }
        item(key = "documents") {
            Spacer(Modifier.height(16.dp))
            GroupCard {
                licenseDocuments.forEachIndexed { index, item ->
                    if (index > 0) RowDivider()
                    DocumentRow(item, selected == item) { selected = item }
                }
            }
        }
        item(key = "document") {
            SectionHeader(stringResource(selected.title))
            GroupCard {
                Text(
                    document,
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = LocalBrandPalette.current.ink,
                )
            }
        }
    }
}

/** A document choice; the title wraps, and the open one is accent-coloured with a dot. */
@Composable
private fun DocumentRow(document: LicenseDocument, isSelected: Boolean, onClick: () -> Unit) {
    val palette = LocalBrandPalette.current
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            stringResource(document.title),
            modifier = Modifier.weight(1f),
            style = MaterialTheme.typography.bodyLarge.copy(
                fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
            ),
            color = if (isSelected) palette.accent else palette.ink,
        )
        if (isSelected) {
            Spacer(Modifier.width(12.dp))
            Box(Modifier.size(8.dp).background(palette.accent, CircleShape))
        }
    }
}
