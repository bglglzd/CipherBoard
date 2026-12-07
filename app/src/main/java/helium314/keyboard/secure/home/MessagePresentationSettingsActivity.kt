// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.secure.home

import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import helium314.keyboard.latin.R
import helium314.keyboard.latin.utils.LocalBrandPalette
import helium314.keyboard.latin.utils.Theme
import helium314.keyboard.secure.home.ui.GroupCard
import helium314.keyboard.secure.home.ui.LargeTitleScaffold
import helium314.keyboard.secure.home.ui.RowDivider
import helium314.keyboard.secure.home.ui.TitleAction
import org.cipherboard.cryptocore.TransportPresentation
import org.cipherboard.securekeyboard.runtime.MessagePresentationPreferences

/** Selects the non-secret text representation used for future outgoing ciphertext. */
class MessagePresentationSettingsActivity : FragmentActivity() {
    private val selectedPresentation = mutableStateOf(TransportPresentation.COMPACT)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        selectedPresentation.value = MessagePresentationPreferences.read(this)
        setContent {
            Theme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    MessagePresentationSettingsScreen(
                        selected = selectedPresentation.value,
                        onSelected = ::selectPresentation,
                        onBack = onBackPressedDispatcher::onBackPressed,
                    )
                }
            }
        }
    }

    private fun selectPresentation(presentation: TransportPresentation) {
        if (MessagePresentationPreferences.write(this, presentation)) {
            selectedPresentation.value = presentation
        } else {
            Toast.makeText(this, R.string.cipherboard_message_format_save_failed, Toast.LENGTH_SHORT).show()
        }
    }
}

@Composable
private fun MessagePresentationSettingsScreen(
    selected: TransportPresentation,
    onSelected: (TransportPresentation) -> Unit,
    onBack: () -> Unit,
) {
    LargeTitleScaffold(
        title = stringResource(R.string.cipherboard_message_format_title),
        actions = {
            TitleAction(
                ImageVector.vectorResource(R.drawable.ic_arrow_back),
                stringResource(R.string.spoken_description_action_previous),
                onBack,
            )
            Spacer(Modifier.weight(1f))
        },
    ) {
        item(key = "description") {
            GroupCard {
                Text(
                    stringResource(R.string.cipherboard_message_format_description),
                    modifier = Modifier.fillMaxWidth().padding(20.dp),
                    style = MaterialTheme.typography.bodyLarge,
                    color = LocalBrandPalette.current.ink,
                )
            }
        }
        item(key = "options") {
            Spacer(Modifier.height(16.dp))
            GroupCard {
                Column(Modifier.selectableGroup()) {
                    MESSAGE_PRESENTATION_OPTIONS.forEachIndexed { index, option ->
                        if (index > 0) RowDivider(startInset = 52.dp)
                        MessagePresentationOption(
                            option = option,
                            selected = selected == option.presentation,
                            onSelected = { onSelected(option.presentation) },
                        )
                    }
                }
            }
            Text(
                stringResource(R.string.cipherboard_message_format_warning),
                modifier = Modifier.fillMaxWidth().padding(start = 32.dp, end = 32.dp, top = 10.dp),
                color = LocalBrandPalette.current.secondary,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

@Composable
private fun MessagePresentationOption(
    option: MessagePresentationOption,
    selected: Boolean,
    onSelected: () -> Unit,
) {
    val palette = LocalBrandPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .selectable(
                selected = selected,
                onClick = onSelected,
                role = Role.RadioButton,
            )
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(
            selected = selected,
            onClick = null,
            colors = RadioButtonDefaults.colors(selectedColor = palette.accent, unselectedColor = palette.secondary),
        )
        Column(modifier = Modifier.weight(1f).padding(start = 12.dp)) {
            Text(
                stringResource(option.title),
                style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
                color = palette.ink,
            )
            Spacer(Modifier.height(3.dp))
            Text(
                stringResource(option.description),
                color = palette.secondary,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

private data class MessagePresentationOption(
    val presentation: TransportPresentation,
    val title: Int,
    val description: Int,
)

private val MESSAGE_PRESENTATION_OPTIONS = listOf(
    MessagePresentationOption(
        TransportPresentation.COMPACT,
        R.string.cipherboard_message_format_compact,
        R.string.cipherboard_message_format_compact_description,
    ),
    MessagePresentationOption(
        TransportPresentation.RUSSIAN_WORDS,
        R.string.cipherboard_message_format_russian,
        R.string.cipherboard_message_format_russian_description,
    ),
    MessagePresentationOption(
        TransportPresentation.ENGLISH_WORDS,
        R.string.cipherboard_message_format_english,
        R.string.cipherboard_message_format_english_description,
    ),
)
