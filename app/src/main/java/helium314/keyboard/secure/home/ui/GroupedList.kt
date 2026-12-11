// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.secure.home.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import helium314.keyboard.latin.R
import helium314.keyboard.latin.utils.BrandPalette
import helium314.keyboard.latin.utils.LocalBrandPalette
import java.text.BreakIterator
import java.util.Locale

private val CardShape = RoundedCornerShape(20.dp)
private val CardInset = 16.dp

/**
 * Grouped-list page: an action row, a large title, then [content] on the tinted ground.
 * Scrolls as a whole, so large font scales never clip.
 */
@Composable
fun LargeTitleScaffold(
    title: String,
    actions: @Composable RowScope.() -> Unit = {},
    content: LazyListScope.() -> Unit,
) {
    val palette = LocalBrandPalette.current
    val insets = WindowInsets.safeDrawing.asPaddingValues()
    val direction = LocalLayoutDirection.current
    val start = insets.calculateStartPadding(direction)
    val end = insets.calculateEndPadding(direction)
    Column(Modifier.fillMaxSize().background(palette.ground)) {
        // The action row (back, lock, add) stays put; the large title and the content scroll below it.
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = start, end = end, top = insets.calculateTopPadding())
                .heightIn(min = 56.dp)
                .padding(horizontal = 12.dp),
            horizontalArrangement = Arrangement.End,
            verticalAlignment = Alignment.CenterVertically,
            content = actions,
        )
        LazyColumn(
            modifier = Modifier.fillMaxWidth().weight(1f),
            contentPadding = PaddingValues(
                start = start,
                end = end,
                bottom = insets.calculateBottomPadding() + 24.dp,
            ),
        ) {
            item(key = "large-title") {
                Text(
                    title,
                    modifier = Modifier
                        .padding(start = 20.dp, end = 20.dp, bottom = 12.dp)
                        .semantics { heading() },
                    color = palette.ink,
                    style = MaterialTheme.typography.headlineLarge.copy(
                        fontWeight = FontWeight.Bold,
                        letterSpacing = (-0.5).sp,
                    ),
                )
            }
            content()
        }
    }
}

/** A rounded white (or night-blue) card holding a group of rows. */
@Composable
fun GroupCard(content: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth().padding(horizontal = CardInset),
        shape = CardShape,
        color = LocalBrandPalette.current.card,
        contentColor = LocalBrandPalette.current.ink,
    ) {
        Column(content = content)
    }
}

@Composable
fun SectionHeader(text: String) {
    Text(
        text.uppercase(),
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = CardInset + 20.dp, end = CardInset + 20.dp, top = 24.dp, bottom = 8.dp)
            .semantics { heading() },
        color = LocalBrandPalette.current.secondary,
        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold, letterSpacing = 0.8.sp),
    )
}

/** Hairline between rows of one [GroupCard], inset to line up with the row text. */
@Composable
fun RowDivider(startInset: Dp = 16.dp) {
    HorizontalDivider(
        modifier = Modifier.padding(start = startInset),
        thickness = 1.dp,
        color = LocalBrandPalette.current.separator,
    )
}

/**
 * One row of a [GroupCard]. Title is one line with ellipsis; [supporting] sits under the
 * title (used for status pills, so long statuses never squeeze the name). A chevron is shown
 * when the row is clickable and has no [trailing] content of its own.
 */
@Composable
fun ListRow(
    title: String,
    subtitle: String? = null,
    leading: @Composable (() -> Unit)? = null,
    trailing: @Composable (() -> Unit)? = null,
    supporting: @Composable (() -> Unit)? = null,
    titleColor: Color = Color.Unspecified,
    onClick: (() -> Unit)? = null,
) {
    val palette = LocalBrandPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (leading != null) {
            leading()
            Spacer(Modifier.width(12.dp))
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(
                title,
                color = if (titleColor == Color.Unspecified) palette.ink else titleColor,
                style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Medium),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (subtitle != null) {
                Text(subtitle, color = palette.secondary, style = MaterialTheme.typography.bodyMedium)
            }
            supporting?.invoke()
        }
        if (trailing != null) {
            Spacer(Modifier.width(12.dp))
            trailing()
        } else if (onClick != null) {
            Spacer(Modifier.width(8.dp))
            Icon(
                ImageVector.vectorResource(R.drawable.cb_ic_chevron),
                contentDescription = null,
                modifier = Modifier.size(18.dp),
                tint = palette.secondary,
            )
        }
    }
}

/** Rounded tile with a glyph, the leading element of settings rows. */
@Composable
fun GlyphTile(icon: ImageVector) {
    val palette = LocalBrandPalette.current
    Box(
        Modifier.size(32.dp).background(palette.accentChip, RoundedCornerShape(9.dp)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(19.dp), tint = palette.accent)
    }
}

/** Round initial avatar for a contact. */
@Composable
fun InitialAvatar(name: String) {
    val palette = LocalBrandPalette.current
    val initial = avatarInitial(name)
    Box(
        Modifier.size(40.dp).background(palette.accentChip, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Text(initial, color = palette.accent, fontWeight = FontWeight.Bold, fontSize = 16.sp, maxLines = 1)
    }
}

/**
 * The first user-perceived character of [name], upper-cased: a whole emoji, flag or letter with its accents,
 * never half of a surrogate pair. "?" for a blank name.
 */
fun avatarInitial(name: String): String {
    val trimmed = name.trim()
    if (trimmed.isEmpty()) return "?"
    val graphemes = BreakIterator.getCharacterInstance(Locale.ROOT)
    graphemes.setText(trimmed)
    var end = graphemes.next().takeIf { it != BreakIterator.DONE } ?: trimmed.length
    // Older Android ICU versions (API 23-25) split emoji that newer rules keep whole: join segments across a
    // zero-width joiner (at the end of this segment or the start of the next) and keep a skin-tone modifier
    // with the emoji it modifies.
    val startsWithEmoji = trimmed.codePointAt(0) >= 0x2600
    while (end < trimmed.length) {
        val next = trimmed.codePointAt(end)
        end = when {
            trimmed[end - 1] == '\u200D' -> graphemes.following(end)
            next == 0x200D && end + 1 < trimmed.length -> graphemes.following(end + 1)
            startsWithEmoji && next in 0x1F3FB..0x1F3FF -> end + Character.charCount(next)
            else -> break
        }.takeIf { it != BreakIterator.DONE } ?: trimmed.length
    }
    return trimmed.substring(0, end).uppercase()
}

enum class PillTone { SUCCESS, WARNING, DANGER, NEUTRAL, ACCENT }

data class PillColors(val content: Color, val container: Color)

/** Text and fill of a [StatusPill]: the tone over a 13 % tint of itself on the card. */
fun pillColors(tone: PillTone, palette: BrandPalette): PillColors {
    val content = when (tone) {
        PillTone.SUCCESS -> palette.success
        PillTone.WARNING -> palette.warning
        PillTone.DANGER -> palette.danger
        PillTone.NEUTRAL -> palette.secondary
        PillTone.ACCENT -> return PillColors(palette.accent, palette.accentChip)
    }
    return PillColors(content, content.copy(alpha = 0.13f).compositeOver(palette.card))
}

/** Status word on a tinted pill; it wraps rather than truncating, so the word is never lost. */
@Composable
fun StatusPill(text: String, tone: PillTone) {
    val colors = pillColors(tone, LocalBrandPalette.current)
    Text(
        text,
        modifier = Modifier
            .background(colors.container, RoundedCornerShape(8.dp))
            .padding(horizontal = 8.dp, vertical = 3.dp),
        color = colors.content,
        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
    )
}

/** The one full-width primary action of a screen. */
@Composable
fun PrimaryActionButton(
    text: String,
    onClick: () -> Unit,
    icon: ImageVector? = null,
    enabled: Boolean = true,
) {
    val palette = LocalBrandPalette.current
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.fillMaxWidth().padding(horizontal = CardInset).heightIn(min = 52.dp),
        shape = RoundedCornerShape(16.dp),
        colors = ButtonDefaults.buttonColors(containerColor = palette.accent, contentColor = palette.onAccent),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(8.dp))
        }
        Text(text, style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold))
    }
}

/** Round icon action for the [LargeTitleScaffold] action row. */
@Composable
fun TitleAction(icon: ImageVector, contentDescription: String, onClick: () -> Unit) {
    val palette = LocalBrandPalette.current
    IconButton(
        onClick = onClick,
        colors = IconButtonDefaults.iconButtonColors(containerColor = palette.card, contentColor = palette.accent),
    ) {
        Icon(icon, contentDescription = contentDescription, modifier = Modifier.size(20.dp))
    }
}
