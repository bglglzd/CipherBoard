// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.secure.home

import helium314.keyboard.secure.home.ui.avatarInitial
import kotlin.test.Test
import kotlin.test.assertEquals

class InitialAvatarTest {

    @Test
    fun letterNamesUseTheUppercaseFirstLetter() {
        assertEquals("A", avatarInitial("  anna "))
        assertEquals("Ж", avatarInitial("женя"))
    }

    @Test
    fun emptyNamesShowAPlaceholder() {
        assertEquals("?", avatarInitial(""))
        assertEquals("?", avatarInitial("   "))
    }

    @Test
    fun emojiFirstNamesKeepTheWholeCharacter() {
        assertEquals("😀", avatarInitial("😀 Bob"))
        // Family emoji: a zero-width-joiner sequence of several code points.
        val family = "👨‍👩‍👧"
        assertEquals(family, avatarInitial("$family home"))
        // Flag: two regional indicator symbols.
        assertEquals("🇦🇪", avatarInitial("🇦🇪 Dubai"))
    }

    @Test
    fun skinToneAndVariationSelectorsStayWithTheEmoji() {
        assertEquals("\uD83D\uDC4D\uD83C\uDFFD", avatarInitial("\uD83D\uDC4D\uD83C\uDFFD Ok"))
        assertEquals("\u2764\uFE0F", avatarInitial("\u2764\uFE0F love"))
    }

    @Test
    fun combiningMarksStayWithTheirLetter() {
        assertEquals("É", avatarInitial("élise"))
    }
}
