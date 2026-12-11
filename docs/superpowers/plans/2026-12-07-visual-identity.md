Status: completed (merged in #94).

# Visual Identity ("Cursor under lock") Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give CipherBoard one recognisable, anonymous identity: icon, app screens, keyboard defaults, README, social preview and store metadata.

**Architecture:** Brand colours live in one Kotlin file. The shared Compose `Theme` and the XML colour resources consume them, so every Compose and View screen changes together. CipherBoard's Compose screens are rebuilt from a small set of grouped-list components. Screenshots come from those composables, rendered with invented state in Robolectric + Roborazzi unit tests. Marketing images are HTML sources rendered to PNG by headless Chromium.

**Tech Stack:** Kotlin, Jetpack Compose Material 3, Android XML resources, Robolectric 4.17 + Roborazzi (test-only), headless Chromium, Onest (OFL-1.1).

**Spec:** `docs/superpowers/specs/2026-12-07-visual-identity-design.md`

## Global Constraints

- No real name, contact, device, host, path, account or e-mail in any image, string, metadata or commit. Screenshot data is invented: contacts "Anya"/"Аня", "Mark"/"Марк", "Sam"/"Сэм"; fingerprint `7F3A 91C2 0B5E 44D8 · A1E0 6C2B`.
- No new dependency in the APK and no bundled font. Roborazzi is `testImplementation` only. `app/gradle.lockfile` is regenerated with `./gradlew :app:resolveApplicationDependencyLocks --write-locks --no-configuration-cache`.
- No demo or seeding code in `src/main`.
- Brand light scheme: ground `#F1F3F9`, card `#FFFFFF`, ink `#0A1430`, secondary text `#5F6A85`, separator `#E1E5EE`, accent `#1F63F0`, on-accent `#FFFFFF`, accent chip `#E5ECFF`.
- Brand dark scheme: ground `#061024`, card `#0F1D3A`, ink `#EAF0FF`, secondary text `#8FA0C4`, separator `#1C2C4E`, accent `#4D9BFF`, on-accent `#06122A`, accent chip `#16305E`.
- Icon: field gradient `#1C428A`→`#071432`, shackle `#5AA9FF`, body `#FFFFFF`, dots `#0B1F44`, caret `#0B5FFF`; geometry from the approved sketch, direction C (copied into `art/launcher_icon/`).
- Copy may only repeat claims already in README: offline, no network permission, in-person QR pairing, open source GPL-3.0. Banner and store text carry no version, fingerprint or pin.
- Gates that must stay green: `scripts/build-debug.sh`, `PrivacyLeakSurfaceTest`, `SecurityManifestTest`, `BrandingLocalizationTest`, security source scan, Kotlin style check.
- Heavy Gradle runs are serialised (one at a time) and start only when enough memory is free.

## Review Focus

1. A contact name of 40+ characters, or 30 contacts: rows ellipsize the name, and the pill and chevron never overlap the text.
2. Russian copy is longest ("Требуется сопряжение", "Заблокировать хранилище"): pills and buttons don't clip at 360 dp width.
3. System font scale at 200%: the large title and the cards stay readable, and the screen scrolls instead of clipping.
4. `KEY_CHANGED` and `SESSION_ERROR` contacts get a danger pill (red tone plus a word) in both schemes, and the contrast is at least 4.5:1.
5. On Android 13+ with themed icons, the monochrome layer shows the padlock and caret silhouette. Legacy and round masks don't crop the shackle.

---

### Task 1: Brand palette in one place, consumed by the Compose theme and XML colours

**Files:**
- Create: `app/src/main/java/helium314/keyboard/latin/utils/BrandColors.kt`
- Modify: `app/src/main/java/helium314/keyboard/latin/utils/Theme.kt`, and `accent` in `res/values/colors.xml`, `values-night/colors.xml`, `values-v31/colors.xml` and `values-night-v31/colors.xml`
- Test: `app/src/test/java/helium314/keyboard/BrandColorsTest.kt`

**Interfaces:**
- Produces: `object BrandColors { val Light: BrandPalette; val Dark: BrandPalette }`, `data class BrandPalette(ground, card, ink, secondary, separator, accent, onAccent, accentChip, success, warning, danger: Color)`, `fun BrandPalette.toColorScheme(dark: Boolean): ColorScheme`, `val LocalBrandPalette: ProvidableCompositionLocal<BrandPalette>`. `Theme(dark)` provides `LocalBrandPalette` and uses `toColorScheme` on every SDK level, with no dynamic colour.

- [ ] **Step 1:** Write `BrandColorsTest` with these tests:
  - `lightAndDarkMatchSpec()`: assert every Global Constraints hex.
  - `textContrastMeetsAA()`: WCAG contrast ≥ 4.5 for ink on ground, ink on card, secondary on card, accent on accentChip, onAccent on accent, and each of success, warning and danger on its 13% tint over card.
- [ ] **Step 2:** Run `./gradlew :app:testDebugUnitTest --tests '*BrandColorsTest'`. Expected: FAIL (unresolved `BrandColors`).
- [ ] **Step 3:** Implement `BrandColors.kt`. Pick success, warning and danger tones that pass the contrast test. Make `Theme.kt` use `BrandColors` and drop the `dynamic*ColorScheme` branches. Set the XML `accent` to `#1F63F0` for day and `#4D9BFF` for night in all four colour files.
- [ ] **Step 4:** Run the same test. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(ui): brand colour palette for app screens`.

### Task 2: Cursor-under-lock launcher icon

**Files:**
- Modify: `res/drawable/ic_launcher_foreground.xml`, `res/drawable-v24/ic_launcher_background.xml`, `res/drawable/ic_launcher_monochrome.xml`, `res/mipmap-{m,h,xh,xxh,xxxh}dpi/ic_launcher{,_round}.png`, and `fastlane/metadata/android/en-US/images/icon.png` (512 px)
- Replace: `art/launcher_icon/*.svg` with `cursor_lock_{background,foreground,monochrome}.svg` and `render-pngs.sh` (headless Chromium, sizes 48/72/96/144/192 and 512)

- [ ] **Step 1:** Draw the vector drawables in the 108 dp adaptive canvas. The motif stays inside the 66 dp safe zone. The monochrome layer is the foreground as one solid path, with the dots and caret cut out.
- [ ] **Step 2:** Render the PNGs with `art/launcher_icon/render-pngs.sh`. Open the 48 px and 512 px images and check the silhouette at the circle and squircle crop (Review Focus 5).
- [ ] **Step 3:** Run `./gradlew :app:testDebugUnitTest --tests '*BrandingLocalizationTest' --tests '*SecurityManifestTest'`. Expected: PASS.
- [ ] **Step 4:** Commit: `feat(brand): cursor-under-lock launcher icon`.

### Task 3: Keyboard defaults use the soft themes in brand blue

**Files:**
- Modify: `latin/settings/Defaults.kt:48-50` (`PREF_THEME_COLORS = THEME_SOFT_LIGHT`, `PREF_THEME_COLORS_NIGHT = THEME_SOFT_DARK`, `PREF_THEME_KEY_BORDERS = true`, `PREF_THEME_STYLE = STYLE_ROUNDED`) and `keyboard/KeyboardTheme.kt` (soft-theme accent: `#1F63F0` light, `#4D9BFF` dark)
- Test: `app/src/test/java/helium314/keyboard/KeyboardDefaultsTest.kt`

- [ ] **Step 1:** Write `defaultsUseSoftThemes()`. It asserts the four `Defaults` values above, and that `KeyboardTheme.getThemeColors(THEME_SOFT_DARK, …)` has accent `#4D9BFF`.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Change `Defaults.kt` and the two soft-theme accents.
- [ ] **Step 4:** Run it plus the full `:app:testDebugUnitTest`. Expected: PASS. A stored theme preference is untouched, because `Defaults` only applies when the key is absent.
- [ ] **Step 5:** Commit: `feat(keyboard): soft themes as defaults for new installs`.

### Task 4: Grouped-list components and the restyled home screen

**Files:**
- Create: `secure/home/ui/GroupedList.kt`
- Modify: `secure/home/CipherBoardHomeActivity.kt:431-803`. `HomeScreen`, `HomeScreenState` and `ContactUiModel` become `internal` with `@VisibleForTesting`.
- Test: `app/src/test/java/helium314/keyboard/secure/home/ContactStatusToneTest.kt`

**Interfaces:**
- Consumes: `LocalBrandPalette` (Task 1).
- Produces:
  - `@Composable fun LargeTitleScaffold(title: String, actions: @Composable RowScope.() -> Unit = {}, content: LazyListScope.() -> Unit)`
  - `@Composable fun GroupCard(content: @Composable ColumnScope.() -> Unit)`
  - `@Composable fun SectionHeader(text: String)`
  - `@Composable fun ListRow(title: String, subtitle: String? = null, leading: @Composable (() -> Unit)? = null, trailing: @Composable (() -> Unit)? = null, onClick: (() -> Unit)? = null)`
  - `enum class PillTone { SUCCESS, WARNING, DANGER, NEUTRAL, ACCENT }`
  - `@Composable fun StatusPill(text: String, tone: PillTone)`
  - `@Composable fun PrimaryActionButton(text: String, onClick: () -> Unit, icon: ImageVector? = null)`
  - `internal fun ContactStatus.tone(): PillTone`

- [ ] **Step 1:** Write `ContactStatusToneTest`: VERIFIED→SUCCESS, UNVERIFIED→WARNING, PAIRING_REQUIRED→NEUTRAL, KEY_CHANGED→DANGER, SESSION_ERROR→DANGER.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Implement `GroupedList.kt` and `tone()`. Rebuild `HomeScreen` with them, following the sketch:
  - large title, with a lock action in the top-right (`lock_vault` content description);
  - identity card with the keystore chip and the fingerprint;
  - Contacts section: rows with an avatar initial, name, status line and pill;
  - full-width "Add contact" button;
  - Settings section: Security, Keyboard, Message format, Vault, Updates, Licenses.

  All existing callbacks and states (Loading, Locked, CreateIdentity, Ready, invalidated-reset dialog) are kept. Names use `maxLines = 1` with ellipsis (Review Focus 1, 2).
- [ ] **Step 4:** Run `ContactStatusToneTest` and `:app:testDebugUnitTest`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(ui): grouped-list home screen`.

### Task 5: Remaining CipherBoard Compose and View screens

**Files:**
- Modify (Compose, using the Task 4 components): `secure/home/ContactDetailsActivity.kt`, `SecurityInfoActivity.kt`, `LicenseInfoActivity.kt`, `MessagePresentationSettingsActivity.kt`, and `secure/update/UpdateInfoActivity.kt`
- Modify (View screens through the theme only): `res/values/platform-theme.xml` and `values-v31/platform-theme.xml`. Their `platformActivityTheme` gets `android:windowBackground` = brand ground, `android:colorAccent` = `@color/accent`, and `android:textColorPrimary` = ink, using `values-night` colour resources `brand_ground`, `brand_card` and `brand_ink`. This affects pairing, viewer, composer, unlock, vault settings and clipboard.

- [ ] **Step 1:** Convert each Compose screen to `LargeTitleScaffold` + `GroupCard` + `ListRow` without changing behaviour or strings.
- [ ] **Step 2:** Add the `brand_*` colour resources and the theme items.
- [ ] **Step 3:** Run `:app:testDebugUnitTest` and `:app:lintDebug`. Expected: PASS.
- [ ] **Step 4:** Commit: `feat(ui): brand look across CipherBoard screens`.

### Task 6: Screenshot harness (test-only) and generated app screenshots

**Files:**
- Modify: `app/build.gradle.kts` (Roborazzi plugin and `testImplementation` deps, `testOptions.unitTests.isIncludeAndroidResources = true`) and `app/gradle.lockfile` (regenerated)
- Create: `app/src/test/java/helium314/keyboard/secure/home/HomeScreenScreenshotTest.kt`, writing to `app/src/test/screenshots/`

- [ ] **Step 1:** Write `HomeScreenScreenshotTest` with `@GraphicsMode(NATIVE)`, `@Config(sdk = [35], qualifiers = "w411dp-h891dp-xxhdpi")` and these cases:
  - `ready_light_en`, `ready_dark_en`, `ready_light_ru`, `ready_dark_ru`: Ready state with the three invented contacts (VERIFIED, UNVERIFIED, PAIRING_REQUIRED), StrongBox and the spec fingerprint;
  - `locked_light_en`;
  - `create_identity_dark_en`;
  - `long_names_ru_fontscale2`: a 45-character name, 12 contacts and `fontScale = 2f` (Review Focus 1–3);
  - `danger_states_dark_en`: KEY_CHANGED and SESSION_ERROR (Review Focus 4).
- [ ] **Step 2:** Run `./gradlew :app:recordRoborazziDebug --tests '*HomeScreenScreenshotTest'`. Expected: 8 PNGs. Open `ready_dark_ru`, `long_names_ru_fontscale2` and `danger_states_dark_en`, and fix layout issues in Task 4/5 code before continuing.
- [ ] **Step 3:** Regenerate the lockfile and run `scripts/build-debug.sh`. Expected: `EXIT 0`.
- [ ] **Step 4:** Commit: `test(ui): roborazzi screenshots of the home screen`.

### Task 7: Marketing images, README and store metadata

**Files:**
- Create: `art/marketing/{banner.html, og.html, feature.html, render.sh, fonts/Onest.ttf, fonts/OFL.txt}` and `docs/images/{banner.png (1280×400), social-preview.png (1280×640), screenshots-strip.png}`
- Replace: `fastlane/metadata/android/en-US/images/{featureGraphic.png (1024×500), phoneScreenshots/1-6.png}`; create `ru-RU/images/` with the same set from the `_ru` screenshots
- Rewrite: `fastlane/metadata/android/{en-US,ru-RU}/{title.txt, short_description.txt (≤80 chars), full_description.txt}`
- Delete: the other 26 `fastlane/metadata/android/*/` locale folders (`en-US/changelogs` stays)
- Modify: `README.md`, everything above "How it works": banner image, tagline, the existing badges, the screenshot strip and the download button. The rest of the README is unchanged apart from the image paths.

- [ ] **Step 1:** Keyboard captures. On an emulator on the KVM machine, install the debug APK and set the soft themes. Capture light and dark keyboard screenshots over a neutral text field typing invented text. Check by eye that no notification, account or wallpaper from a real device is visible.
- [ ] **Step 2:** Write the HTML sources (reuse the sketch's social-preview layout, direction C) and `render.sh`. Render all PNGs.
- [ ] **Step 3:** Write the copy in English and Russian, using claims only from Global Constraints. Rewrite the README top and the fastlane texts.
- [ ] **Step 4:** Run a privacy grep over the whole branch history (`git log -p`) for personal names, device models, host names, local paths and e-mails. Expected: no hits except upstream attributions. Run `scripts/build-debug.sh`. Expected: `EXIT 0`.
- [ ] **Step 5:** Commit: `docs(brand): README, social preview and store listing`.

### Task 8: Review, PR, device check

- [ ] **Step 1:** Run `/code-review` on the branch diff against `main`. Fix confirmed findings.
- [ ] **Step 2:** Push `design/cursor-lock-identity` and open the PR with a screenshot strip and alt text. Watch CI. The flaky `SecureSurfaceInstrumentationTest.clipboardFallback…` may be rerun once.
- [ ] **Step 3:** After merge approval, build the signed release (bumped version) and update a test device in place (same key, data kept). Check the icon on the home screen and the app screens (no screenshots of the protected app). Report to the owner, asking them to upload `docs/images/social-preview.png` in Settings → Social preview.
