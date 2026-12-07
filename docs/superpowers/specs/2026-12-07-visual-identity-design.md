# CipherBoard visual identity: "Cursor under lock"

Status: draft for owner approval (2026-12-07).

## Intent and why

CipherBoard is a public, open-source, semi-anonymous project. Today it looks
borrowed: the store and repository images are HeliBoard's, the README has no
screenshots, a shared link shows GitHub's grey placeholder, and the app screens
take their colours from the wallpaper. The owner wants it to look great
everywhere it is seen, for everyone, with an iPhone-like calm feel. The owner
chose the "Cursor under lock" direction from three sketched options.

Success: a stranger who opens the repository, a shared link, or the installed
app sees one recognisable, polished identity, and nothing in any image or text
identifies the owner, their devices or their machines.

## Goals

1. **Icon.** A padlock whose body is a text field: three hidden characters and
   a caret. Deep night-blue field, light-blue shackle, white body. It ships as
   an adaptive icon with foreground, background and monochrome (themed icon)
   layers, with source SVGs in `art/launcher_icon/` replacing the HeliBoard
   sources. It must read at 32 px, and its silhouette must survive the
   circle, squircle and rounded-square masks.
2. **Palette and in-app look.** Fixed brand colour schemes, light and dark,
   replace wallpaper-derived (dynamic) colours on CipherBoard's own screens:
   home, contact details, pairing, vault/security/update/license info,
   message-format settings, the secure composer and decrypt windows. The
   layout follows the sketch: large title, grouped rounded cards on a tinted
   ground, status pills for contact state, and one full-width primary action.
   The palette comes from the sketch's C values: light ground `#F1F3F9`,
   cards white, ink `#0A1430`, accent `#1F63F0`; dark ground `#061024`, cards
   `#0F1D3A`, ink `#EAF0FF`, accent `#4D9BFF`.
3. **Keyboard.** The new "Soft light / Soft dark" keyboard themes (from the
   dictation PR) become the defaults for new installs. Their accent is tuned
   to the brand blue. Existing users' chosen themes are untouched.
4. **GitHub.** A redesigned README top: a hero banner (icon, name, tagline,
   three facts), then a light/dark screenshot strip of the home screen and the
   keyboard. The technical content stays and is tidied below. A 1280×640
   social-preview image is committed to the repository.
5. **Store / F-Droid metadata.** `fastlane/metadata/android/en-US` and
   `ru-RU` get CipherBoard title, short and full descriptions, icon, a
   1024×500 feature graphic and new phone screenshots. The other 26 locale
   folders hold HeliBoard text that misdescribes the app. They are removed, so
   stores fall back to English.

## Non-goals

- No change to cryptography, pairing, storage or permissions.
- No new runtime dependency in the APK, and no bundled font. The app uses
  the system font. The Onest typeface (OFL) is used only in the static
  images: banner, social preview and feature graphic.
- HeliBoard's keyboard settings screens are not redesigned structurally. They
  inherit the new colour scheme through the shared Compose theme.
- No GitHub Pages site.

## Anti-goals (failure even if it looks good)

- Any real name, contact, phone model, host name, path, account or e-mail in
  an image, screenshot, metadata or commit. All screenshot data is invented
  (contacts "Anya", "Mark", "Sam"; a made-up fingerprint).
- A debug or "demo data" path inside the shipped APK just to make
  screenshots.
- Breaking the release gates: `verify-apk.sh`, security source scan, lint,
  the instrumentation suite and the merged-manifest policy must stay green.
- Losing an existing user setting or feature. The dynamic-colour keyboard
  theme stays selectable.

## Constraints

- The app screens are `FLAG_SECURE`, so device screenshots are impossible by
  design. Screenshots are therefore rendered from the real composables with
  invented state in a test-only harness (see Approaches).
- Text must keep its WCAG AA contrast in both schemes. Status colours must not
  rely on hue alone, since each pill also carries a word.
- Russian and English UI strings already exist and are not rewritten beyond
  what the layout needs.
- The release-signing and public-pin rules in `RELEASE.md` are unaffected.

## Approaches considered

How the screenshots are produced decides most of the build.

1. **Test-only Compose screenshots (chosen).** Render `HomeScreen` and the
   other screens with invented `HomeScreenState` in a JVM screenshot test
   (Robolectric + Roborazzi, test scope only). Output is deterministic and
   needs no device, nothing extra ships in the APK, and the same images
   double as visual-regression goldens. Trade-off: two test dependencies and
   pixel output from Robolectric's renderer, which is close to but not
   identical with a device. The keyboard itself is captured from an emulator
   on a non-personal machine, where it is not `FLAG_SECURE`.
2. **Two emulators pairing for real.** Most authentic, but QR pairing
   between emulators needs a virtual camera scene. It is slow and brittle,
   and real identities would appear in images.
3. **A debug-build demo mode with seeded fake contacts.** Easy to capture,
   but it puts a data-seeding path next to security-critical storage. That
   is an anti-goal.

## Decided by the owner

- The direction: "Cursor under lock" (sketch 3), iPhone-like and calm, blue,
  light and dark.
- Audience: everyone. The project is public and semi-anonymous.
- The scope is "everywhere": icon, app, GitHub, store images.

## Builder's calls (made here, open to correction)

- The brand palette replaces dynamic colour on CipherBoard screens.
- The 26 HeliBoard-only fastlane locales are removed.
- Onest is used only in static marketing images.
- Roborazzi is used for app screenshots.
- The social-preview image cannot be set through the GitHub API, so the owner
  uploads it once in repository Settings → Social preview. The file is
  committed at `docs/images/social-preview.png`.

## Resolved during review

- **Copy and claims:** the banner, store and README copy reuse only claims
  the current README already makes and the release gates check: offline, no
  network permission, in-person QR pairing, open source (GPL-3.0). No new
  security claims are added. The banner and store text carry no version
  number, fingerprint or pin. The README keeps its existing verification
  section, which points to `SIGNING_CERTIFICATE_SHA256`.
- **Theme scope:** `latin/utils/Theme.kt` switches from dynamic colour to the
  brand schemes. Light or dark follows the system. That changes every Compose
  screen that uses it: CipherBoard's screens and HeliBoard's settings screens.
  The keyboard's own colour themes, including "Dynamic colours", are a
  separate system and are unaffected. The secure composer and decrypt windows
  (`secure/SecureComposerActivity.kt`, `secure/decrypt/`) are in scope.
- **Fastlane removal:** only HeliBoard's upstream `tools/release.py` reads
  fastlane, and only `en-US/changelogs`, which stays. No CI or release gate
  reads the other locales.
- **Roborazzi:** dependency locking is strict and covers test classpaths, so
  adding it regenerates `app/gradle.lockfile` as an intentional dependency
  update (`RELEASE.md` step 3). Goldens live under `app/src/test/screenshots/`
  and are produced by a record task. CI compares them only if that proves
  stable. Otherwise they are generated images, not a gate.
- **Keyboard capture:** taken from an Android emulator on a separate machine
  with KVM, never from a personal phone.
- **Onest:** from `google/fonts` (OFL-1.1). The font and its OFL licence are
  committed with the image sources under `art/marketing/` so the images can be
  regenerated.

## Order of work

1. Icon and palette (adaptive icon, theme schemes, keyboard default themes).
2. Screen restyle (home first, then the other CipherBoard screens).
3. Screenshot harness and generated images.
4. README, social preview and fastlane metadata.
5. Full `build-debug.sh` and instrumentation run, `/code-review`, then a PR.
   Device check of icon and screens on the owner's phone happens only after
   a signed release build.
