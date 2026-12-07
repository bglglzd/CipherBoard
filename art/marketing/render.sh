#!/usr/bin/env bash
# Renders the README banner, social preview, store feature graphics and the screenshot
# strip from card.html / strip.html with headless Chromium.
#   CHROME=/path/to/chrome art/marketing/render.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
chrome=${CHROME:-$(command -v chromium || command -v chromium-browser || command -v google-chrome || true)}
[ -x "$chrome" ] || { echo "set CHROME to a Chromium/Chrome binary" >&2; exit 1; }

shot() { # $1 = page with query, $2 = WxH, $3 = output
  "$chrome" --headless --no-sandbox --disable-gpu --hide-scrollbars --allow-file-access-from-files \
    --force-device-scale-factor=1 --virtual-time-budget=3000 --default-background-color=00000000 \
    --window-size="$2" --screenshot="$3" "file://$here/$1" >/dev/null 2>&1
  echo "$3"
}

meta="$root/fastlane/metadata/android"
shot 'card.html?kind=banner&lang=en' 1280,400 "$root/docs/images/banner.png"
shot 'card.html?kind=og&lang=en' 1280,640 "$root/docs/images/social-preview.png"
shot 'card.html?kind=feature&lang=en' 1024,500 "$meta/en-US/images/featureGraphic.png"
shot 'card.html?kind=feature&lang=ru' 1024,500 "$meta/ru-RU/images/featureGraphic.png"
if [ -f "$here/strip.html" ]; then
  shot 'strip.html' 1600,880 "$root/docs/images/screenshots-strip.png"
fi
