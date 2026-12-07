#!/usr/bin/env bash
# Renders the legacy launcher PNGs and the 512 px store icon from the
# cursor_lock_*.svg sources with headless Chromium.
#   CHROME=/path/to/chrome art/launcher_icon/render-pngs.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
chrome=${CHROME:-$(command -v chromium || command -v chromium-browser || command -v google-chrome || true)}
[ -x "$chrome" ] || { echo "set CHROME to a Chromium/Chrome binary" >&2; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

# $1 = square|round, $2 = size px, $3 = output png
render() {
  local shape=$1 size=$2 out=$3 radius
  if [ "$shape" = round ]; then radius=50%; else radius=13.3%; fi
  cat > "$tmp/icon.html" <<HTML
<!doctype html><html><head><style>
html,body{margin:0;background:transparent}
.c{position:relative;width:${size}px;height:${size}px;overflow:hidden}
.m{position:absolute;inset:3.7%;border-radius:$radius;overflow:hidden}
.m img{position:absolute;width:100%;height:100%;left:0;top:0}
.m img.fg{transform:scale(1.067)}
</style></head><body><div class="c"><div class="m">
<img src="file://$here/cursor_lock_background.svg"><img class="fg" src="file://$here/cursor_lock_foreground.svg">
</div></div></body></html>
HTML
  "$chrome" --headless --no-sandbox --disable-gpu --hide-scrollbars --allow-file-access-from-files \
    --default-background-color=00000000 --force-device-scale-factor=1 \
    --window-size="$size,$size" --screenshot="$out" "file://$tmp/icon.html" >/dev/null 2>&1
  echo "$out"
}

res="$root/app/src/main/res"
for pair in mdpi:48 hdpi:72 xhdpi:96 xxhdpi:144 xxxhdpi:192; do
  d=${pair%%:*}; s=${pair#*:}
  render square "$s" "$res/mipmap-$d/ic_launcher.png"
  render round "$s" "$res/mipmap-$d/ic_launcher_round.png"
done
render square 512 "$root/fastlane/metadata/android/en-US/images/icon.png"
