#!/usr/bin/env bash
set -euo pipefail

ROOT="${ROOT:-$(pwd)}"
OWL_SVG="$ROOT/gui/static/img/vigilon-owl.svg"
OUT="${OUT:-$ROOT/agents/endpoint_agent/notify_assets}"
FONT_BOLD="${FONT_BOLD:-DejaVu-Sans-Bold}"
FONT_MONO="${FONT_MONO:-DejaVu-Sans-Mono}"

# Vigilon brand colours (same as the Rampart app's CSS tokens)
BG="#0D0B18"; SURFACE2="#1E1A36"; TEXT="#ECE9F8"; MUTED="#9C96BD"
ACCENT="#A99BFF"; OK="#3FD08E"; WARN="#F3B540"; CRIT="#F0596A"

if [[ ! -f "$OWL_SVG" ]]; then
    echo "Can't find $OWL_SVG. Run this from the project root." >&2
    exit 1
fi
mkdir -p "$OUT"

cp "$OWL_SVG" "$OUT/vigilon-owl.svg"

magick -background none -density 300 "$OWL_SVG" -resize 240x240 \
    -gravity center -extent 256x256 "$OUT/vigilon-owl.png"

hero() {
    local name="$1" colour="$2" kicker="$3" headline="$4"
    magick -size 728x364 radial-gradient:"$SURFACE2"-"$BG" \
        \( "$OUT/vigilon-owl.png" -resize 230x230 \) -gravity west -geometry +40+0 -composite \
        -gravity northwest \
        -font "$FONT_MONO" -pointsize 19 -fill "$MUTED" -annotate +300+112 "$kicker" \
        -font "$FONT_BOLD" -pointsize 42 -fill "$colour" -annotate +298+144 "$headline" \
        -font "$FONT_BOLD" -pointsize 22 -fill "$TEXT" -annotate +300+214 "V I G I L O N" \
        -fill "$colour" -draw "rectangle 0,354 728,364" \
        "$OUT/hero-$name.png"
}
hero threat  "$CRIT"   "ENDPOINT SENSOR"     "Threat detected"
hero observe "$ACCENT" "OBSERVE-ONLY MODE"   "File flagged"
hero file    "$WARN"   "AUTO-RESPONSE"       "File contained"
hero admin   "$ACCENT" "FROM YOUR DASHBOARD" "Action taken"
hero rampart "$OK"     "RAMPART WAF"         "Web attack alert"
hero update  "$OK"     "ENDPOINT SENSOR"     "Sensor updated"

ls -l "$OUT"