#!/bin/sh
#
# Render the social card, doc/social-card.svg, to a PNG of 1200x630.
#
# Usage: doc/mkcard.sh
#
# Needs rsvg-convert, from librsvg, and the Lato font.  With pngquant
# the result is a third of the size.
#

dir=$(dirname "$0")
svg=$dir/social-card.svg
png=$dir/social-card.png

rsvg-convert -w 1200 -h 630 "$svg" -o "$png" || exit 1

if command -v pngquant >/dev/null; then
	pngquant --force --skip-if-larger --strip --quality 80-98 --output "$png" "$png"
fi

ls -l "$png"
