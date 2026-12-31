#!/bin/sh
# Copies the published lessons from a gjmeson checkout into the app, for first use without internet.
#   tools/bundle_content.sh ../gjmeson
set -e
assets="$(dirname "$0")/../app/src/main/assets"
test -f "$1/published/manifest.txt"
rm -rf "$assets"
cp -R "$1/published" "$assets"
