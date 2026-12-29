#!/bin/sh
# Renders the pictures of the README, section "Using it": runs the real UI
# code on the host (tests/host/test_ui_scenes.c) through every step shown
# there and writes stills and animations of its frames to assets/usage/.
# See tools/usage.py for the list. Needs python3 with Pillow.
#
# Usage: tools/usage-shots.sh [outdir]
set -e
cd "$(dirname "$0")/.."
out=${1:-assets/usage}
build=${BUILD_DIR:-build}

make -s "$build/host/test_ui_scenes"
UI_DUMP="$build/ui-frames.txt" "$build/host/test_ui_scenes"
python3 tools/usage.py "$build/ui-frames.txt" "$out"
echo "written to $out/"
