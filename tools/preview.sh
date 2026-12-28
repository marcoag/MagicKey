#!/bin/sh
# Renders the screens of the user interface without a badge: runs the real
# UI code on the host (tests/host/test_ui_scenes.c) and writes text and
# pictures of its frames to assets/. See tools/render.py for the files.
#
# Usage: tools/preview.sh [outdir]
set -e
cd "$(dirname "$0")/.."
out=${1:-assets}
build=${BUILD_DIR:-build}

make -s "$build/host/test_ui_scenes"
UI_DUMP="$build/ui-frames.txt" "$build/host/test_ui_scenes"
python3 tools/render.py "$build/ui-frames.txt" "$out"
echo "written to $out/"
