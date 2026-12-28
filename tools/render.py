#!/usr/bin/env python3
"""Turns a frame dump of the user interface into text and pictures.

Usage: tools/render.py DUMP OUTDIR

DUMP is what tests/host/test_ui_scenes writes with UI_DUMP=file: scenes of
one or more frames of the 44x11 display. Written to OUTDIR:

  screens.txt   one frame of every scene as text (always)
  logo.png      the key of the boot animation
  words.png     the name that follows it
  boot.gif      the whole boot animation
  confirm.gif   a confirmation with its answer
  screens.png   one frame of every scene, with captions

The pictures need Pillow (python3 -m pip install pillow) and are skipped
without it.
"""
import os
import sys

COLS, ROWS = 44, 11
PITCH = 10          # pixels per LED
MARGIN = 12
OFF = (38, 14, 14)
ON = {0: (150, 34, 26), 1: (255, 64, 40), 2: (255, 96, 60), 3: (255, 128, 90)}
BACK = (10, 8, 8)

# Scenes shown in screens.txt and screens.png: name, caption, which frame
# (a number, or "mid" / "last").
SHEET = [
    ("logo", "boot animation: the key", 0),
    ("words", "boot animation: the name", "last"),
    ("idle", "idle screen (dim, the key wanders slowly)", 0),
    ("confirm", "ui_confirm(): scrolling question, mark of the YES key, time left", 30),
    ("confirm_short", "ui_confirm() with a short question", 20),
    ("accepted", "answer: accepted", 0),
    ("declined", "answer: declined", 0),
    ("timed_out", "answer: timed out or cancelled", 0),
    ("busy", "ui_busy(): working", 20),
    ("text_short", "ui_show() with a short text", 0),
    ("code6", "ui_show_code(), 6 digits, 21 of 30 s left", 0),
    ("code7", "ui_show_code(), 7 digits", 0),
    ("code8", "ui_show_code(), 8 digits", 0),
    ("menu_info", "menu: INFO", 0),
    ("menu_flash", "menu: FLASH", 0),
    ("menu_reset", "menu: RESET", 0),
    ("menu_off", "menu: OFF", 0),
    ("menu_exit", "menu: EXIT", 0),
    ("info", "INFO: version and board flags", 40),
    ("reset", "RESET, second step: hold KEY1 for 3 s", 150),
]
ANIMATIONS = [("boot", "boot.gif"), ("confirm", "confirm.gif")]


def read_dump(path):
    """Returns {scene: (frame_ms, [(brightness, [row strings])])}."""
    scenes = {}
    frames = None
    with open(path) as f:
        lines = [line.rstrip("\n") for line in f]
    i = 0
    while i < len(lines):
        words = lines[i].split()
        if words[0] == "scene":
            frames = []
            scenes[words[1]] = (int(words[2]), frames)
            i += 1
        elif words[0] == "frame":
            frames.append((int(words[1]), lines[i + 1:i + 1 + ROWS]))
            i += 1 + ROWS
        else:
            sys.exit("%s:%d: unexpected line" % (path, i + 1))
    return scenes


def pick(frames, which):
    if which == "last":
        return frames[-1]
    if which == "mid":
        return frames[len(frames) // 2]
    return frames[min(which, len(frames) - 1)]


def write_text(scenes, path):
    with open(path, "w") as f:
        for name, caption, which in SHEET:
            if not scenes.get(name, (0, []))[1]:
                continue
            f.write("%s\n\n" % caption)
            for row in pick(scenes[name][1], which)[1]:
                f.write("    %s\n" % row)
            f.write("\n")


def draw_frame(draw, frame, x0, y0):
    brightness, rows = frame
    r = PITCH // 2 - 1
    for y, row in enumerate(rows):
        for x, c in enumerate(row):
            cx = x0 + x * PITCH + PITCH // 2
            cy = y0 + y * PITCH + PITCH // 2
            colour = ON[brightness] if c == "#" else OFF
            draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=colour)


def frame_image(Image, ImageDraw, frame):
    size = (COLS * PITCH + 2 * MARGIN, ROWS * PITCH + 2 * MARGIN)
    im = Image.new("RGB", size, BACK)
    draw_frame(ImageDraw.Draw(im), frame, MARGIN, MARGIN)
    return im


def write_gif(Image, ImageDraw, scene, path):
    frame_ms, frames = scene
    # Merge runs of equal frames, which keeps the file small
    merged = []
    for frame in frames:
        if merged and merged[-1][0] == frame:
            merged[-1][1] += frame_ms
        else:
            merged.append([frame, frame_ms])
    images = [frame_image(Image, ImageDraw, f).quantize(16) for f, _ in merged]
    images[0].save(path, save_all=True, append_images=images[1:],
                   duration=[d for _, d in merged], loop=0)


def write_sheet(Image, ImageDraw, scenes, path):
    items = [(c, pick(scenes[n][1], w)) for n, c, w in SHEET
             if scenes.get(n, (0, []))[1]]
    cell_w = COLS * PITCH + 2 * MARGIN
    cell_h = ROWS * PITCH + 2 * MARGIN + 18
    per_row = 2
    n_rows = (len(items) + per_row - 1) // per_row
    im = Image.new("RGB", (cell_w * per_row, cell_h * n_rows), BACK)
    draw = ImageDraw.Draw(im)
    for i, (caption, frame) in enumerate(items):
        x0 = (i % per_row) * cell_w
        y0 = (i // per_row) * cell_h
        draw.text((x0 + MARGIN, y0 + 6), caption, fill=(200, 200, 200))
        draw_frame(draw, frame, x0 + MARGIN, y0 + MARGIN + 14)
    im.save(path)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    scenes = read_dump(sys.argv[1])
    out = sys.argv[2]

    write_text(scenes, os.path.join(out, "screens.txt"))
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        print("Pillow not found: only screens.txt written")
        return
    frame_image(Image, ImageDraw, scenes["logo"][1][0]).save(
        os.path.join(out, "logo.png"))
    frame_image(Image, ImageDraw, scenes["words"][1][-1]).save(
        os.path.join(out, "words.png"))
    for name, filename in ANIMATIONS:
        write_gif(Image, ImageDraw, scenes[name], os.path.join(out, filename))
    write_sheet(Image, ImageDraw, scenes, os.path.join(out, "screens.png"))


if __name__ == "__main__":
    main()
