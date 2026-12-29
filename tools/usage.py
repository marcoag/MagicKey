#!/usr/bin/env python3
"""Turns a frame dump of the user interface into the pictures of the
README, section "Using it".

Usage: tools/usage.py DUMP OUTDIR

DUMP is what tests/host/test_ui_scenes writes with UI_DUMP=file (see
tools/render.py for the format). Every picture is one scene of the dump,
or a part of one: a still (PNG) or an animation that loops (GIF), all
drawn alike, 6 pixels per LED, with a palette of four colours so that the
files stay small. Needs Pillow (python3 -m pip install pillow).

tools/usage-shots.sh runs the scenes and then this.
"""
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from render import COLS, ROWS, read_dump  # noqa: E402

PITCH = 6           # pixels per LED
DOT = 4             # of which lit
MARGIN = 8
# Palette: background, LED off, LED on at brightness 0 (idle), LED on
PALETTE = [(10, 8, 8), (44, 16, 16), (176, 40, 30), (255, 72, 44)]

# Stills: file, scene, frame.
STILLS = [
    ("idle.png", "idle", 0),
    ("answer-yes.png", "accepted", 0),
    ("answer-no.png", "declined", 0),
    ("answer-timeout.png", "timed_out", 0),
    ("otp-typing.png", "use_otp_typing", 0),
    ("otp-empty.png", "use_otp_empty", 0),
    ("otp-no-usb.png", "use_otp_nousb", 0),
    ("oath-label.png", "use_oath_label", 0),
    ("menu-info.png", "menu_info", 0),
    ("menu-flash.png", "menu_flash", 0),
    ("menu-reset.png", "menu_reset", 0),
    ("menu-off.png", "menu_off", 0),
    ("rng-err.png", "use_rng_err", 0),
]

# Animations: file, scene, first and last time in ms (None: to the end),
# ms per picture (a multiple of the 40 ms of the dump), and how long the
# last picture stays before the loop starts again.
ANIMATIONS = [
    ("boot.gif", "boot", 0, None, 80, 1500),
    ("menu-open.gif", "use_menu", 0, None, 80, 600),
    ("fido2-register.gif", "use_fido2_register", 0, None, 80, 600),
    ("fido2-login.gif", "use_fido2_login", 0, None, 80, 600),
    ("ssh-register.gif", "use_ssh_register", 0, None, 80, 600),
    ("ssh-login.gif", "use_ssh_login", 0, None, 80, 600),
    ("u2f-register.gif", "use_u2f_register", 0, None, 80, 600),
    ("u2f-login.gif", "use_u2f_login", 0, None, 80, 600),
    ("otp-program.gif", "use_otp_program", 0, None, 80, 600),
    ("oath-code.gif", "use_oath_code", 0, None, 40, 0),
    ("oath-set-clock.gif", "use_oath_setclock", 0, None, 80, 600),
    ("openpgp-sign.gif", "use_openpgp_sign", 0, None, 80, 600),
    ("openpgp-decrypt.gif", "use_openpgp_decrypt", 0, None, 80, 600),
    ("openpgp-auth.gif", "use_openpgp_auth", 0, None, 80, 600),
    ("openpgp-keygen.gif", "use_openpgp_keygen", 0, None, 80, 0),
    ("piv-sign.gif", "use_piv_sign", 0, None, 80, 600),
    ("piv-keygen.gif", "use_piv_keygen", 0, None, 80, 0),
    ("menu-flash-mode.gif", "use_flash", 0, None, 80, 1500),
    ("menu-wipe.gif", "use_reset", 0, None, 80, 1500),
    ("menu-bye.gif", "use_off", 0, None, 80, 1500),
]
# Scenes that are not played in real time: ms per frame of the dump.
FRAME_MS = {"use_oath_code": 1000}


def frame_image(Image, frame):
    brightness, rows = frame
    on = 3 if brightness else 2
    size = (COLS * PITCH + 2 * MARGIN, ROWS * PITCH + 2 * MARGIN)
    im = Image.new("P", size, 0)
    im.putpalette([v for colour in PALETTE for v in colour])
    px = im.load()
    for y, row in enumerate(rows):
        for x, c in enumerate(row):
            x0 = MARGIN + x * PITCH + (PITCH - DOT) // 2
            y0 = MARGIN + y * PITCH + (PITCH - DOT) // 2
            colour = on if c == "#" else 1
            for dy in range(DOT):
                for dx in range(DOT):
                    # Round the corners off
                    if dx in (0, DOT - 1) and dy in (0, DOT - 1):
                        continue
                    px[x0 + dx, y0 + dy] = colour
    return im


def write_gif(Image, scene, name, path, first, last, step, hold):
    frame_ms = FRAME_MS.get(name, scene[0])
    every = max(1, step // scene[0])
    frames = scene[1][first // scene[0]:
                      None if last is None else last // scene[0] + 1:every]
    # Merge runs of equal frames, which keeps the file small
    merged = []
    for frame in frames:
        if merged and merged[-1][0] == frame:
            merged[-1][1] += frame_ms * every
        else:
            merged.append([frame, frame_ms * every])
    merged[-1][1] += hold
    images = [frame_image(Image, f) for f, _ in merged]
    images[0].save(path, save_all=True, append_images=images[1:],
                   duration=[d for _, d in merged], loop=0, optimize=False,
                   disposal=1)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    try:
        from PIL import Image
    except ImportError:
        sys.exit("Pillow not found (python3 -m pip install pillow)")
    scenes = read_dump(sys.argv[1])
    out = sys.argv[2]
    os.makedirs(out, exist_ok=True)

    for filename, name, which in STILLS:
        frame_image(Image, scenes[name][1][which]).save(
            os.path.join(out, filename), optimize=True)
    for filename, name, first, last, step, hold in ANIMATIONS:
        write_gif(Image, scenes[name], name, os.path.join(out, filename),
                  first, last, step, hold)
    for filename in sorted(os.listdir(out)):
        print("%7d  %s" % (os.path.getsize(os.path.join(out, filename)),
                           filename))


if __name__ == "__main__":
    main()
