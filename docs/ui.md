# User interface

What the badge shows and how its two buttons are used. This file adds to
section 6 "User interface" of [ARCHITECTURE.md](ARCHITECTURE.md): the
functions of `core/ui.h` behave as described there, and what is new or
more precise is listed under [Additions to the contract](#additions-to-the-contract).

The display has 11 rows of 44 LEDs in one colour. KEY1 means yes, KEY2
means no.

## Boot animation

![key](../assets/logo.png)

```
..............############################..
.............#............................#.
#############.........###..................#
#...........#........#...#.........###.....#
#..#####....#.......#.###.#.......#...#....#
#...........#.......#.###.#.......#...#....#
#..#####....#.......#.###.#.......#...#....#
#...........#........#...#.........###.....#
#############.........###..................#
.............#............................#.
..............############################..
```

A drawing of a USB security key seen from above, as long as the display:
the plug with its two contact openings on the left, the body with the
round touch button in the middle, and the hole for a key ring on the
right. There is no text and no mark on it.

![name](../assets/words.png)

```
............................................
....#...#...........#.....#..#..............
....##.##.................#..#..............
....#.#.#..##...###.#..##.#.#...##..#..#....
....#.#.#....#.#..#.#.#...##...#..#.#..#....
....#...#..###.#..#.#.#...#.#..####.#..#....
....#...#.#..#.#..#.#.#...#..#.#....#..#....
....#...#..###..###.#..##.#..#..###..###....
..................#....................#....
................##...................##.....
............................................
```

The name, MagicKey, in a condensed face of its own: capitals of seven
rows, small letters of five, and two more rows for the tails of g and y.
It is 36 columns wide and stands centred.

| Phase | Time | |
|-------|------|-|
| Key in | 0.88 s | the key slides in from the right edge, plug first, two columns per frame, until it is fully shown |
| Rest | 0.16 s | |
| Blink | 0.64 s | its touch button lights up twice |
| Key | 0.24 s | the key stays |
| Change | 0.88 s | the key moves on and out to the left, the name follows it in from the right, four columns behind, and stops in the centre |
| Name | 1.00 s | the name stays |

Then the idle screen comes up. The whole takes 3.8 s at 40 ms per frame
([boot.gif](../assets/boot.gif)).

The animation does not hold anything up: it is a screen like any other,
played by `ui_tick()` from the main loop, so the USB device enumerates and
answers while it runs. A request that needs the display simply replaces it.

## Screens

![screens](../assets/screens.png)

The same as text is in [assets/screens.txt](../assets/screens.txt).

| Screen | What it shows |
|--------|---------------|
| Idle | The same key, small (9x5), at the lowest brightness that wanders slowly over the whole display (one column every 2 s, one row every 7 s), so that few LEDs are lit and none all the time. |
| Question (`ui_confirm()`) | The text on rows 1 to 7: centred if it has up to 6 characters, otherwise it rests for 0.6 s and then scrolls. A tick blinks at the edge on the side of KEY1. The bottom row is the time left, a bar that shrinks to the left. ([confirm.gif](../assets/confirm.gif)) |
| Answer | For 0.7 s after a question: a tick (accepted), a cross (declined) or an hourglass (timed out or cancelled by the host). |
| Text (`ui_show()`) | Up to 7 characters centred, longer texts scroll as above. |
| Code (`ui_show_code()`) | 1 to 7 digits in the 5x7 font, 8 digits in a narrower one; 6 and 8 digits in two groups. The bottom row is the validity left. |
| Working (`ui_busy()`) | A mark of 5 LEDs that runs back and forth along the bottom row of whatever is shown. |
| Long press | A text and a bar of two rows that fills while the button is held. Used by the menu. |

The side on which the tick of KEY1 blinks is `UI_YES_ON_LEFT` in
`src/board/ui.c` (0: right edge). It should be the side where KEY1 sits on
the badge; this has not been checked on hardware.

## Buttons

| Where | Button | Does |
|-------|--------|------|
| Question | KEY1 | yes |
| | KEY2 | no |
| Idle screen | KEY1 held 0.5 s | `otp_button_event(1)`: types the code of OTP slot 1 |
| | KEY2 held 0.5 s | `otp_button_event(2)`: types the code of OTP slot 2 |
| | KEY2 pressed shortly | `app_show_next()`: the next OATH code flagged "show on badge" |
| | KEY1 and KEY2 held together 1 s | opens the menu |
| A code of the OATH feature | KEY2 pressed shortly | the next one |
| Menu | KEY2 | next item |
| | KEY1 | select |
| | KEY2 held 0.5 s, or 15 s without a button | close |

To open the menu the second button has to follow the first within less
than half a second, otherwise the first one counts as a long press on its
own. While both are down nothing else is triggered, also not when they are
released before the second is over.

The buttons are debounced as in the Badge Magic firmware (50 scans per
second through a filter): a press is seen after about 120 ms, and a tap
shorter than that is not seen at all. If that proves too slow on the badge,
`BTN_SCAN_MS` in `src/board/button.h` is the place (10 halves both).

## Menu

| Item | Does |
|------|------|
| INFO | Scrolls the firmware version and the board flags of the build, for example `MAGIC KEY v0.1-3-gabc1234 REV2 KEYS4 PB6 K1LOW SWAP` (cut after 63 characters). Any button goes back. |
| FLASH | Asks "FLASH MODE?", then "HOLD K2" (or "HOLD K1" in a build with `SWAP_KEYS`): the button on the boot pin of the chip, PB22, has to be held for half a second, and while it is down the firmware jumps to address 0, as `reset_jump()` of the Badge Magic firmware does. The boot loader of the chip then waits for new firmware over USB. The pin is read directly, not through `SWAP_KEYS`. |
| RESET | Factory reset. Asks "WIPE ALL KEYS?", then "HOLD K1": KEY1 has to be released, pressed again and held for 3 s without a break; KEY2 gives up. Then `store_wipe()` is called once, "WIPED" is shown and the firmware restarts, so that no feature keeps a key in RAM. |
| OFF | Shows "BYE", waits until the buttons are released and powers off. The button on PA1 (KEY1, or KEY2 with `SWAP_KEYS`) or a charger wakes the badge up through a reset. |
| EXIT | Closes the menu. |

The questions of the menu time out after 10 s. While the menu shows its
list the main loop keeps running and requests from the host are served; a
request that uses the display closes the menu. While the menu asks one of
its questions the main loop waits, as with any `ui_confirm()`.

Features do not add items to the menu. There is no hook for it: one weak
table could be defined by one feature only, and a table collected by the
linker needs a section in the linker script and in the host build. If a
feature needs an item, it is added in `src/board/menu.c`.

## Additions to the contract

### For the features: `src/core/ui_ext.h`

```c
void ui_show_code(const char *digits, uint8_t seconds_left, uint8_t period);
bool ui_code_shown(void);
void ui_busy(void);
```

- `ui_show_code()`: shows a code of 1 to 8 digits large, with a bar for
  `seconds_left` out of `period` on the bottom row (no bar when `period` is
  0). Returns at once, the text is copied. It stays until the next
  `ui_show()`, `ui_show_code()`, `ui_confirm()` or `ui_idle()`; calling it
  again with the same digits only moves the bar, so OATH calls it once a
  second. Anything that is not 1 to 8 digits is shown as `ui_show()` would.
- `ui_code_shown()`: true while the code screen is the one on display,
  that is from a `ui_show_code()` with 1 to 8 digits until the next
  `ui_show()`, `ui_confirm()`, `ui_idle()`, the menu or the boot
  animation. A feature that redraws its code once a second, or ends it
  with `ui_idle()`, asks this first and leaves the display alone when the
  answer is no: someone else has it. It does not say whose code is shown.
- `ui_busy()`: says that the badge is working. To be called again and again
  during a long computation; every call is cheap and redraws at most every
  20 ms. The mark disappears 0.3 s after the calls have stopped and the
  main loop runs again. Does nothing while `ui_confirm()` waits, so it can
  be called from keep-alive code without a check.
  `ctaphid_keepalive_processing()`, `ccid_keepalive()` and `ccid_extend()`
  call it, so every feature that keeps the host informed also keeps the
  user informed.

These three are in a header of their own because `core/ui.h` belongs to
the core.

Host mocks (`tests/host/mock_ui_ext.c`, handles in
`tests/host/mock_ui_ext.h`): `ui_show_code()` shows the digits like
`ui_show()`, so `mock_ui_text()` returns them; `mock_ui_code_count()`,
`mock_ui_code_seconds_left()`, `mock_ui_code_period()` and
`mock_ui_busy_count()` tell the rest. `ui_code_shown()` is true after a
`ui_show_code()` with 1 to 8 digits until the mock of `ui_show()`,
`ui_idle()` or `ui_confirm()` is called. `mock_reset()` resets them.

### More precise than section 6

- After `ui_confirm()` the idle screen is shown, and `ui_is_idle()` is
  true, but it starts with the answer (tick, cross or hourglass) for 0.7 s.
  `ui_idle()` on the idle screen changes nothing, so a feature that calls
  it when it is done does not remove the answer.
- While `ui_confirm()` waits, `ui_show()`, `ui_show_code()`, `ui_idle()`
  and `ui_busy()` do nothing: the idle callback cannot draw over the
  question.
- `ui_confirm()` with a timeout of 0 returns `UI_TIMEOUT` without calling
  the idle callback.
- `ui_show()`: a text that scrolls is first shown from its start, at rest
  for 0.6 s.
- The 3x5 font has the characters 0x20 to 0x7e, the 5x7 font up to 0x7f;
  others are drawn as `?`.

### For the board layer

- Main loop (section 3): `ui_init(); ui_boot();` replace the boot text and
  its 4 s timer, and the buttons step is

  ```
  buttons             menu_task(): both buttons held open the menu,
                      and the menu gets the buttons while it is open;
                      otherwise a short press of KEY2 on the idle screen
                      or over a code      -> app_show_next()
                      and a long press on the idle screen
                                            -> otp_button_event()
  ```
- `src/board/ui_board.h`: `ui_init()`, `ui_boot()`, `ui_menu()`,
  `ui_menu_shown()`, `ui_hold()`, for `main.c` and `menu.c` only.
- `src/board/fb.h`: drawing goes to a canvas, `fb_flush()` shows it. New:
  `fb_get()`, `fb_rect()`, `fb_draw_xbm_part()`.
- `src/board/power.h`: `system_reset()`, `enter_bootloader()`,
  `boot_key()`, `boot_key_down()`, `board_flags()`. The board flags are now
  also used in `src/board/power.c` (section 10 names `leddrv.c` and
  `button.h` only).
- Section 11: the firmware now offers a way into the boot loader (menu,
  FLASH).
- Module map: `src/board/logo.c`, `menu.c`, `glyphs.c` (generated),
  `ui_board.h`; `src/core/ui_ext.h`; `assets/`, `tools/`.

## Bitmaps

All bitmaps are drawn as text in [assets/glyphs.txt](../assets/glyphs.txt).
`tools/genglyphs.py` turns that file into `src/board/glyphs.c` and
`glyphs.h`, which are checked in; run it after a change.

## Seeing it without a badge

```sh
tools/preview.sh
```

runs the real UI code on the host (`tests/host/test_ui_scenes.c`, the same
program that `make test` runs) and writes one frame of every screen to
`assets/screens.txt`. With Pillow installed (`python3 -m pip install
pillow`) it also writes `assets/logo.png`, `words.png`, `boot.gif`,
`confirm.gif` and `screens.png`. Neither the build nor the tests need Python.

```sh
tools/usage-shots.sh
```

writes the pictures of the section "Using it" of the
[README](../README.md#using-it) to `assets/usage/`; it needs Pillow. The
same test program plays one scene for every step shown there (`TEST(usage)`:
a question that scrolls by and is answered with KEY1, a text, a code with
its bar, the menu and its three actions up to the point where the badge
restarts, powers off or leaves for the boot loader). The UI code draws
them; only the texts are written out in the test, next to a note of the
place in the feature that shows each, because the features themselves do
not run in this program. `tools/usage.py` lists which scene, or which
frame of it, becomes which file: stills as PNG, everything that moves as a
GIF that loops, with 80 ms per picture (two columns of a scrolling text;
the display itself moves one column every 40 ms). All are drawn alike, 6
pixels per LED with a palette of four colours, and come out the same
on every run. After a change to a text, a screen or a timing: run the
script, look at the pictures and commit them.

## Host tests of the real UI

`tests/host/ui_host.h` compiles the board sources of the UI (framebuffer,
fonts, button debouncing, `ui.c`, logo, menu) into a test, on simulated
time and scripted button pins. The scripted mocks of `ui_confirm()` and
friends stay as they are for everything else; inside such a test the
public UI names are renamed with a prefix so that both can be linked. See
`test_ui.c`, `test_menu.c`, `test_logo.c` and `test_fb.c`.

## Not yet seen on a badge

On one badge the firmware has booted and shown its screens; nothing here
has been checked there beyond that. To check on hardware: the look
and the speed of the animation and the scrolling, the two brightness
levels in use (0 for idle, 1 otherwise), which side KEY1 is on, the feel of
the debouncing, power-off and wake-up, and above all the jump into the
boot loader.
