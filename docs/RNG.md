# Random numbers

The CH582 has no hardware random number generator, as far as its
documentation and headers show, and no secure element. Every key the
badge makes depends on what this document describes. Read it before
trusting such a key.

**Status: nothing here has been measured.** The code has never run on a
badge. The entropy figures below are assumptions about analog parts of a
chip whose noise is not specified by its maker. Section 6 says how to
measure them. Until someone has, treat keys made on the badge as
experimental.

## 1. Overview

```
 noise sources ----> health tests ----+
        |                             | healthy or not
        +----> SHA-256 ---------------+----> HMAC-DRBG ----> rng_bytes()
 chip id (personalisation) ----------------->    ^   |
 seed file in the store ------------------------>+   +--> new seed file
```

- `src/board/rng.c` reads the hardware.
- `src/core/drbg.c` holds everything that does not touch hardware: the
  health tests, the conditioning (SHA-256), the generator (the HMAC-DRBG
  of BearSSL with SHA-256, `br_hmac_drbg_*`) and the seed file. This part
  is covered by host tests (`tests/host/test_rng.c`).

## 2. Sources

At start (`rng_init()`, called at boot through `app_init_all()`, else by
the first `rng_bytes()`):

| Source | Amount | Tested | Assumed worth |
|--------|--------|--------|---------------|
| ADC, internal temperature sensor (differential, gain 2) | 2048 samples of 12 bits | yes | 0.5 bit per sample: 1024 bits |
| System clock ticks in 4 periods of the 32 kHz RC oscillator (capture register `R16_OSC_CAL_CNT`) | 1024 captures of 14 bits | yes | 0.5 bit per capture: 512 bits |
| ADC, supply voltage through the internal divider | 256 samples | no | nothing |
| RAM between the end of `.bss` and the stack pointer, as found | about 26K | no | nothing |
| Time of the call: timer 0 count (60 MHz), RTC count (32 kHz), `millis()` | 3 x 16 bytes | no | nothing |
| Seed file from the store | 32 bytes | | all that earlier starts collected |
| Chip unique id | 8 bytes | | nothing: it is not secret. It makes two badges differ even if all else were equal |

On every call of `rng_bytes()` the state is reseeded with: 64 samples of
the temperature sensor, 4 captures of the 32 kHz period, the time of the
call as above, and whatever `rng_event()` collected since the last call.

`rng_event()` is a hook for timing nobody outside can know exactly. Two
places call it, both in interrupt context:

- the button scan (`btn_scan()` in `src/board/button.c`), on every
  debounced edge of KEY1 and KEY2, press and release, with the count of
  the 32 kHz oscillator;
- the USB interrupt (`src/usb/dev.c`), for every packet it queues on the
  FIDO and CCID endpoints, with the count of the display timer, which
  runs at 60 MHz and starts over 8000 times a second.

Each call rotates one of four 32-bit words and XORs the value and
`millis()` into it; the next `rng_bytes()` feeds the 16 bytes to the
generator. They count as **worth nothing** like the other untested
inputs: a press is only seen at one of the 50 scans per second, so it
carries a few bits at best; and the packets of a host arrive in its 1 ms
frames, so their place in the 250 us of a display tick depends on the
drift between two crystals, which someone who watches the bus can follow
closely. They cost a few instructions and make the output depend on the
history of the session.

Why these, and what speaks against them:

- **Temperature sensor.** A small signal amplified by the highest gain
  the ADC has; the last bits of such a conversion are normally thermal
  noise of the amplifier and the converter. Unknown: how many counts of
  noise there really are. If it is under a count, the samples repeat and
  the tests fail (that is what they are for). If there is interference
  with a pattern (the display is multiplexed at 8 kHz next to it, USB is
  active), the samples can vary without being unpredictable, and the tests
  will not notice.
- **32 kHz capture.** The RC oscillator and the crystal-driven system
  clock are independent, and an RC oscillator of this kind has period
  jitter in the order of tenths of a percent: a few system clock ticks
  over four periods. Unknown: the real jitter. Two steady clocks without
  jitter produce captures that alternate between two neighbouring values
  in a fixed pattern, which passes the tests and is worth nothing. Also
  unknown: whether the capture register works the way the header file
  suggests, and whether a board selects the 32 kHz crystal instead (then
  there is much less jitter).
- **Supply voltage, RAM content, call time.** Cheap and possibly useful,
  not something to count on. RAM content after a short power cut or a
  reset is largely what it was before.
- **Not used:** a floating ADC pin (none is free on the badge), the
  touch-key circuit, radio noise (the Bluetooth library is not part of
  this firmware).

Mixing in a worthless source does no harm: everything goes through
SHA-256, so the result is at least as unpredictable as the best input.

## 3. Health tests

On the raw samples of each of the two tested sources, separately, in the
manner of NIST SP 800-90B section 4.4, with cut-offs for a source of 0.5
bit per sample and a false alarm rate of 2^-20:

- **Repetition count:** the same value 41 times in a row.
- **Adaptive proportion:** one value 410 times in a window of 512.

They catch a source that is stuck or nearly so: a dead ADC, a missing
clock. They do **not** measure entropy and do not catch samples that vary
in a predictable way.

At start, a source is healthy if it delivered at least 1024 samples and
no test failed. The start is healthy if **at least one** of the two
sources is. (Requiring both would be stricter; one was chosen because on
hardware nobody has measured yet, a rule that is too strict stops every
badge. Change `collect_start()` in `src/board/rng.c` once there are
measurements.) An unhealthy collection is repeated up to three times.

While running, the same tests go on over the samples of every call.

## 4. Generator and seed file

Seeding at start:

1. HMAC-DRBG is initialised with a fixed label and updated with the seed
   file (if any), the SHA-256 of everything collected, and the chip id.
2. 32 bytes are drawn and written to the store as the new seed file
   (record 0x0002), together with a flag saying whether this state
   descends from a healthy start.
3. Only then can output be drawn.

So the seed file a start begins from has never been used by an earlier
start, and the file it leaves has never been output: **two starts never
produce the same output, even if no source delivered anything**, as long
as the store works. If the file cannot be written and the noise is not
healthy, the generator refuses (below). Knowing the file that is in the
store now tells nothing about what the running generator outputs,
except through the state it was drawn from: an attacker who reads the
flash *and* knows all noise of the following start can compute that
start's output.

After `store_wipe()` the next `rng_bytes()` writes a new seed file before
it returns output.

The state (136 bytes) stays in RAM while the badge runs. HMAC-DRBG
changes it after every request, so earlier output cannot be computed from
a later state.

## 5. When it fails

| Situation | State | What happens |
|-----------|-------|--------------|
| Healthy start | `DRBG_OK` | normal |
| No healthy source, but a seed file that descends from a healthy start | `DRBG_DEGRADED` | output continues, built on the seed file and whatever the sources still give. Nothing is shown. With `-DRNG_STRICT=1` this is treated as the next row |
| No healthy source, and no such seed file (a new or wiped badge with dead sources) | `DRBG_FAILED` | `rng_bytes()` does not return: the display shows `RNG ERR` and the firmware stops until reset. Nothing that needs random numbers can be done; the rest worked until that call |
| No healthy source, and the seed file could not be replaced | `DRBG_FAILED` | the same |
| Both sources fail their tests while running | `DRBG_DEGRADED` | as above |

`rng_init()` itself never stops, so a badge with a failing generator
still boots. Waiting for the ADC and for the capture register is bounded;
a peripheral that does not answer counts as a failed source.

## 6. Measuring it

Build the firmware that records raw samples:

```sh
make clean
PREFIX=... make OPT="-Os -DRNG_RAW_DUMP=1"
```

Flash it to a badge **that holds no keys**: it overwrites the data flash,
and with it part of the store. At boot it shows `RNGDUMP`, fills the data
flash and shows `DUMP OK` after a few seconds. Then read the data flash
with the boot loader (with wchisp: `wchisp eeprom dump raw.bin`; check
the options of your version). The 32K hold 16-bit little-endian values:

| Offset | Count | What |
|--------|-------|------|
| 0x0000 | 8192 | temperature sensor samples, as the generator takes them |
| 0x4000 | 4096 | supply voltage samples |
| 0x6000 | 4096 | 32 kHz period captures (0xffff: no capture) |

A first look:

```python
import collections, math, struct, sys
raw = open(sys.argv[1], 'rb').read()
for name, off, n in (('temp', 0, 8192), ('vbat', 0x4000, 4096),
		('osc', 0x6000, 4096)):
	v = struct.unpack_from('<%dH' % n, raw, off)
	c = collections.Counter(v)
	p = max(c.values()) / n
	print(name, 'values', len(c), 'min', min(v), 'max', max(v),
		'most common value: min-entropy %.2f bit/sample' % -math.log2(p))
```

What to look for:

- More than a handful of different values in `temp` and `osc`, and a
  most-common-value estimate well above 0.5 bit. That estimate is an
  upper bound; it says nothing about patterns.
- Patterns: plot the first few hundred values, look at the difference of
  consecutive values and at the autocorrelation. For `osc`, a sequence
  that just alternates between two values is the worthless case described
  above.
- For a real estimate, run the non-IID tests of the NIST SP 800-90B tool
  (`ea_non_iid`) over the samples, and repeat the dump under the
  conditions that matter: on battery and on USB, display dark and bright,
  cold and warm, right after power-up, and on more than one badge.

If the measured figure for a source is below 0.5 bit per sample, raise
the number of samples (`START_*_SAMPLES` in `src/board/rng.c`) or drop
the source, and adjust the cut-offs in `src/core/drbg.h`.

## 7. Not verified, not covered

- Every entropy figure above (section 2).
- That the two counters handed to `rng_event()` behave as assumed: the
  32 kHz count is taken from the RTC register, which is read while it may
  be changing, and the timer count is read inside the USB interrupt.
- The register sequences for the temperature sensor and the capture
  counter, written from the WCH headers and library source.
- Whether taking ADC samples disturbs anything else (the ADC settings are
  saved and restored around each collection; nothing else in the firmware
  uses the ADC at the moment).
- The health tests are far weaker than a certified design would need, and
  there is no claim of compliance with SP 800-90A/B/C or any other
  standard.
- An attacker with physical access can read the seed file from flash
  (and all keys with it), and may be able to influence the sources
  (supply voltage, temperature, interference).
- Nothing protects against side channels or fault injection.
