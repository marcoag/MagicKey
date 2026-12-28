# BearSSL

Unmodified copy of `src/`, `inc/` and `LICENSE.txt` of BearSSL.

- Upstream: https://www.bearssl.org/git/BearSSL
- Commit: 7bea48e5e850ab4cafbe68d3765cdaba13a86d6f (2026-04-06)
- License: MIT, see LICENSE.txt

The firmware and the host tests compile `src/settings.c` and the directories
`aead`, `codec`, `ec`, `hash`, `int`, `kdf`, `mac`, `rand`, `rsa` and
`symcipher`. `ssl` and `x509` are not compiled; they are here only so that
the copy stays complete and an update is a plain replacement of the
directories. What a build does not use is dropped by the linker.

To update: replace `src/`, `inc/` and `LICENSE.txt` with the ones of the new
upstream commit, change the commit above, and run `make test` and both
target builds.
