# Lichen firmware, ESP32-S3

Stage 1: both protocol roles on one chip.

Wokwi cannot simulate two ESP32s talking to each other, and the real two-board
split needs ESP-NOW, so this build runs the initiator and the responder in one
process. That still proves the parts that matter first: the cryptography, the
memory budget, the timing, and the thermal behaviour.

## Build

Espressif's Xtensa toolchain is separate from upstream Rust:

```sh
cargo install espup espflash
espup install
. $HOME/export-esp.sh          # Windows: %USERPROFILE%\export-esp.ps1
```

Then:

```sh
cd firmware/lichen-esp32s3
cargo build --release
cargo run --release            # flashes and opens the monitor
```

## What it prints

One CSV row per cycle, so a capture can go straight into a spreadsheet:

```
cycle,keygen_us,encap_us,decap_us,seal_us,open_us,die_c,bytes,ok
```

followed by a human-readable block for the first cycle and on any failure.

## The RNG

`TrngSource` must be alive for `Trng::try_new()` to succeed. If it is not, the
firmware halts instead of running.

That is deliberate. On an ESP32 the plain generator is only pseudo-random unless
an entropy source is active, and ML-KEM key generation from a weak seed is
silently catastrophic: the secret key becomes recoverable and nothing about the
exchange looks wrong. Refusing to start is the only safe failure.
