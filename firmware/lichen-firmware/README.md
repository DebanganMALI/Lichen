# Lichen firmware

Stage 1: both protocol roles on one chip.

Wokwi cannot simulate two boards talking to each other, and the real two-board
split needs ESP-NOW, so this build runs the initiator and the responder in one
process. That still proves the parts that matter first: the cryptography, the
memory budget, the timing, and the thermal behaviour.

## Supported chips

| Chip | Feature | Target |
| --- | --- | --- |
| ESP32-S3 | `esp32s3` (default) | `xtensa-esp32s3-none-elf` |
| ESP32-S2 | `esp32s2` | `xtensa-esp32s2-none-elf` |
| ESP32-C3 | `esp32c3` | `riscv32imc-unknown-none-elf` |
| ESP32-C6 | `esp32c6` | `riscv32imac-unknown-none-elf` |
| ESP32-H2 | `esp32h2` | `riscv32imac-unknown-none-elf` |

The original ESP32 is deliberately absent. It is the only chip in the family
with no on-die temperature sensor, so it cannot answer the question this
firmware exists to ask. Everything in `lichen-core` runs on it perfectly well;
it is the measurement that is impossible, not the cryptography.

## Build

Espressif's Rust toolchain is separate from the one upstream ships, and esp-hal
1.3 needs Rust 1.100 or newer, so it has to be current:

```sh
cargo install espup espflash
espup install
. $HOME/export-esp.sh          # Windows: . $env:USERPROFILE\export-esp.ps1
```

The crate sits outside the Cargo workspace and pins `channel = "esp"` in its own
`rust-toolchain.toml`, so it never interferes with `cargo test` at the root.

For the ESP32-S3 the defaults are already right:

```sh
cd firmware/lichen-firmware
cargo build --release
cargo run --release            # flashes and opens the monitor
```

For any other chip, name it and its target:

```sh
cargo run --release --target riscv32imac-unknown-none-elf \
  --no-default-features --features esp32c6
```

CI builds every chip in the table on each push and attaches the image to the
run, so you can download `lichen-firmware-esp32c6` and flash it with `espflash`
alone, without installing a toolchain at all.

## What it prints

One CSV row per cycle, so a capture can go straight into a spreadsheet:

```
cycle,keygen_us,encap_us,decap_us,seal_us,open_us,die_c,bytes,ok
```

A header before the rows records the payload and container sizes and whether
the temperature sensor has factory calibration data. Without it `die_c` falls
back to the uncalibrated reading, which tracks the trend but is only
approximate in absolute terms; with no sensor at all it reads `nan`.

See [results/](../../results/) for how to capture and what to record alongside.

## The RNG

`TrngSource` must be alive for `Trng::try_new()` to succeed. If it is not, the
firmware halts instead of running.

That is deliberate. The hardware generator is only pseudo-random unless the RF
subsystem is active or the ADC is feeding it noise, and ML-KEM key generation
from a weak seed is silently catastrophic: the secret key becomes recoverable
and nothing about the exchange looks wrong. Refusing to start is the only safe
failure.

## Memory layout

`esp-bootloader-esp-idf` owns the memory layout and provides `linkall.x`; the
link step passes `-Tlinkall.x` from `.cargo/config.toml`. `esp_app_desc!()`
writes the application descriptor the ESP-IDF second-stage bootloader reads.

The three buffers live on the main stack, not in statics. The main stack is the
remaining DRAM, which on every supported chip is far larger than the 3 KB these
need plus the roughly 4 KB ML-KEM keygen wants.

## Simulate it

`wokwi.toml` and `diagram.json` describe an ESP32-S3-DevKitC-1 with its UART
wired to the serial monitor, which is enough to run this firmware without a
board. Install the Wokwi extension for VS Code, open this directory as the
workspace, build with `cargo build --release`, then start the simulator.

The simulator has no USB host attached, so `esp-println` falls back to UART0
and the monitor sees the same output a real board sends over USB. Simulated
silicon has no temperature sensor and no analogue noise, so `die_c` and the
timings are not measurements; the simulator is for proving the code runs and
the payload survives, and the board is for the numbers.
