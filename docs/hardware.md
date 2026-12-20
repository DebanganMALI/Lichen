# Hardware

## What the project needs

Stage 1, the loopback firmware in this repository, runs on one board. Stage 2,
the two-party transfer, needs two, because a key exchange cannot be
demonstrated against oneself.

| Item | Qty | Why |
| --- | --- | --- |
| ESP32-S3-DevKitC-1, WROOM-1 N16R8 | 2 | the two nodes |
| USB-C data cable | 2 | flashing and serial capture |
| microSD card, 32 GB, Class 10 | 2 | source and recovered files on each node |

32 GB is chosen as the largest capacity that is still SDHC and therefore
FAT32, which mounts without extra configuration. The DevKitC-1 carries its own
microSD slot, so no breakout board or wiring is needed.

## Why the S3 and not a standard ESP32

The two are often treated as interchangeable. For this project they are not.

The original ESP32, WROOM-32 and WROVER modules have no usable internal
temperature sensor. The S3 exposes an on-die sensor over a range of -40 to
125 Celsius. Since thermal behaviour under sustained cryptographic load is one
of the questions this project exists to answer, a board that cannot measure it
rules itself out.

The S3 also provides hardware AES and SHA accelerators, which matters for the
integrity of the measurement rather than for speed. With the symmetric work
offloaded, the timings reflect the cost of the post-quantum algorithm instead
of the cost of everything around it.

Finally the N16R8 variant carries 512 KB of internal SRAM, 8 MB of PSRAM and
16 MB of flash. ML-KEM-512 key generation alone wants roughly 4 KB of stack;
the margin is what makes it possible to instrument the system rather than
merely run it.

For contrast, an Arduino Uno has 2 KB of RAM in total. It cannot run ML-KEM-512
at any security level, and no amount of optimisation changes that.

## Other chips in the family

The firmware also builds for the ESP32-S2, C3, C6 and H2, so anyone with one of
those boards can run it without buying an S3. The original ESP32 is the one
exclusion: it has no on-die temperature sensor, which is precisely the
measurement this project is built around.

## For the measurement work

None of these are needed to run the firmware. They exist to make the thermal
study defensible.

| Item | Qty | Why |
| --- | --- | --- |
| DS18B20 digital temperature sensor | 2 | independent check on the on-die reading |
| 4.7 kOhm resistor | 2 | mandatory one-wire pull-up for the DS18B20 |
| Thermal or Kapton tape | 1 roll | holds the external sensor against the shield |
| Aluminium heatsink, 14 x 14 mm | 2 | controlled comparison, cooled against uncooled |
| Breadboard, 830 point | 2 | prototyping the sensor connections |
| Jumper wires, M-M, M-F, F-F | 1 set | the same |

The on-die sensor carries a tolerance of a few degrees and measures the die,
not the package. The DS18B20 is accurate to about half a degree and measures
the surface. Neither alone is convincing; together they are.

## Already available

A 10,000 mAh power bank, sufficient for the short untethered runs of one to two
hours the measurement stage calls for, and a laptop for development and
logging. All software used is open source.

## A note on the radio

The firmware fragments for a 250-byte MTU, which is ESP-NOW version 1. Version 2
raises the payload to 1470 bytes, and the Rust radio crate does expose it:
`esp-radio` 1.0.0-rc.0, formerly `esp-wifi`, defines both
`ESP_NOW_MAX_DATA_LEN_V1` at 250 and `ESP_NOW_MAX_DATA_LEN_V2` at 1470. At v2
the 800-byte public key and the 768-byte ciphertext each travel in a single
packet, which takes fragmentation off the handshake's critical path.

It does not raise the file ceiling nearly as much as the MTU alone suggests.
The fragment header carries a 16-bit offset, so the last fragment of a message
must begin below 65536. At a 250-byte MTU the 256-fragment window binds first
and the limit is 61_915 payload bytes; at 1470 the offset binds first and the
limit is 65_753. Lifting that means widening the offset to 32 bits, which costs
two bytes on every fragment and a format version bump, and is worth doing only
if the project ever needs to move files of that size.

Stage 2 should therefore use v2 and keep the fragmenter, which still earns its
place: it is what lets the same protocol run over a narrower link, and a design
that survives fragmentation loses nothing by discovering it does not always
need it.
