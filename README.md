<p align="center">
  <img src="docs/banner.jpg" alt="Lichen" width="820">
</p>

<p align="center">
  <a href="https://github.com/DebanganMALI/Lichen/actions/workflows/ci.yml"><img src="https://github.com/DebanganMALI/Lichen/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Rust-1.87%2B-c3d54a?labelColor=2b2e26" alt="Rust 1.87+">
  <img src="https://img.shields.io/badge/target-ESP32--S3-1d7a6c?labelColor=2b2e26" alt="ESP32-S3">
  <img src="https://img.shields.io/badge/no__std-yes-e4902b?labelColor=2b2e26" alt="no_std">
  <img src="https://img.shields.io/badge/ML--KEM-512-b1402f?labelColor=2b2e26" alt="ML-KEM-512">
  <img src="https://img.shields.io/badge/licence-MIT-7a9e3f?labelColor=2b2e26" alt="MIT">
</p>

# Lichen

Almost every secure channel in use today rests on RSA or elliptic curves. Both
fall to a sufficiently large quantum computer, and an attacker does not have to
wait for one to exist before starting. They can record your traffic now and
decrypt it in fifteen years.

Lichen moves a file between two microcontrollers so that recording it today buys
an attacker nothing. The key exchange is ML-KEM-512, standardised by NIST as
FIPS 203. The payload is AES-256-GCM. The whole protocol is `no_std` Rust, so the
same source compiles for a laptop and for a chip with 512 KB of RAM.

A lichen is two organisms that survive as one what neither survives alone, in
places that kill almost everything else. The name is the design brief.

> **Status: research project, pre-release.** Unaudited, unauthenticated, and not
> fit to protect anything real. [SECURITY.md](SECURITY.md) says exactly why.

## What it does

- **Post-quantum key establishment.** ML-KEM-512, NIST security category 1,
  validated against NIST's own ACVP vectors rather than against itself.
- **Authenticated payloads.** AES-256-GCM over the file, with the container
  header as associated data, so the nonce and length are tamper-evident too.
- **Byte-exact recovery, proven.** SHA-256 over the source and the result,
  compared in constant time.
- **Fragmentation that survives reordering.** Each fragment carries its own
  offset, so the short final fragment arriving first does not corrupt the
  message. This is a real bug that a test caught; see [How it works](#how-it-works).
- **Timing leakage tests.** The dudect method applied to decapsulation, tag
  verification, digest comparison and sealing.
- **No heap on the device.** Fixed buffers, worst case known at compile time.

## How it works

Two roles. The initiator generates the keypair and later decapsulates; the
responder encapsulates once and opens what arrives. Neither touches the radio.
The caller moves the bytes, which is why the identical code runs on a host and
on the chip.

```
   NODE A (initiator)                        NODE B (responder)
          |                                          |
   ML-KEM-512 KeyGen ----- public key, 800 B ------> |
          |                                          |
          |                                  ML-KEM-512 Encapsulate
          | <---------- ciphertext, 768 B ---------- |
          |                                          |
   ML-KEM-512 Decapsulate                            |
          |                                          |
   shared secret, 32 B ===== identical ===== shared secret, 32 B
          |                                          |
     HKDF-SHA256                                HKDF-SHA256
          |                                          |
     AES-256 key                                AES-256 key
          |                                          |
   AES-256-GCM seal ------- container ------------> AES-256-GCM open
                                                     SHA-256 check
```

Three details decide whether this works in practice.

**ML-KEM is a key encapsulation mechanism, not a cipher.** It produces a shared
secret, nothing more. The file is encrypted by AES-256-GCM, which the ESP32-S3
accelerates in hardware. Confusing the two is the usual first mistake.

**Decapsulation never fails.** FIPS 203 uses implicit rejection: feed it a
corrupted ciphertext and it returns a *different* shared secret rather than an
error. That is deliberate. An error would be a decryption-failure oracle an
attacker could query. The fault surfaces later, at the GCM tag, and `lichen
fault` demonstrates the whole cascade.

**Fragments carry their offset.** An 800-byte key splits into fragments of 242,
242, 242 and 74 bytes. An earlier version computed each fragment's position as
`index × size` and inferred the size from whichever fragment arrived first. When
the short final fragment arrived first, every offset was wrong and the
reassembled buffer was silently garbage. Carrying the offset explicitly costs two
bytes and makes out-of-order delivery correct by construction.

## Container format

```
magic "LCN1"   4 B
version        1 B
nonce         12 B
payload length 4 B    u32, little-endian
ciphertext     N B
GCM tag       16 B
```

The 21-byte header is passed to GCM as associated data. Altering the nonce or
the length is detected, not just altering the payload.

| Field | Why it is there |
| --- | --- |
| magic | Rejects a file that is not a container before any key is touched |
| version | Lets the format change without silently misparsing old files |
| nonce | Direction byte, 3-byte session prefix, 8-byte counter that never wraps |
| length | Validated against the real size before any cryptography runs |
| tag | The single point at which every kind of tampering surfaces |

## Architecture

```
crates/lichen-core    no_std. The protocol. Shared by host and firmware.
  params.rs           sizes fixed by FIPS 203 and by the container
  error.rs            one error type, no panics on untrusted input
  kem.rs              ML-KEM-512 key establishment
  kdf.rs              HKDF-SHA256 to an AES-256 key
  container.rs        seal and open
  digest.rs           SHA-256, constant-time comparison
  nonce.rs            counter with direction separation, no wrap
  wire.rs             fragmentation and reassembly
  session.rs          the two roles as state machines

crates/lichen-cli     std. Host harness: demo, fault, fragment.
crates/lichen-ct      std. Timing leakage tests, dudect method.
tools/                regenerates the NIST vectors from source.
```

## Build from source

```sh
git clone https://github.com/DebanganMALI/Lichen
cd Lichen
cargo build --release
```

Rust 1.87 or newer. No system dependencies.

## Usage

```sh
# a full session in-process, with timings
cargo run --release -p lichen-cli -- demo --size 4096

# where each kind of tampering is caught
cargo run --release -p lichen-cli -- fault

# fragment counts and the size ceiling at a given MTU
cargo run --release -p lichen-cli -- fragment --mtu 250
```

`demo` reports each phase and ends with the two SHA-256 digests, which must
match. `fault` flips one bit at a time through the container and prints where
each is detected. `fragment` reports the real limit on file size, which at
ESP-NOW v1's 250-byte MTU is about 62 KB, set by the 256-fragment reassembly
bound rather than by memory or by the cryptography.

## Testing and quality

```sh
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo run --release -p lichen-ct -- --continuous decapsulation
```

Forty tests, including 60 NIST ACVP known-answer vectors for ML-KEM-512. CI runs
the suite, builds for a bare-metal target to prove the core needs no `std`, and
re-downloads the NIST vectors on every push to confirm the committed file still
matches upstream byte for byte. Nobody can quietly edit a vector to make a
failing test pass.

The timing tests want a long run before their numbers mean anything. Read the
`(5/tau)^2` column, which estimates how many samples are still needed.

## Security

[SECURITY.md](SECURITY.md) names what Lichen defends against and what it does
not. The short version: it stops a passive quantum adversary and an attacker who
can corrupt packets. It does **not** stop an active man-in-the-middle, because
the handshake is unauthenticated. That is the first item of future work.

## Licence

MIT. See [LICENSE](LICENSE).

## Author

Built by [Debangan Mali](https://github.com/DebanganMALI), who also wrote
[Obscura](https://github.com/DebanganMALI/Obscura). Contact:
<debanganmali.ai@yahoo.com>.
