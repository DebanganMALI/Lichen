<p align="center">
  <img src="docs/banner.jpg" alt="Lichen" width="820">
</p>

<p align="center">
  <a href="https://github.com/DebanganMALI/Lichen/actions/workflows/ci.yml"><img src="https://github.com/DebanganMALI/Lichen/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Rust-1.87%2B-c3d54a?labelColor=2b2e26" alt="Rust 1.87+">
  <img src="https://img.shields.io/badge/target-ESP32%20family-1d7a6c?labelColor=2b2e26" alt="ESP32 family">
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

> **Status: research project, pre-release.** Unaudited, never yet run on real
> hardware, and not fit to protect anything real.
> [SECURITY.md](SECURITY.md) says exactly why.

**Contents**

[What it does](#what-it-does) &middot;
[How it works](#how-it-works) &middot;
[The construction, formally](#the-construction-formally) &middot;
[Container format](#container-format) &middot;
[Architecture](#architecture) &middot;
[Build from source](#build-from-source) &middot;
[Try it on your computer](#try-it-on-your-computer) &middot;
[Run it on a board](#run-it-on-a-board) &middot;
[Hardware](#hardware) &middot;
[Where this is going](#where-this-is-going) &middot;
[Testing and quality](#testing-and-quality) &middot;
[Security](#security)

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

## The construction, formally

### Parameters

Lichen uses ML-KEM-512 exactly as [FIPS 203][fips203] specifies it. All
arithmetic is in the quotient ring

$$R_q = \mathbb{Z}_q[X]/(X^n + 1), \qquad n = 256, \qquad q = 3329 = 2^8 \cdot 13 + 1$$

with module rank $k = 2$, so keys and ciphertexts are vectors in $R_q^2$.

| Parameter | Value | Meaning |
| --- | --- | --- |
| $n$ | 256 | polynomial degree |
| $q$ | 3329 | modulus, prime |
| $k$ | 2 | module rank |
| $\eta_1$ | 3 | noise parameter, secret and error |
| $\eta_2$ | 2 | noise parameter, encryption |
| $d_u$ | 10 | compression bits, $\mathbf{u}$ |
| $d_v$ | 4 | compression bits, $v$ |

FIPS 203 Table 2. The required RBG strength is 128 bits, which is why the
firmware refuses to start without a hardware entropy source.

Sizes follow from those parameters, and the arithmetic is worth seeing because
it explains why the radio, not the processor, is the binding constraint:

$$|ek| = 384k + 32 = 800, \qquad |dk| = 768k + 96 = 1632$$

$$|c| = 32\,(d_u k + d_v) = 32 \cdot 24 = 768, \qquad |K| = 32 \text{ bytes}$$

The decapsulation failure rate for ML-KEM-512 is $\delta \approx 2^{-138.8}$
(FIPS 203, Table 1), small enough that a failure will not be observed.

### Hardness assumption

Security rests on Module Learning With Errors. Given

$$\mathbf{A} \leftarrow R_q^{k \times k} \text{ uniformly}, \qquad
\mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e}, \qquad
\mathbf{s}, \mathbf{e} \leftarrow \beta_{\eta}^k$$

where $\beta_\eta$ is a centred binomial distribution, distinguishing
$(\mathbf{A}, \mathbf{b})$ from uniform is assumed hard for classical and
quantum adversaries alike. No known quantum algorithm gives more than a
polynomial advantage against lattice problems, which is the whole reason for
the migration: Shor's algorithm breaks RSA and elliptic curves outright and
does not apply here.

ML-KEM-512 is claimed in FIPS 203 Section 8 to meet NIST security category 1.

### The three algorithms

$$\mathrm{KeyGen}() \to (ek, dk)$$

$$\mathrm{Encaps}(ek) \to (K, c), \qquad K \in \{0,1\}^{256}$$

$$\mathrm{Decaps}(dk, c) \to K'$$

Correctness is probabilistic rather than absolute:

$$\Pr\big[\,\mathrm{Decaps}(dk, c) \neq K \;\big|\; (K, c) \leftarrow \mathrm{Encaps}(ek)\,\big] \le \delta$$

### Implicit rejection

Decapsulation has no failure mode. On a ciphertext that fails re-encryption,
FIPS 203 Algorithm 18 returns

$$K' = J(z \,\|\, c), \qquad J(s) = \mathrm{SHAKE256}(s, 256)$$

where $z$ is a rejection seed stored inside $dk$. The caller receives a
well-formed but different key and no indication that anything went wrong.
This is deliberate: an error return would be a decryption-failure oracle, and
oracles of that kind have broken lattice schemes before.

### Key derivation

This part is Lichen's own. Let $\mathit{psk} \in \{0,1\}^{256}$ be the
pre-shared identity key. The transcript binds the handshake:

$$\tau = \mathrm{SHA256}\big(\texttt{"LCN1"} \,\|\, v \,\|\, ek \,\|\, c\big), \qquad v = 1$$

The file key comes from HKDF-SHA256 with the PSK as salt and the ML-KEM shared
secret as input key material:

$$\mathit{PRK} = \mathrm{HMAC}_{\mathit{psk}}(K)$$

$$K_{\text{file}} = \mathrm{HMAC}_{\mathit{PRK}}\big(\text{label} \,\|\, \tau \,\|\, \texttt{0x01}\big)$$

with $\text{label} = \texttt{"lichen/v1 aes-256-gcm file key"}$. One HMAC block
suffices because the output length equals the hash length.

### Why this is a combiner

The composition is the point. Write $\mathcal{A}$ for an adversary seeking
$K_{\text{file}}$. Because HKDF-Extract is a PRF keyed by the salt,

$$\mathcal{A} \text{ succeeds} \implies \mathcal{A} \text{ recovers } K \ \textbf{and} \ \mathcal{A} \text{ recovers } \mathit{psk}$$

Breaking MLWE yields $K$ and leaves $\mathit{psk}$ unknown; stealing the PSK
yields $\mathit{psk}$ and leaves $K$ unknown. This is structurally the same
property [RFC 10024][rfc10024] gives TLS 1.3 by pairing ML-KEM with X25519,
with a symmetric secret in place of the elliptic curve. The difference, stated
in full in [SECURITY.md](SECURITY.md), is forward secrecy: X25519 is ephemeral
and a pre-shared key is not.

### Nonces

$$N = \mathit{dir} \,\|\, \mathit{prefix} \,\|\, \mathit{ctr}, \qquad
|N| = 1 + 3 + 8 = 12 \text{ bytes}$$

with $\mathit{dir} \in \{0, 1\}$ fixed per direction and $\mathit{ctr}$ a
64-bit big-endian counter that never wraps. The map
$(\mathit{dir}, \mathit{ctr}) \mapsto N$ is injective for a fixed prefix, so
no nonce repeats under one key. This matters more than it looks: a repeated
GCM nonce yields the GHASH subkey and with it arbitrary forgery.

### The container

$$(C, T) = \mathrm{GCM\text{-}Enc}\big(K_{\text{file}},\, N,\, A,\, P\big)$$

with the header as associated data $A$, so the nonce and declared length are
covered by the tag. Size is affine in the payload:

$$|\text{container}| = \underbrace{21}_{\text{header}} + |P| + \underbrace{16}_{\text{tag}} = |P| + 37$$

### Fragmentation

For MTU $M$ and an 8-byte fragment header, a message of $L$ bytes needs

$$F(L, M) = \left\lceil \frac{L}{M - 8} \right\rceil$$

Two limits bound a message, and which one binds depends on the MTU. The
reassembly window holds 256 fragments. The offset field is 16 bits, so the last
fragment must start below $2^{16}$:

$$(F - 1)(M - 8) \le 65\,535$$

At $M = 250$ the window binds first and $|P|_{\max} = 242 \cdot 256 - 37 = 61\,915$
bytes. At $M = 1470$, ESP-NOW v2, the offset binds first at $F = 45$ and
$|P|_{\max} = 65\,753$ bytes. Neither limit comes from memory or from the
cryptography, and a message that would exceed either is refused rather than
truncated.

### Timing analysis

`lichen-ct` follows the dudect method: time an operation over two input
classes and apply Welch's $t$-test to the distributions,

$$t = \frac{\bar{x}_1 - \bar{x}_2}{\sqrt{\dfrac{s_1^2}{n_1} + \dfrac{s_2^2}{n_2}}}$$

Interpretation is deliberately conservative. $|t| < 5$ over a long run means no
leakage was detected; $|t| > 10$ means leakage is present. Absence of evidence
is not proof, so the reported claim is "no secret-dependent timing detected at
$n$ samples", never "constant time". The $(5/\tau)^2$ column estimates the
samples still required.

### Quantum security margin

Grover's algorithm gives a quadratic speedup against symmetric search, so
AES-256 retains roughly $2^{128}$ security against a quantum adversary. The
asymmetric half is category 1. The symmetric layer is therefore not the weakest
link, which is why ML-KEM-512 rather than 768 is a defensible choice here.

[fips203]: https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf
[rfc10024]: https://datatracker.ietf.org/doc/rfc10024/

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

crates/lichen-cli     std. Host harness: demo, fault, fragment, provision.
crates/lichen-ct      std. Timing leakage tests, dudect method.
firmware/             the chip. Outside the workspace, Espressif toolchain.
tools/                Python. Build time only, regenerates the NIST vectors.
```

Everything that runs is Rust. The one Python file, `tools/fetch_acvp_vectors.py`,
downloads NIST's ACVP test vectors and writes the JSON the known-answer tests
read. It uses the standard library only, so it adds nothing to `cargo tree`,
and it never runs on a device or touches key material. Its output does not have
to be trusted either: CI re-downloads the vectors on every push and compares
the SHA-256 against the committed file, so the data is checked rather than the
tool.

[docs/architecture.md](docs/architecture.md) covers the protocol in detail: the
message flow, the container and nonce layouts, why ML-KEM-512 rather than 768,
why decapsulation never reports failure, and where the size ceiling comes from.

[docs/decisions.md](docs/decisions.md) records why each choice was made and
what was tried first, including the bugs and the misdiagnoses. A project that
only writes down what worked leaves the next person to rediscover the rest.

## Build from source

You need Rust 1.87 or newer and nothing else. No C compiler, no system
libraries, no vendor SDK.

```sh
git clone https://github.com/DebanganMALI/Lichen
cd Lichen
cargo build --release
```

That builds the three host crates. The firmware is deliberately outside the
workspace, because it needs Espressif's own Rust toolchain, so this command
never tries to build it and `cargo test` at the root never waits on it. Running
on hardware is a separate step, described below.

## Try it on your computer

Nothing here needs a board. The same `lichen-core` the firmware runs is driven
by a host harness, so you can watch the whole protocol before you buy anything.

Run one complete session, from key generation to a recovered file:

```sh
cargo run --release -p lichen-cli -- demo --size 4096
```

```
Lichen session, 4096 byte payload
authenticated with a 32-byte pre-shared key

  phase                       bytes      time
  ML-KEM-512 keygen             800    90.32µs
  ML-KEM-512 encapsulate        768    16.05µs
  ML-KEM-512 decapsulate          -    24.46µs
  AES-256-GCM seal             4133    35.94µs
  AES-256-GCM open             4096     3.34µs

  handshake total                 -   130.83µs
  container overhead             37

  SHA-256 source     d67c656e01756650d77717b0839985a056ec28ffe174601d690fc407a2ceffca
  SHA-256 recovered  d67c656e01756650d77717b0839985a056ec28ffe174601d690fc407a2ceffca
  byte exact         true
```

The two digests are the point. They are taken before sealing and after opening,
and the run fails loudly if they differ. The numbers above come from an x86-64
host; a microcontroller is slower by roughly three orders of magnitude, which
is still a few hundred milliseconds for the whole exchange.

Then watch it reject tampering:

```sh
cargo run --release -p lichen-cli -- fault
```

This flips one bit at a time through each region of the container and prints
where the damage is caught, then runs two cases that are not bit flips at all.
A corrupted ML-KEM ciphertext does not make decapsulation fail, because FIPS 203
requires implicit rejection, so the responder derives a different shared secret
and the failure surfaces as `AuthenticationFailed` at the container. A responder
holding the wrong pre-shared key behaves exactly the same way: the handshake
completes, reports itself ready, and nothing opens. Both are deliberate. An
error that distinguished between them would tell an attacker which half of his
guess was right.

And find the real size ceiling for a given radio:

```sh
cargo run --release -p lichen-cli -- fragment --mtu 250
```

At ESP-NOW v1's 250-byte MTU a file can be about 62 KB. That bound comes from
the 256-fragment reassembly window, not from memory and not from the
cryptography.

And generate the identity key a pair of boards will share:

```sh
cargo run --release -p lichen-cli -- provision
```

ML-KEM establishes a secret with whoever is at the other end of the link; it
cannot tell you who that is. A 32-byte pre-shared key supplies the missing
half, mixed into key derivation as the HKDF salt, so an attacker who interposes
himself derives a key neither party holds and nothing he relays will open. The
command prints the key once and stores it nowhere.

## Run it on a board

Stage 1 runs both protocol roles on a single chip, so one board and a USB-C
cable are all the hardware you need. It generates a key pair, performs the
exchange with itself, seals a 1 KB payload, opens it again, and prints one CSV
row per cycle with the timings and the die temperature.

The quickest route needs no toolchain at all. Every push builds the firmware on
CI and attaches the image to the run, so open the latest run of the `firmware`
workflow under Actions, download the artifact for your chip, and flash it:

```sh
cargo install espflash
espflash flash --monitor lichen-firmware
```

To build it yourself, install Espressif's Xtensa toolchain, which is a separate
Rust fork from the one upstream ships:

```sh
cargo install espup espflash
espup install
. $HOME/export-esp.sh
```

On Windows that last line is `. $env:USERPROFILE\export-esp.ps1` instead. Then:

```sh
cd firmware/lichen-firmware
cargo run --release
```

That build draws its identity key at boot, which is correct for a loopback
where both roles are one process and useless for two boards. A real pair needs
the same key compiled into both:

```sh
export LICHEN_PSK=$(cargo run --release -q -p lichen-cli -- provision 2>/dev/null)
cargo run --release --features provisioned
```

With `provisioned` set and `LICHEN_PSK` missing or malformed, the build stops.
There is no default key in this repository and none in the images CI publishes,
because a board that silently came up with a known key would look perfectly
healthy.

That targets the ESP32-S3. The same firmware builds for the S2, C3, C6 and H2
by naming the chip and its target; the table in
[firmware/lichen-firmware](firmware/lichen-firmware/) lists all five. The
original ESP32 is deliberately not among them, because it is the only chip in
the family with no on-die temperature sensor and so cannot answer the question
this firmware exists to ask.

`cargo run` flashes the board and opens the serial monitor, because the runner
is configured in `.cargo/config.toml`. The output starts with a header stating
the payload and container sizes and whether the temperature sensor has factory
calibration, then streams rows:

```
cycle,keygen_us,encap_us,decap_us,seal_us,open_us,die_c,bytes,ok
1,51231,7894,9122,2104,1876,42.19,1061,true
2,50987,7881,9106,2098,1871,43.02,1061,true
```

Those numbers are illustrative, not measured; the point of the format is that
you can capture the monitor to a file, drop it into a spreadsheet and plot
timing and temperature against cycle count directly.

If the board has no working entropy source the firmware refuses to start and
says so rather than running. That is deliberate. The ESP32 hardware generator
is only pseudo-random unless the RF subsystem or the ADC is feeding it noise,
and an ML-KEM key drawn from a weak seed is recoverable while looking perfectly
ordinary. There is no safe way to continue, so it stops.

## Hardware

One ESP32-S3-DevKitC-1 and a USB-C cable are enough for the loopback firmware;
the two-party transfer needs two of each.
[docs/hardware.md](docs/hardware.md) lists the full bill of materials, explains
why the S3 rather than a standard ESP32, and separates what is needed to run
the code from what is needed to measure it. Captured runs and the schema they
follow live in [results/](results/).

## Where this is going

Neither of the two stages below is built. What exists today is one chip running
both roles with no radio involved. These diagrams are the design, so that the
shape of the thing is clear before the code arrives, not a description of what
this repository currently does.

### Stage 2, two boards

```
   message.txt                                                 message.txt
        |                                                            ^
        v                                                            |
  +-------------------+                               +-------------------+
  |  BOARD A          |                               |  BOARD B          |
  |  ESP32-S3         |     ESP-NOW, 2.4 GHz          |  ESP32-S3         |
  |  initiator        | <===========================> |  responder        |
  |                   |   no router, no access point  |                   |
  |  PSK, 32 B  ......|...... the same key ..........>|  PSK, 32 B        |
  +-------------------+     flashed into both         +-------------------+
        |                                                            |
   reads the file,                                          opens the
   seals it, fragments                                      container,
   for the radio                                            SHA-256 check
```

The dotted line is not a message. The key is carried between the two boards by
hand before either is flashed, which is the whole point of it: a key that
travels over the link it protects protects nothing.

What actually crosses the air, in order:

```
   A -> B    public key       800 B      4 fragments at a 250 B MTU
   B -> A    KEM ciphertext   768 B      4 fragments
   A -> B    container        N + 37 B   as many as the payload needs
```

At ESP-NOW v2's 1470-byte payload the first two each fit in a single packet and
only the file is fragmented.

### Stage 3, a group

Several nodes, each able to talk to each of the others:

```
            A ------------------- B
            |  \                /  |
            |    \            /    |
            |      \        /      |
            |        \    /        |
            |          \/          |
            |          /\          |
            |        /    \        |
            |      /        \      |
            |    /            \    |
            |  /                \  |
            D ------------------- C

   every line is a separate handshake with its own pre-shared key
```

That picture is also the argument against building it with the identity scheme
Lichen has today. Pre-shared keys are pairwise, so the count grows with the
square of the group: 4 nodes need 6 keys, 8 nodes need 28, 20 nodes need 190.
Every one has to be generated, carried by hand and flashed, and a single
compromised node exposes every link it had. That does not scale, and the answer
is ML-DSA (FIPS 204) signatures over a per-node identity key, where each node
publishes one public key and proves itself to anyone.

The second reason to wait is sharper. A group where every node reaches every
other is a single hop, and ESP-NOW gives that directly through its peer list. A
true mesh is multi hop:

```
   single hop, what ESP-NOW already does
        A <--------> B            both in range, nobody in between

   multi hop, what a mesh needs
        A <--> B <--> C           B relays traffic between A and C
                                  |
                                  +-- and B can read all of it, unless
                                      A and C share a key B does not have
```

In a two-node link a man in the middle has to insert himself. In a mesh, every
relaying node is in the middle by design. Adding multi-hop routing before
identity would take the one weakness this project has documented and promote it
from an edge case to the architecture.

So the order is deliberate: identity first, then two boards over the radio,
then a single-hop group, and multi-hop last and only if range turns out to be a
real constraint. Worth noting that there is no mesh layer in Rust at all today
-- ESP-WIFI-MESH and ESP-MESH-LITE are C components of ESP-IDF with no binding
in `esp-radio` -- so multi-hop means writing the routing ourselves.

### Stage 4, a gateway

The nodes have no IP stack and cannot run TLS. A gateway can:

```
   ESP32 nodes                    gateway                    server
                                (has an IP stack)

   A ---+
        |  Lichen over ESP-NOW       +-------+   post-quantum TLS 1.3
   B ---+--------------------------> |  Pi   | ----------------------->
        |  ML-KEM-512 + PSK          +-------+   X25519MLKEM768
   C ---+                                        (RFC 10024)
```

Two different post-quantum designs for two different device classes, joined at
the point where IP becomes available. Where exactly that line falls, and what
hybrid TLS costs on each side of it, is a question nobody has measured
carefully.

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
