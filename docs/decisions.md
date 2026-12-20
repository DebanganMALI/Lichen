# Decisions

Why the project is built the way it is, including the attempts that failed. A
record that only lists what worked is a record someone will have to rediscover
the hard way.

## ML-KEM-512 rather than 768 or 1024

The constraint on a constrained device is the radio, not the processor.
ML-KEM-512 sits at NIST security category 1; moving to 768 grows the public key
from 800 to 1184 bytes and the ciphertext from 768 to 1088, which is roughly
half again as many fragments over a 250-byte link. The computation is
affordable on every chip here. The airtime is what costs, and category 1 is
sufficient for this threat model.

## AES-256-GCM rather than ML-KEM alone

ML-KEM is a key encapsulation mechanism and encrypts nothing. It establishes a
shared secret; a symmetric cipher does the work. On these chips AES and SHA are
accelerated in hardware, so the symmetric half is nearly free and the
measurements reflect the cost of the post-quantum part rather than everything
around it.

## A pre-shared key rather than ML-DSA, for now

ML-KEM establishes a secret with whoever is at the other end and says nothing
about who that is. Something has to supply identity.

The options were a pre-shared key mixed into derivation, or ML-DSA (FIPS 204)
signatures over the handshake. ML-DSA-44 is the proper answer for a group: it
scales, it allows revocation, and a node can prove itself to a party it has
never met. It also costs 2420 bytes per signature, which at ESP-NOW v1's MTU is
ten more fragments on every handshake, and it means a second unaudited
post-quantum implementation in the trusted path.

A PSK is 32 bytes, adds nothing to the wire, and is symmetric so it is already
post-quantum. It closes the man-in-the-middle gap completely for two nodes,
which is the system that exists today. It does not scale: N nodes need
N(N-1)/2 keys and a compromised node exposes every link it had.

So the PSK is correct now and wrong later, and the switch to ML-DSA is a
replacement rather than an addition. [SECURITY.md](../SECURITY.md) states the
limitation rather than leaving it to be discovered.

## The PSK as HKDF salt, with the transcript in the info string

The composition matters. The PSK is the salt and the ML-KEM shared secret is
the input key material, so an eavesdropper who later breaks the KEM still needs
the PSK, and an attacker who steals the PSK still needs the KEM secret. Using
the PSK as the key directly, or the shared secret alone, would lose one of
those properties.

The transcript, a hash over the magic, version, encapsulation key and KEM
ciphertext, goes into the info string. Without it an attacker could splice
messages between sessions; with it the session key depends on the exact bytes
that crossed the link.

## Nothing fails at the handshake

A wrong PSK, a tampered ciphertext and an interposed attacker all complete the
handshake, all report ready, and all surface identically as
`AuthenticationFailed` when a container is opened.

This follows ML-KEM's own implicit rejection (FIPS 203 section 7.3), applied
one layer up. An error that distinguished those cases would tell an attacker
which half of his guess was right, which is how decryption-failure oracles have
broken lattice schemes before.

## The fragment header carries an explicit offset

The first version computed a fragment's position as index times fragment size,
inferring the size from whichever fragment arrived first. An 800-byte key at a
250-byte MTU splits 242, 242, 242, 74. If the short final fragment arrived
first, every subsequent fragment landed at the wrong offset and the result was
silently corrupt.

The fix added two bytes to the header, taking it from 6 to 8. The test
`the_short_final_fragment_may_arrive_first` exists because of this bug, not in
anticipation of it.

## ESP-NOW v1 fragmentation, despite v2 existing

The firmware fragments for a 250-byte MTU. ESP-NOW v2 raises the payload to
1470 bytes, and `esp-radio` 1.0.0-rc.0 does expose it, so each handshake
message would fit in one packet.

An earlier version of `docs/hardware.md` claimed v2 support "is not something
to assume". That was wrong and has been corrected. Stage 2 should use v2. The
fragmenter stays regardless: it is what lets the same protocol run over a
narrower link, and a design that survives fragmentation loses nothing by
discovering it does not always need it.

A correction followed from that correction. The same note claimed v2 would
raise the file ceiling to roughly 366 KB, which is what the 256-fragment window
alone would allow. It ignored the 16-bit offset in the fragment header, which
caps the last fragment's start at 65535 and so binds first at any MTU above
about 256 bytes. The real v2 ceiling is 65_753 payload bytes. Worse, the
fragmenter did not check this and truncated the offset silently, producing a
corrupt message with no error on either side; an audit test reproduced it at a
1470-byte MTU before the guard was added.

## Five chips, and the one that is missing

The firmware builds for the ESP32-S2, S3, C3, C6 and H2. The original ESP32 is
excluded because it is the only chip in the family with no on-die temperature
sensor, which is the measurement this project exists to take. It is also the
only one whose `TrngSource::new` takes a third peripheral, so excluding it
removes both special cases and leaves one rule: Lichen supports the chips that
can measure themselves. `lichen-core` runs on the classic ESP32 perfectly well.

## One toolchain for every chip

The RISC-V chips could build on upstream stable Rust with a precompiled core,
while the Xtensa chips need Espressif's fork. Using both would mean two
toolchains in the instructions and a `.cargo/config.toml` that cannot hold a
single `build-std` setting, since that key is global.

Instead every chip builds on the `esp` toolchain with `build-std`, which
compiles `core` from source for any target and so needs no precompiled standard
library. One install, one set of instructions, five chips.

## Not TLS, and not DTLS

The obvious question for a post-quantum transport is why it does not simply use
TLS 1.3 with the hybrid groups of RFC 10024, which is where the rest of the
world is going.

TLS requires a reliable ordered byte stream: TCP, therefore IP, therefore Wi-Fi
association, DHCP and a router. ESP-NOW is connectionless frames with a 250- or
1470-byte payload and no IP layer at all, and avoiding that infrastructure is
the premise of the project rather than an incidental choice. DTLS relaxes the
ordering requirement but still needs UDP over IP, so it does not help. A TLS
stack is also a poor fit for the memory budget once ML-KEM and a radio are
already resident.

The correct place for post-quantum TLS in this architecture is a gateway: the
constrained nodes speak Lichen over ESP-NOW, and a gateway that does have IP
speaks PQ TLS onward. That is stage 4 in the README roadmap, and it is how real
deployments are shaped.

The comparison is still useful, and [SECURITY.md](../SECURITY.md) now carries
it: what the hybrid combiner buys, why Lichen's PSK plays the same structural
role as X25519 in that combiner, and where the analogy breaks, which is forward
secrecy.

## The CI failure that was not what it looked like

Worth recording in full, because the first two diagnoses were wrong.

The five-chip matrix went green on four chips and failed on the C3. The obvious
difference is that the C3's target is `riscv32imc-unknown-none-elf` while the
C6 and H2 are `riscv32imac`: the C3 has no atomic extension, so it needs
`portable-atomic` with `unsafe-assume-single-core` where the others do not.
That hypothesis was wrong. No atomics change was ever made.

The log showed the job never reached the compiler. It failed while installing
the toolchain:

    Failed to get latest Xtensa Rust version: Failed to query GitHub API:
    rate limit exceeded ... or set `GITHUB_TOKEN` to a valid GitHub token

`espup` asks the GitHub API which Xtensa Rust release is current. Five parallel
jobs make five unauthenticated calls against a 60-per-hour-per-address budget,
and one lost the race. Nothing about the C3 was special; the next run would
have failed on a different chip. Earlier single-chip runs passed because one
job makes one call.

The first fix passed `github-token` as an input to `esp-rs/xtensa-toolchain@v1.5`.
That version does not accept it. GitHub treats an unknown input as a warning
rather than an error, so the line was silently discarded and the run went green
anyway because the rate limit had reset in the meantime. An inert fix that
looks like it worked is worse than one that fails loudly.

The working fix sets `GITHUB_TOKEN` in the step's `env`, which is what espup
itself reads and what its error message asked for. It does not depend on which
inputs a given version of the action declares.

Two lessons, both general. A plausible difference between the failing case and
the passing ones is not a diagnosis; read the log. And a configuration change
that produces no error is not thereby a change that took effect.
