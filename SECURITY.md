# Security

Lichen is a student research project. It has not been audited, and it should not
protect anything real. This document states precisely what it defends against,
what it does not, and why each choice was made.

## What Lichen is

A file transfer protocol between two constrained devices:

- **ML-KEM-512** (FIPS 203) establishes a shared secret. NIST security category 1.
- **HKDF-SHA256** derives an AES-256 key from that secret, with domain separation.
- **AES-256-GCM** encrypts the payload and authenticates it together with the header.
- **SHA-256** proves the recovered file is byte-identical to the source.

## Threat model

### Defended against

**A passive eavesdropper, including one with a quantum computer.**
This is the whole point. An attacker who records the entire exchange today and
stores it cannot recover the plaintext later, because ML-KEM's security does not
rest on factoring or discrete logarithms. This is the harvest-now-decrypt-later
threat that NIST IR 8547 sets a 2030 deprecation deadline for.

**An active attacker who modifies ciphertext in flight.**
Every byte of the container, including the nonce and the declared length, is
covered by the GCM tag. Any modification yields `AuthenticationFailed`. The
fault-injection matrix in `lichen fault` demonstrates each case.

**An attacker probing for a decryption-failure oracle.**
ML-KEM uses implicit rejection: a corrupted ciphertext produces a different
shared secret rather than an error. The API has no way to report "decapsulation
failed", so there is nothing to probe. Detection happens only at the GCM tag.

**Timing-based key recovery.**
All secret comparisons use `subtle`'s constant-time primitives. `lichen-ct`
tests decapsulation, tag verification, digest comparison and sealing with the
dudect method; see the limitations below for what that does and does not prove.

### NOT defended against

**An active man-in-the-middle. This is the largest gap.**

The handshake is unauthenticated. An attacker positioned between the two devices
can substitute their own encapsulation key, complete a session with each side
separately, and read and modify everything. Nothing in the current protocol
detects this.

Lichen is therefore secure against a *passive* quantum adversary and an attacker
who can only corrupt packets, not against one who can inject them at handshake
time. Closing this requires authenticating the encapsulation key, with ML-DSA
signatures over a provisioned identity key or with a pre-shared secret
established out of band. That is the first item of future work, not an
afterthought.

**Replay of a complete session.** An attacker who records a full handshake and
container can replay it. The receiver has no record of past sessions.

**Compromise of either device.** The decapsulation key lives in RAM. Anyone with
physical access, a debugger, or code execution on the node has it.

**Power and electromagnetic side channels.** Not tested, not mitigated. See below.

**Traffic analysis.** Message sizes and timing are visible. A 4 KB file looks
like a 4 KB file.

## Known limitations

**The ML-KEM implementation is unaudited.** The `ml-kem` crate's own
documentation states: "This implementation has never been independently audited!
USE AT YOUR OWN RISK!" It is validated against NIST's ACVP vectors here, which
proves correctness against the specification, not resistance to implementation
attacks.

**Constant-time testing covers timing only, on the host CPU.** `lichen-ct`
measures wall-clock timing on an x86-64 host. It says nothing about power
consumption, electromagnetic emission, or cache behaviour, and host timing is
not ESP32-S3 timing. A clean result means "no timing-channel bug was detected in
this build at this sample count", not "side-channel resistant".

Quote results only from a long run:

    cargo run --release -p lichen-ct -- --continuous decapsulation

Read the `(5/tau)^2` column, which estimates how many samples are still needed.

**Why this matters: KyberSlash.** In 2024, two timing vulnerabilities were found
in several Kyber implementations, including the official reference code. The
cause was a secret-dependent division in `poly_tomsg` and `poly_compress`. On an
ARM Cortex-M4, a microcontroller in the same class as the ESP32-S3, full secret
keys were recovered in minutes. The work received the CHES 2025 best paper award.
A leaky division does not announce itself; only a statistical test finds one.
That is why `lichen-ct` exists.

**Randomness quality is the sharpest edge on the ESP32.** Espressif's
documentation states that the hardware RNG produces true random numbers only
when the RF subsystem is active or the SAR ADC entropy source is explicitly
enabled; otherwise its output "should be considered as pseudo-random only".
ML-KEM key generation from a weak seed is catastrophic and silent: the secret key
becomes recoverable, and nothing about the exchange looks wrong. Firmware must
use `Trng`, not `Rng`. This is a more dangerous failure than any side channel
discussed above.

**Nonces are safe only because session keys are ephemeral.** The counter restarts
at zero on reboot. That is sound only because every session derives a fresh key
from a fresh ML-KEM handshake. Caching a session key across reboots would repeat
nonces under one key, which hands an attacker the GHASH subkey and allows
arbitrary forgery. The counter never wraps; exhaustion is an error.

**Maximum file size is about 62 KB** at ESP-NOW v1's 250-byte MTU, set by the
256-fragment reassembly limit rather than by memory or by the cryptography. Run
`lichen fragment` for the exact figures at a given MTU.

**No forward secrecy beyond the session.** Each session has an independent key,
so compromising one does not expose another. There is no ratcheting within a
session.

## Reporting

This is a research project with no deployment. Open an issue.

## References

- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards
- Bernstein et al., KyberSlash: exploiting secret-dependent division timings in
  Kyber implementations, CHES 2025
- Reparaz, Balasch, Verbauwhede, Dude, is my code constant time?, DATE 2017
