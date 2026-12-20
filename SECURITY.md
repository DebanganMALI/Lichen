# Security

Lichen is a student research project. It has not been audited, and it should not
protect anything real. This document states precisely what it defends against,
what it does not, and why each choice was made.

## What Lichen is

A file transfer protocol between two constrained devices:

- **ML-KEM-512** (FIPS 203) establishes a shared secret. NIST security category 1.
- **A 32-byte pre-shared key**, provisioned out of band, supplies identity.
- **HKDF-SHA256** derives an AES-256 key from the shared secret salted with the
  PSK, with domain separation and the handshake transcript folded in.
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

**An active man-in-the-middle.**
The handshake is authenticated by a pre-shared key, mixed in as the HKDF salt.
An attacker who substitutes his own encapsulation key completes the exchange
with each side quite happily and derives a session key neither of them holds,
so every container he relays fails to open. The handshake transcript, a hash
over the magic, the version, the encapsulation key and the KEM ciphertext, is
folded into derivation as well, so altering, replaying or splicing any
handshake message changes the key on both sides.

Note what this does not do. There is no failure reported at the handshake: a
wrong PSK, a tampered ciphertext and an interposed attacker all look identical,
and all surface as `AuthenticationFailed` when a container is opened. That is
deliberate, and the same reasoning as ML-KEM's implicit rejection. Telling an
attacker which part of his guess was wrong is telling him how to guess better.

**Timing-based key recovery.**
All secret comparisons use `subtle`'s constant-time primitives. `lichen-ct`
tests decapsulation, tag verification, digest comparison and sealing with the
dudect method; see the limitations below for what that does and does not prove.

### NOT defended against

**An attacker who holds the pre-shared key.** Everything below assumes he does
not. A node that leaks its PSK offers an attacker every session it will ever
have with that peer, and the PSK is only as good as the channel it was
provisioned over.

**Replay by a responder that repeats its randomness.** A full recorded exchange
no longer opens against a healthy responder, because the responder draws fresh
randomness for every handshake, its ciphertext differs, and the transcript binds
the session key to it. But that rests on the responder's generator rather than
on bookkeeping: Lichen keeps no record of past sessions, so a responder whose
RNG repeats is replayable. This is one more reason the firmware refuses to start
without a real entropy source.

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

**Pre-shared keys do not scale, and that is a real limit.** Identity here is
symmetric: every pair of nodes needs its own key, so N nodes need N(N-1)/2 of
them, and a compromised node exposes every link it had. There is no revocation,
no rotation and no way for a node to prove its identity to a party it has never
met. A group larger than a handful of devices wants asymmetric identity instead,
which for a post-quantum design means ML-DSA (FIPS 204) signatures over the
transcript. That is the next piece of work, and it is a replacement for this
mechanism rather than an addition to it.

**Provisioning is out of scope and is the weak link.** Lichen says how to use a
PSK, not how to get one onto two devices safely. A key typed into a build
script, committed to a repository or sent over the same radio it is meant to
protect is worth nothing.

**No forward secrecy beyond the session.** Each session has an independent key,
so compromising one does not expose another. There is no ratcheting within a
session.

## Relationship to post-quantum TLS

The internet's answer to the same threat is [RFC 10024][rfc10024], published in
August 2026, which standardises post-quantum key agreement for TLS 1.3. It is
worth comparing against, because a reader who knows it will ask why Lichen
looks different.

RFC 10024 defines three groups, X25519MLKEM768, SecP256r1MLKEM768 and
SecP384r1MLKEM1024, and every one of them is **hybrid**: ML-KEM paired with a
classical elliptic-curve exchange. There is no pure ML-KEM group in the
standard. The reason given is the combiner property, quoted from RFC 9954:
security holds "as long as at least one of the component algorithms remains
secure, even if the others are compromised."

Lichen has that property too, by a different route. Key derivation takes the
pre-shared key as HKDF salt and the ML-KEM shared secret as input key material,
so an attacker who breaks ML-KEM still needs the PSK and one who steals the PSK
still needs the KEM secret. Where TLS combines a post-quantum KEM with a
classical curve, Lichen combines a post-quantum KEM with a symmetric secret. In
one respect that is stronger: X25519 falls to a quantum computer and a 32-byte
symmetric key does not.

**In one respect it is weaker, and the difference matters.** X25519 is
ephemeral, so TLS gets forward secrecy from both halves of its combiner. The
PSK is long-term and static. An attacker who records traffic now, later breaks
ML-KEM, *and* later obtains the PSK can read those past sessions. Either
compromise alone leaves him with nothing; both together do not. Moving to
ML-DSA identity would not fix this on its own, and an ephemeral classical
contribution would.

TLS itself cannot be used here. It needs a reliable ordered stream, so TCP, so
IP, so Wi-Fi association and a router, which is exactly the infrastructure
ESP-NOW exists to avoid. The constrained-device equivalent of TLS is EDHOC, and
Lichen is closer in spirit to that.

One more parallel is worth stating. A 2026 measurement study found roughly half
of surveyed domains supporting hybrid post-quantum key exchange and none at all
using post-quantum certificates. Key exchange has moved; authentication has
not. Lichen is in precisely that position, for the same reason, at a different
scale.

[rfc10024]: https://datatracker.ietf.org/doc/rfc10024/

## Reporting

This is a research project with no deployment. Open an issue.

## References

- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards
- Bernstein et al., KyberSlash: exploiting secret-dependent division timings in
  Kyber implementations, CHES 2025
- Reparaz, Balasch, Verbauwhede, Dude, is my code constant time?, DATE 2017
