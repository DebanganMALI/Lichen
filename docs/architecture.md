# Architecture

## Scope

Lichen moves one file from one microcontroller to another so that an adversary
who records the exchange today cannot read it once a cryptographically relevant
quantum computer exists. It establishes a key with ML-KEM-512, seals the file
with AES-256-GCM, fragments the result to fit a small radio, and verifies at the
far end that what came out is byte for byte what went in.

It is not a transport, a filesystem or a key management system. Identity is a
32-byte pre-shared key provisioned out of band; Lichen uses one but does not
distribute one. See [SECURITY.md](../SECURITY.md).

## Stages

Stage 1 runs both roles on one chip. There is no radio, so what it proves is the
cryptography, the memory budget, the per-operation timing and the thermal
behaviour under continuous load. This is what the firmware in
`firmware/lichen-firmware` does today, and what the Wokwi target simulates.

Stage 2 splits the roles across two boards over ESP-NOW. The protocol does not
change; `wire.rs` already fragments and reassembles for a 250-byte MTU, and the
two state machines in `session.rs` already assume they are talking to someone
else.

Stage 3 is measurement: repeated runs on real hardware, capturing the CSV the
firmware emits, to characterise timing, die temperature and failure rate.

## The exchange

```
  initiator                                            responder
      |                                                     |
      |  ML-KEM-512 keygen                                  |
      |  ---- encapsulation key, 800 B ------------------>  |
      |                                                     |  encapsulate
      |  <--- KEM ciphertext, 768 B ----------------------  |
      |  decapsulate                                        |
      |                                                     |
      |  both now hold the same 32-byte shared secret       |
      |                                                     |
      |  transcript = SHA-256(magic | version | ek | ct)    |
      |  key = HKDF-SHA256(salt = PSK,                      |
      |                    ikm  = shared secret,            |
      |                    info = label | transcript)       |
      |                                                     |
      |  ---- container: header | ciphertext | tag ------>  |
      |                                                     |  open, verify
      |                                                     |  SHA-256 compare
```

Both the 800-byte key and the 768-byte ciphertext exceed any small-radio MTU, so
each is fragmented on the way out and reassembled on the way in. On this scale
the cost of post-quantum cryptography is not computation, it is bytes on the air.

## Key establishment

ML-KEM-512 sits at NIST security category 1, which matches AES-128 against a
quantum adversary. Category 3 and 5 exist, but 512 is the right choice here
because the constraint is the radio, not the CPU: moving to ML-KEM-768 would
grow the public key from 800 to 1184 bytes and the ciphertext from 768 to 1088,
roughly half again as many fragments, for a security level this threat model
does not need.

Decapsulation never reports failure. FIPS 203 section 7.3 mandates implicit
rejection: a corrupted ciphertext yields a different shared secret rather than
an error. That is deliberate and worth preserving. An implementation that
returned an error instead would give an attacker a decryption-failure oracle,
and oracles of that kind have broken lattice schemes before. In Lichen the
mismatch surfaces one step later, as an authentication failure when the
container is opened, by which point the attacker has learned nothing about the
key.

## From shared secret to file key

The 32-byte shared secret is not used as a cipher key directly, and it is not
used alone. Three things go into HKDF-SHA256:

The pre-shared key is the salt. This is what supplies identity, which ML-KEM
cannot: the KEM establishes a secret with whoever is at the other end, and the
PSK decides whether that party is the one you meant. An attacker who interposes
himself completes the exchange perfectly well and derives a key nobody else
holds, so nothing he relays afterwards opens. Note the shape of the composition:
an eavesdropper who later breaks the KEM still needs the PSK, and an attacker
who steals the PSK still needs the KEM secret.

The shared secret is the input key material, as before.

The info string is the label `lichen/v1 aes-256-gcm file key` followed by the
transcript, a SHA-256 hash over the magic, the version, the encapsulation key
and the KEM ciphertext. Binding the transcript means the session key depends on
the exact bytes that crossed the link, so an attacker who alters, replays or
splices a handshake message changes the key at both ends rather than merely
corrupting one message.

Nothing in that chain can fail loudly. A wrong PSK, a tampered ciphertext and an
interposed attacker all produce a usable key that happens to be the wrong one,
and all surface identically as an authentication failure when a container is
opened. This is the same reasoning as ML-KEM's implicit rejection, applied one
layer up: an error that distinguishes between these cases is an oracle.

## The container

```
magic(4) | version(1) | nonce(12) | payload length(4, LE) | ciphertext | tag(16)
```

| Field | Bytes | Why it is there |
| --- | --- | --- |
| magic `LCN1` | 4 | reject foreign input before parsing it |
| version | 1 | a format change must be loud, not silent |
| nonce | 12 | the receiver cannot derive it, so it travels |
| payload length | 4 | sized before allocation, not after |
| tag | 16 | GCM authentication over header and ciphertext |

Total overhead is 37 bytes, independent of payload size.

The header is passed to GCM as associated data, so the nonce and the declared
length are covered by the tag. An attacker who edits either produces a container
that fails to open. On failure the output buffer is zeroed before the error
returns, so a caller that ignores the error still cannot read partial plaintext.

## Nonces

```
direction(1) | prefix(3) | counter(8, big endian)
```

GCM nonce reuse is catastrophic: two messages under one key and one nonce hand
an attacker the GHASH subkey and with it the ability to forge arbitrary
messages. The construction here makes reuse structurally impossible rather than
merely unlikely. The direction byte differs between the two ends, so the two
sides cannot collide with each other even though they share a key. The counter
is 64 bits and never wraps; `NonceSequence` returns `NonceExhausted` instead of
rolling over, because a sequence that wraps is a sequence that repeats.

## Fragmentation

A fragment is an 8-byte header and up to MTU minus 8 bytes of payload:

```
message id(2) | index(2) | total(2) | offset(2) | bytes
```

The offset is carried explicitly rather than computed as index times fragment
size. That is not redundancy. An 800-byte key at a 250-byte MTU splits into
242, 242, 242 and 74 bytes, and if the short final fragment arrives first, a
receiver that infers the stride from the first arrival places every subsequent
fragment at the wrong position and produces a silently corrupt buffer. The test
`the_short_final_fragment_may_arrive_first` exists because the first version of
this code had exactly that bug.

The reassembler tracks arrivals in a bitmap, so duplicates are idempotent and
out-of-order delivery is fine. With a 256-fragment window and a 250-byte MTU the
largest container is 61,952 bytes, which puts the file ceiling at 61,915 bytes.
That limit comes from the window, not from memory and not from the cryptography.

## The two roles

`InitiatorSession` holds the decapsulation key, and its session key is `None`
until a ciphertext arrives. Sealing before that point returns `NotReady` rather
than panicking. `ResponderSession` is simpler: it is constructed from the
initiator's public key and holds a session key from the moment it exists.

Neither role allocates. Buffers are passed in by the caller, which is what lets
the same code run unchanged on a host and on a microcontroller with no heap.

## Failure behaviour

`lichen-core` is `#![no_std]` and `#![forbid(unsafe_code)]`, and no path from
untrusted input reaches a panic. Every fallible operation returns `Error`.
Malformed input, a bad magic value, an unknown version, a short buffer, a failed
tag check and an exhausted nonce counter are all ordinary errors.

Comparisons that touch secrets are constant time. `digests_match` and the
session key and shared secret comparisons go through `subtle`, and secrets are
wrapped in `Zeroizing` so they are cleared when dropped.

## Budget

| Item | Size |
| --- | --- |
| pre-shared key | 32 B |
| encapsulation key | 800 B |
| decapsulation key, expanded | 1632 B |
| KEM ciphertext | 768 B |
| shared secret | 32 B |
| container overhead | 37 B |
| stage 1 firmware working set | about 3 KB of buffers |

ML-KEM-512 key generation wants roughly 4 KB of stack. That is the figure that
rules out an Arduino Uno, which has 2 KB of RAM in total, and it is comfortable
on an ESP32-S3 with 512 KB.

## Verification

Correctness rests on the NIST ACVP known-answer vectors for ML-KEM-512, checked
in `crates/lichen-core/tests/mlkem_kat.rs` and re-downloaded by CI on every push
so the committed file cannot drift from upstream. Timing behaviour is measured
by `lichen-ct` using the dudect method, a Welch t-test over two input
distributions, covering decapsulation, tag verification, digest comparison and
sealing. Absence of leakage is never proven; what the tests support is the
narrower claim that no secret-dependent timing was detected at the sample count
reached, and that power and electromagnetic side channels were not evaluated
at all.
