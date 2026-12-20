use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Output buffer smaller than the result.
    BufferTooSmall,
    /// Container shorter than a header, or its length field disagrees with its size.
    MalformedContainer,
    BadMagic,
    BadVersion,
    /// GCM tag did not verify. Covers a tampered payload, a tampered header, and a
    /// wrong key arising from a corrupted ML-KEM ciphertext. Callers cannot tell
    /// these apart, by design.
    AuthenticationFailed,
    /// Encapsulation key bytes are not a valid ML-KEM-512 key.
    InvalidKey,
    /// The nonce counter is spent. Renegotiate rather than reuse one.
    NonceExhausted,
    /// Too long for the wire format to address.
    MessageTooLong,
    /// The handshake has not completed, so no session key exists yet.
    NotReady,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Error::BufferTooSmall => "output buffer too small",
            Error::MalformedContainer => "malformed container",
            Error::BadMagic => "bad magic",
            Error::BadVersion => "unsupported version",
            Error::AuthenticationFailed => "authentication failed",
            Error::InvalidKey => "invalid encapsulation key",
            Error::NonceExhausted => "nonce sequence exhausted",
            Error::MessageTooLong => "message too long to fragment",
            Error::NotReady => "handshake not complete",
        };
        f.write_str(s)
    }
}

impl core::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;
