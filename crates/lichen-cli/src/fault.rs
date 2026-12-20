use lichen_core::{container_len, Error, InitiatorSession, ResponderSession, HEADER_LEN};

use crate::rng::OsRng;

const MSG: &[u8] = b"Lichen fault injection matrix";

pub fn run() -> Result<(), Error> {
    let mut rng = OsRng;
    let (mut initiator, ek) = InitiatorSession::start(&mut rng);
    let (responder, ct) = ResponderSession::accept(&mut rng, &ek)?;
    initiator.accept_ciphertext(&ct);

    let mut buf = vec![0u8; container_len(MSG.len())];
    let n = initiator.seal_next(MSG, &mut buf)?;
    buf.truncate(n);

    println!("Lichen fault injection\n");
    println!("  {:<34} result", "fault");
    println!("  {:-<34} {:-<24}", "", "");

    report("untouched", &responder, &buf);

    report("payload bit flipped", &responder, &flip(&buf, HEADER_LEN));
    report("tag bit flipped", &responder, &flip(&buf, n - 1));
    report("nonce bit flipped", &responder, &flip(&buf, 6));
    report("magic bit flipped", &responder, &flip(&buf, 0));
    report("version changed", &responder, &flip(&buf, 4));
    report("truncated by 4 bytes", &responder, &buf[..n - 4]);
    report("header only", &responder, &buf[..HEADER_LEN]);

    // Implicit rejection: a corrupted handshake ciphertext is never reported by
    // decapsulation, only by the tag that the resulting key fails to verify.
    let mut rng = OsRng;
    let (mut a, ek2) = InitiatorSession::start(&mut rng);
    let (b, mut ct2) = ResponderSession::accept(&mut rng, &ek2)?;
    ct2[100] ^= 0x01;
    a.accept_ciphertext(&ct2);

    let mut c2 = vec![0u8; container_len(MSG.len())];
    let n2 = a.seal_next(MSG, &mut c2)?;
    c2.truncate(n2);

    println!();
    println!("  ML-KEM ciphertext bit flipped");
    println!("    decapsulation returned   no error (FIPS 203 implicit rejection)");
    println!("    handshake reported       ready: {}", a.is_ready());
    let mut out = vec![0u8; MSG.len()];
    println!(
        "    open()                   {:?}",
        b.open_into(&c2, &mut out).unwrap_err()
    );

    Ok(())
}

fn flip(buf: &[u8], at: usize) -> Vec<u8> {
    let mut v = buf.to_vec();
    v[at] ^= 0x01;
    v
}

fn report(label: &str, responder: &ResponderSession, container: &[u8]) {
    let mut out = vec![0u8; 256];
    let verdict = match responder.open_into(container, &mut out) {
        Ok(n) => format!("opened, {n} bytes"),
        Err(e) => format!("{e:?}"),
    };
    println!("  {label:<34} {verdict}");
}
