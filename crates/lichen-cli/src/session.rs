use std::time::Instant;

use lichen_core::{
    container_len, digest, digests_match, Error, InitiatorSession, Psk, ResponderSession,
    KEM_CT_LEN, KEM_EK_LEN,
};

use crate::rng::OsRng;

pub fn run(size: usize) -> Result<(), Error> {
    let mut rng = OsRng;
    let psk = Psk::generate(&mut rng);
    let file: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let source = digest(&file);

    println!("Lichen session, {size} byte payload");
    println!("authenticated with a 32-byte pre-shared key\n");

    let t = Instant::now();
    let (mut initiator, ek) = InitiatorSession::start(&mut rng);
    let keygen = t.elapsed();

    let t = Instant::now();
    let (responder, ct) = ResponderSession::accept(&mut rng, &psk, &ek)?;
    let encap = t.elapsed();

    let t = Instant::now();
    initiator.accept_ciphertext(&psk, &ct);
    let decap = t.elapsed();

    let mut container = vec![0u8; container_len(file.len())];
    let t = Instant::now();
    let n = initiator.seal_next(&file, &mut container)?;
    let seal = t.elapsed();
    container.truncate(n);

    let mut out = vec![0u8; file.len()];
    let t = Instant::now();
    let m = responder.open_into(&container, &mut out)?;
    let open = t.elapsed();
    out.truncate(m);

    let recovered = digest(&out);

    println!("  phase                       bytes      time");
    println!("  ML-KEM-512 keygen        {KEM_EK_LEN:>8}  {keygen:>9.2?}");
    println!("  ML-KEM-512 encapsulate   {KEM_CT_LEN:>8}  {encap:>9.2?}");
    println!("  ML-KEM-512 decapsulate   {:>8}  {decap:>9.2?}", "-");
    println!("  AES-256-GCM seal         {n:>8}  {seal:>9.2?}");
    println!("  AES-256-GCM open         {m:>8}  {open:>9.2?}");
    println!();
    println!(
        "  handshake total          {:>8}  {:>9.2?}",
        "-",
        keygen + encap + decap
    );
    println!(
        "  container overhead       {:>8}  {:>9}",
        n - file.len(),
        ""
    );
    println!();
    println!("  SHA-256 source     {}", hex(&source));
    println!("  SHA-256 recovered  {}", hex(&recovered));
    println!(
        "  byte exact         {}",
        digests_match(&source, &recovered)
    );

    assert_eq!(out, file, "recovered payload must equal the source");
    Ok(())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
