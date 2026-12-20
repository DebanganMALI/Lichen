use lichen_core::{
    container_len, Error, Fragmenter, Reassembler, ESP_NOW_V1_MTU, FRAG_HEADER_LEN, HEADER_LEN,
    KEM_CT_LEN, KEM_EK_LEN, MAX_FRAGMENTS, TAG_LEN,
};

pub fn run(mtu: usize) -> Result<(), Error> {
    println!("Lichen fragmentation at MTU {mtu} (ESP-NOW v1 is {ESP_NOW_V1_MTU})\n");
    let per_frag = mtu - FRAG_HEADER_LEN;
    let ceiling = MAX_FRAGMENTS * per_frag;

    println!("  payload per fragment  {per_frag} bytes");
    println!("  fragment limit        {MAX_FRAGMENTS}");
    println!("  largest message       {ceiling} bytes");
    println!(
        "  largest file payload  {} bytes",
        ceiling - HEADER_LEN - TAG_LEN
    );
    println!();
    println!("  {:<28} {:>7} {:>11}", "message", "bytes", "fragments");
    println!("  {:-<28} {:->7} {:->11}", "", "", "");

    let cases = [
        ("ML-KEM-512 public key", KEM_EK_LEN),
        ("ML-KEM-512 ciphertext", KEM_CT_LEN),
        ("container, 1 KiB payload", container_len(1024)),
        ("container, 16 KiB payload", container_len(16384)),
        ("container, 64 KiB payload", container_len(65536)),
    ];

    for (label, len) in cases {
        let data = vec![0u8; len];
        match Fragmenter::new(&data, 0, mtu) {
            Ok(f) => println!("  {label:<28} {len:>7} {:>11}", f.total()),
            Err(_) => println!(
                "  {label:<28} {len:>7} {:>11}",
                format!("over {MAX_FRAGMENTS}")
            ),
        }
    }

    println!();
    verify_round_trip(mtu)?;
    Ok(())
}

fn verify_round_trip(mtu: usize) -> Result<(), Error> {
    let data: Vec<u8> = (0..KEM_EK_LEN).map(|i| (i % 251) as u8).collect();
    let mut f = Fragmenter::new(&data, 1, mtu)?;
    let mut frags = Vec::new();
    let mut buf = vec![0u8; mtu];
    while let Some(r) = f.next_into(&mut buf) {
        frags.push(buf[..r?].to_vec());
    }

    // Deliver in reverse, the order that breaks a receiver which infers offsets.
    let mut r = Reassembler::<8192>::new();
    let mut done = None;
    for frag in frags.iter().rev() {
        if let Some(msg) = r.push(frag)? {
            done = Some(msg.to_vec());
        }
    }

    println!(
        "  reverse-order reassembly of a public key: {}",
        if done.as_deref() == Some(data.as_slice()) {
            "exact"
        } else {
            "MISMATCH"
        }
    );
    Ok(())
}
