use lichen_core::{Error, Psk, PSK_LEN};

use crate::rng::OsRng;

pub fn run() -> Result<(), Error> {
    let mut rng = OsRng;
    let psk = Psk::generate(&mut rng);
    let hex = crate::session::hex(psk.expose());

    eprintln!("A new 32-byte identity key. Both boards need this one value and");
    eprintln!("nothing else needs it ever.");
    eprintln!();
    eprintln!("  bash         export LICHEN_PSK={hex}");
    eprintln!("  PowerShell   $env:LICHEN_PSK = \"{hex}\"");
    eprintln!();
    eprintln!("Then build each board with the key compiled in:");
    eprintln!();
    eprintln!("  cargo build --release --features provisioned");
    eprintln!();
    eprintln!("Carry it between the two machines by hand, or over a channel that is");
    eprintln!("already secure. Sending it over the radio it is meant to protect, or");
    eprintln!("committing it, or pasting it into a chat, makes every session readable");
    eprintln!("to whoever saw it. There is no recovery from that short of generating");
    eprintln!("a new key and reflashing both boards.");
    eprintln!();
    eprintln!("Lichen does not store this anywhere. If you lose it, generate another");
    eprintln!("and reflash; if you suspect it leaked, do the same immediately.");

    // The key itself on stdout alone, so it can be piped without the advice.
    println!("{hex}");
    debug_assert_eq!(hex.len(), PSK_LEN * 2);
    Ok(())
}
