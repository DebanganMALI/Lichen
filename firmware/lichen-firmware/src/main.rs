#![no_std]
#![no_main]

use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    main,
    rng::{Trng, TrngSource},
    time::Instant,
    tsens::{self, TemperatureSensor},
};
use esp_println::println;
use lichen_core::{
    container_len, digest, digests_match, InitiatorSession, Psk, ResponderSession, DIGEST_LEN,
    KEM_CT_LEN, KEM_EK_LEN,
};

esp_bootloader_esp_idf::esp_app_desc!();

const PAYLOAD: usize = 1024;
const CONTAINER: usize = container_len(PAYLOAD);

struct Buffers {
    tx: [u8; PAYLOAD],
    sealed: [u8; CONTAINER],
    rx: [u8; PAYLOAD],
}

#[main]
fn main() -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // Dropping this reverts the SAR ADC entropy source, so it has to outlive every Trng.
    let _entropy = TrngSource::new(peripherals.RNG, peripherals.ADC1);

    let Ok(mut rng) = Trng::try_new() else {
        println!();
        println!("FATAL: hardware entropy source unavailable.");
        println!("An ML-KEM key drawn from a pseudo-random seed is recoverable and looks");
        println!("no different from a sound one, so this firmware will not start.");
        loop {}
    };

    let psk = identity(&mut rng);

    let mut tsens = TemperatureSensor::new(peripherals.TSENS, tsens::Config::default()).ok();
    let calibration = tsens
        .as_mut()
        .map(|s| s.get_temperature().to_celsius().is_some());

    let mut buf = Buffers {
        tx: [0; PAYLOAD],
        sealed: [0; CONTAINER],
        rx: [0; PAYLOAD],
    };
    for (i, b) in buf.tx.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let source = digest(&buf.tx);

    println!();
    println!("Lichen, ML-KEM-512 and AES-256-GCM, authenticated by pre-shared key");
    println!("payload {PAYLOAD} B, container {CONTAINER} B");
    println!("public key {KEM_EK_LEN} B, KEM ciphertext {KEM_CT_LEN} B");
    if cfg!(feature = "provisioned") {
        println!("identity: key compiled in from LICHEN_PSK");
    } else {
        println!("identity: key drawn at boot, loopback only, never for two boards");
    }
    match calibration {
        Some(true) => println!("die temperature from factory calibration"),
        Some(false) => println!("die temperature uncalibrated, absolute value approximate"),
        None => println!("die temperature sensor unavailable, die_c reads nan"),
    }
    println!();
    println!("cycle,keygen_us,encap_us,decap_us,seal_us,open_us,die_c,bytes,ok");

    let mut cycle: u32 = 0;
    loop {
        cycle += 1;
        run(cycle, &mut rng, &psk, tsens.as_mut(), &source, &mut buf);
    }
}

/// The identity key, from the build environment.
///
/// A missing or malformed LICHEN_PSK stops the build. A board that silently
/// came up with the wrong key would look healthy and talk to nobody.
#[cfg(feature = "provisioned")]
fn identity(_rng: &mut Trng) -> Psk {
    Psk::new(lichen_core::psk_from_hex(env!(
        "LICHEN_PSK",
        "LICHEN_PSK is not set. Run `lichen provision` and export it."
    )))
}

/// Both roles live in one process here, so a key drawn at boot is correct and
/// leaks nothing. Two boards need `--features provisioned` instead.
#[cfg(not(feature = "provisioned"))]
fn identity(rng: &mut Trng) -> Psk {
    Psk::generate(rng)
}

fn run(
    cycle: u32,
    rng: &mut Trng,
    psk: &Psk,
    tsens: Option<&mut TemperatureSensor<'_>>,
    source: &[u8; DIGEST_LEN],
    buf: &mut Buffers,
) {
    let t = Instant::now();
    let (mut initiator, ek) = InitiatorSession::start(rng);
    let keygen = t.elapsed().as_micros();

    let t = Instant::now();
    let (responder, ct) = match ResponderSession::accept(rng, psk, &ek) {
        Ok(v) => v,
        Err(e) => {
            println!("cycle {cycle} aborted, encapsulation rejected the key: {e}");
            return;
        }
    };
    let encap = t.elapsed().as_micros();

    let t = Instant::now();
    initiator.accept_ciphertext(psk, &ct);
    let decap = t.elapsed().as_micros();

    let t = Instant::now();
    let sealed = match initiator.seal_next(&buf.tx, &mut buf.sealed) {
        Ok(n) => n,
        Err(e) => {
            println!("cycle {cycle} aborted, seal failed: {e}");
            return;
        }
    };
    let seal = t.elapsed().as_micros();

    let t = Instant::now();
    let opened = match responder.open_into(&buf.sealed[..sealed], &mut buf.rx) {
        Ok(n) => n,
        Err(e) => {
            println!("cycle {cycle} aborted, open failed: {e}");
            return;
        }
    };
    let open = t.elapsed().as_micros();

    let ok = digests_match(source, &digest(&buf.rx[..opened]));
    let die = match tsens {
        Some(s) => {
            let reading = s.get_temperature();
            reading
                .to_celsius()
                .unwrap_or_else(|| reading.to_uncalibrated_celsius())
        }
        None => f32::NAN,
    };

    println!("{cycle},{keygen},{encap},{decap},{seal},{open},{die:.2},{sealed},{ok}");

    if !ok {
        println!("cycle {cycle}: recovered payload did not match the source");
    }
}
