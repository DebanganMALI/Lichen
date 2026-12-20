#![no_std]
#![no_main]

mod rng;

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
    container_len, digest, digests_match, InitiatorSession, ResponderSession, KEM_CT_LEN,
    KEM_EK_LEN,
};

use crate::rng::HwRng;

const PAYLOAD: usize = 1024;
const CONTAINER: usize = container_len(PAYLOAD);

static mut TX: [u8; PAYLOAD] = [0; PAYLOAD];
static mut SEALED: [u8; CONTAINER] = [0; CONTAINER];
static mut RX: [u8; PAYLOAD] = [0; PAYLOAD];

#[main]
fn main() -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // Must outlive every Trng handle. Dropping it disables the entropy source.
    let _entropy = TrngSource::new(peripherals.RNG, peripherals.ADC1);

    let Ok(trng) = Trng::try_new() else {
        println!();
        println!("FATAL: hardware entropy source unavailable.");
        println!("ML-KEM key generation from a pseudo-random seed is recoverable.");
        println!("Refusing to run.");
        loop {}
    };
    let mut rng = HwRng(trng);

    let mut tsens = TemperatureSensor::new(peripherals.TSENS, tsens::Config::default()).ok();
    if tsens.is_none() {
        println!("warning: temperature sensor unavailable, die_c will read nan");
    }

    println!();
    println!("Lichen, ESP32-S3, ML-KEM-512 + AES-256-GCM");
    println!("payload {PAYLOAD} B, container {CONTAINER} B");
    println!("cycle,keygen_us,encap_us,decap_us,seal_us,open_us,die_c,bytes,ok");

    let tx = unsafe { &mut *core::ptr::addr_of_mut!(TX) };
    for (i, b) in tx.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let source = digest(tx);

    let mut cycle: u32 = 0;
    loop {
        cycle += 1;
        run(cycle, &mut rng, tsens.as_mut(), &source);
    }
}

fn run(cycle: u32, rng: &mut HwRng, tsens: Option<&mut TemperatureSensor<'_>>, source: &[u8; 32]) {
    let tx = unsafe { &*core::ptr::addr_of!(TX) };
    let sealed = unsafe { &mut *core::ptr::addr_of_mut!(SEALED) };
    let rx = unsafe { &mut *core::ptr::addr_of_mut!(RX) };

    let t = Instant::now();
    let (mut initiator, ek) = InitiatorSession::start(rng);
    let keygen = t.elapsed().as_micros();

    let t = Instant::now();
    let (responder, ct) = match ResponderSession::accept(rng, &ek) {
        Ok(v) => v,
        Err(e) => {
            println!("cycle {cycle}: encapsulation refused the key: {e:?}");
            return;
        }
    };
    let encap = t.elapsed().as_micros();

    let t = Instant::now();
    initiator.accept_ciphertext(&ct);
    let decap = t.elapsed().as_micros();

    let t = Instant::now();
    let n = match initiator.seal_next(tx, sealed) {
        Ok(n) => n,
        Err(e) => {
            println!("cycle {cycle}: seal failed: {e:?}");
            return;
        }
    };
    let seal = t.elapsed().as_micros();

    let t = Instant::now();
    let m = match responder.open_into(&sealed[..n], rx) {
        Ok(m) => m,
        Err(e) => {
            println!("cycle {cycle}: open failed: {e:?}");
            return;
        }
    };
    let open = t.elapsed().as_micros();

    let ok = digests_match(source, &digest(&rx[..m]));
    let die = tsens
        .and_then(|s| s.get_temperature().to_celsius())
        .unwrap_or(f32::NAN);

    println!("{cycle},{keygen},{encap},{decap},{seal},{open},{die:.2},{n},{ok}");

    if cycle == 1 {
        println!();
        println!("  public key   {KEM_EK_LEN} B");
        println!("  ciphertext   {KEM_CT_LEN} B");
        println!("  container    {n} B, overhead {} B", n - m);
        println!("  recovered    {m} B, byte exact {ok}");
        println!();
    }

    if !ok {
        println!("cycle {cycle}: RECOVERED PAYLOAD DID NOT MATCH THE SOURCE");
    }
}
