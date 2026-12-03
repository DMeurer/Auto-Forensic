//! D1: SHA-256 of 4 MiB ranges of an image as af reads it, for comparison with a reference tool.
//! Usage: `cargo run -p af-host --example image_ranges IMAGE MIB...` prints `MIB<TAB>sha256`;
//! with no MIB it lists the image's volumes instead.

use af_core::bytes::Locator;
use sha2::{Digest, Sha256};
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let img = af_host::ewf::open_image(
        &[args[0].clone().into()],
        Locator::root("source.image", "x"),
    )
    .unwrap_or_else(|e| panic!("{}: {e}", args[0]));
    eprintln!("size {}", img.len());
    let mut out = std::io::stdout().lock();
    if args.len() == 1 {
        for v in af_host::volumes::list(std::sync::Arc::from(img))
            .expect("volumes")
            .volumes
        {
            writeln!(
                out,
                "{}\t{}\t{}\t{:?}\t{}",
                v.id, v.start, v.len, v.content, v.description
            )
            .expect("stdout");
        }
        return;
    }
    let mut buf = vec![0u8; 4 << 20];
    for mib in &args[1..] {
        let at: u64 = mib.parse::<u64>().expect("MiB offset") << 20;
        let n = img.read_at(at, &mut buf).expect("read");
        let hex: String = Sha256::digest(&buf[..n])
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        writeln!(out, "{mib}\t{hex}").expect("stdout");
    }
}
