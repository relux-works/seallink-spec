// Real reqwest (rustls) client: prints status, length, sha256, url for each argv URL.
use sha2::{Digest, Sha256};
fn main() {
    let c = reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(120)).build().unwrap();
    for u in std::env::args().skip(1) {
        match c.get(&u).send() {
            Ok(r) => {
                let st = r.status().as_u16();
                let b = r.bytes().unwrap_or_default();
                let h = Sha256::digest(&b);
                println!("{} {} {:x} {}", st, b.len(), h, u);
            }
            Err(e) => println!("ERR {} {}", u, e),
        }
    }
}
