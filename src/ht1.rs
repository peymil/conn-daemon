//! HT1 tunnel crypto (see PROTOCOL.md): X25519 static+ephemeral handshake (forward secret),
//! then XChaCha20-Poly1305 frames with in-order counter nonces.

use anyhow::{anyhow, bail, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub const MSG1: u8 = 0x01;
pub const MSG2: u8 = 0x02;
const SALT_INIT: &[u8] = b"conn-ht1-init";
const SALT: &[u8] = b"conn-ht1";

pub fn host_id(static_pub: &[u8; 32]) -> String {
    let h = Sha256::digest(static_pub);
    h.iter().map(|b| format!("{b:02x}")).collect::<String>()[..20].to_string()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex32(s: &str) -> Result<[u8; 32]> {
    if s.len() != 64 {
        bail!("bad key length");
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

fn nonce(n: u64) -> XNonce {
    let mut b = [0u8; 24];
    b[..8].copy_from_slice(&n.to_le_bytes());
    XNonce::from(b)
}

fn cipher(k: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&Key::from(*k))
}

fn hkdf<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut out).expect("hkdf length");
    out
}

/// One direction of an established tunnel.
pub struct Half {
    aead: XChaCha20Poly1305,
    counter: u64,
}

impl Half {
    fn new(k: &[u8; 32], start: u64) -> Self {
        Half { aead: cipher(k), counter: start }
    }
    pub fn seal(&mut self, pt: &[u8]) -> Vec<u8> {
        let ct = self.aead.encrypt(&nonce(self.counter), pt).expect("seal");
        self.counter += 1;
        ct
    }
    pub fn open(&mut self, ct: &[u8]) -> Result<Vec<u8>> {
        let pt = self.aead.decrypt(&nonce(self.counter), ct).map_err(|_| anyhow!("frame failed to open"))?;
        self.counter += 1;
        Ok(pt)
    }
}

/// What the host learned from msg1.
pub struct Accepted {
    pub client_static: [u8; 32],
    pub client_eph: [u8; 32],
    pub ts_ms: u64,
    /// host → client direction (counter already at 1, msg2 used 0)
    pub tx: Half,
    /// client → host direction
    pub rx: Half,
    h_eph_pub: [u8; 32],
    k_h2c: [u8; 32],
}

impl Accepted {
    /// Build msg2 with the welcome JSON sealed under nonce 0.
    pub fn msg2(&self, welcome: &[u8]) -> Vec<u8> {
        let ct = cipher(&self.k_h2c)
            .encrypt(&nonce(0), Payload { msg: welcome, aad: &self.h_eph_pub })
            .expect("seal");
        let mut out = vec![MSG2];
        out.extend_from_slice(&self.h_eph_pub);
        out.extend_from_slice(&ct);
        out
    }
}

/// Host side: open msg1 with the host static key.
pub fn host_accept(host: &StaticSecret, msg1: &[u8]) -> Result<Accepted> {
    if msg1.len() < 1 + 32 + 24 + 40 + 16 || msg1[0] != MSG1 {
        bail!("not an HT1 hello");
    }
    let c_eph: [u8; 32] = msg1[1..33].try_into()?;
    let n: [u8; 24] = msg1[33..57].try_into()?;
    let h_static_pub = PublicKey::from(host).to_bytes();
    let es = host.diffie_hellman(&PublicKey::from(c_eph)).to_bytes();
    let k_init: [u8; 32] = hkdf(SALT_INIT, &es, &[c_eph.as_slice(), &h_static_pub].concat());
    let pt = cipher(&k_init)
        .decrypt(&XNonce::from(n), Payload { msg: &msg1[57..], aad: &c_eph })
        .map_err(|_| anyhow!("hello failed to open"))?;
    if pt.len() != 40 {
        bail!("bad hello");
    }
    let client_static: [u8; 32] = pt[..32].try_into()?;
    let ts_ms = u64::from_le_bytes(pt[32..40].try_into()?);

    let h_eph = StaticSecret::random();
    let h_eph_pub = PublicKey::from(&h_eph).to_bytes();
    let ee = h_eph.diffie_hellman(&PublicKey::from(c_eph)).to_bytes();
    let se = h_eph.diffie_hellman(&PublicKey::from(client_static)).to_bytes();
    let okm: [u8; 64] = hkdf(
        SALT,
        &[ee, es, se].concat(),
        &[c_eph.as_slice(), &h_eph_pub, &client_static, &h_static_pub].concat(),
    );
    let k_c2h: [u8; 32] = okm[..32].try_into()?;
    let k_h2c: [u8; 32] = okm[32..].try_into()?;
    Ok(Accepted { client_static, client_eph: c_eph, ts_ms, tx: Half::new(&k_h2c, 1), rx: Half::new(&k_c2h, 0), h_eph_pub, k_h2c })
}

/// Client side (tests and cross-implementation checks): returns msg1 and a finisher for msg2.
#[cfg_attr(not(test), allow(dead_code))]
pub struct ClientHello {
    c_static: StaticSecret,
    c_eph: StaticSecret,
    h_static_pub: [u8; 32],
}

#[cfg_attr(not(test), allow(dead_code))]
impl ClientHello {
    pub fn new(c_static: StaticSecret, h_static_pub: [u8; 32], ts_ms: u64) -> (Self, Vec<u8>) {
        let c_eph = StaticSecret::random();
        let c_eph_pub = PublicKey::from(&c_eph).to_bytes();
        let es = c_eph.diffie_hellman(&PublicKey::from(h_static_pub)).to_bytes();
        let k_init: [u8; 32] = hkdf(SALT_INIT, &es, &[c_eph_pub.as_slice(), &h_static_pub].concat());
        let mut n = [0u8; 24];
        rand::fill(&mut n);
        let mut pt = PublicKey::from(&c_static).to_bytes().to_vec();
        pt.extend_from_slice(&ts_ms.to_le_bytes());
        let ct = cipher(&k_init).encrypt(&XNonce::from(n), Payload { msg: &pt, aad: &c_eph_pub }).expect("seal");
        let mut msg1 = vec![MSG1];
        msg1.extend_from_slice(&c_eph_pub);
        msg1.extend_from_slice(&n);
        msg1.extend_from_slice(&ct);
        (ClientHello { c_static, c_eph, h_static_pub }, msg1)
    }

    /// Returns (tx c→h, rx h→c, welcome json).
    pub fn finish(self, msg2: &[u8]) -> Result<(Half, Half, Vec<u8>)> {
        if msg2.len() < 1 + 32 + 16 || msg2[0] != MSG2 {
            bail!("not an HT1 welcome");
        }
        let h_eph: [u8; 32] = msg2[1..33].try_into()?;
        let c_eph_pub = PublicKey::from(&self.c_eph).to_bytes();
        let c_static_pub = PublicKey::from(&self.c_static).to_bytes();
        let ee = self.c_eph.diffie_hellman(&PublicKey::from(h_eph)).to_bytes();
        let es = self.c_eph.diffie_hellman(&PublicKey::from(self.h_static_pub)).to_bytes();
        let se = self.c_static.diffie_hellman(&PublicKey::from(h_eph)).to_bytes();
        let okm: [u8; 64] = hkdf(
            SALT,
            &[ee, es, se].concat(),
            &[c_eph_pub.as_slice(), &h_eph, &c_static_pub, &self.h_static_pub].concat(),
        );
        let k_c2h: [u8; 32] = okm[..32].try_into()?;
        let k_h2c: [u8; 32] = okm[32..].try_into()?;
        let welcome = cipher(&k_h2c)
            .decrypt(&nonce(0), Payload { msg: &msg2[33..], aad: &h_eph })
            .map_err(|_| anyhow!("welcome failed to open: wrong host key"))?;
        Ok((Half::new(&k_c2h, 0), Half::new(&k_h2c, 1), welcome))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_frames() {
        let host = StaticSecret::random();
        let host_pub = PublicKey::from(&host).to_bytes();
        let dev = StaticSecret::random();
        let dev_pub = PublicKey::from(&dev).to_bytes();

        let (hello, msg1) = ClientHello::new(dev, host_pub, 42);
        let mut acc = host_accept(&host, &msg1).unwrap();
        assert_eq!(acc.client_static, dev_pub);
        assert_eq!(acc.ts_ms, 42);
        let msg2 = acc.msg2(b"{\"paired\":true}");
        let (mut ctx, mut crx, welcome) = hello.finish(&msg2).unwrap();
        assert_eq!(welcome, b"{\"paired\":true}");

        let f = ctx.seal(b"hello host");
        assert_eq!(acc.rx.open(&f).unwrap(), b"hello host");
        let g = acc.tx.seal(b"hello phone");
        assert_eq!(crx.open(&g).unwrap(), b"hello phone");
        // replaying a frame fails (counter moved on)
        assert!(acc.rx.open(&f).is_err());
    }

    #[test]
    fn wrong_host_key_fails() {
        let host = StaticSecret::random();
        let impostor = StaticSecret::random();
        let (_, msg1) = ClientHello::new(StaticSecret::random(), PublicKey::from(&host).to_bytes(), 0);
        assert!(host_accept(&impostor, &msg1).is_err());
    }

    #[test]
    fn tampered_frame_fails() {
        let host = StaticSecret::random();
        let (hello, msg1) = ClientHello::new(StaticSecret::random(), PublicKey::from(&host).to_bytes(), 0);
        let mut acc = host_accept(&host, &msg1).unwrap();
        let (mut ctx, _, _) = hello.finish(&acc.msg2(b"{}")).unwrap();
        let mut f = ctx.seal(b"x");
        f[0] ^= 1;
        assert!(acc.rx.open(&f).is_err());
    }
}
