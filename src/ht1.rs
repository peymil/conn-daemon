//! HT1 tunnel crypto (see PROTOCOL.md, protocol 2).
//!
//! A Noise_IK handshake whose key exchange is hybrid: X25519 (static and ephemeral) plus an ephemeral
//! ML-KEM-768 key that the phone sends and the host encapsulates to. Every shared secret is mixed into
//! one chaining key, so session keys stay secret if either X25519 or ML-KEM holds. Frames use
//! ChaCha20-Poly1305 with in-order counter nonces.
//!
//! The phone implements the same state machine in TypeScript (conn-mobile/src/lib/ht1.ts). The two
//! must agree byte for byte; that was checked against a live connd (pairing and GET /v1/state), and
//! the `initiate`/`finish` pair below exercises the same code path in tests.

use anyhow::{anyhow, bail, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, Kem, KeyExport, MlKem768, TryKeyInit};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub const MSG1: u8 = 0x01;
pub const MSG2: u8 = 0x02;

/// Noise protocol name. Longer than 32 bytes, so the initial hash is SHA-256 of it.
const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519+MLKEM768_ChaChaPoly_SHA256";
/// Prologue: binds the handshake to HT1 protocol 2.
const PROLOGUE: &[u8] = b"conn-ht/2";
const EK_LEN: usize = 1184;
#[cfg_attr(not(test), allow(dead_code))]
const CT_LEN: usize = 1088;
/// msg1 = type ‖ e_pub ‖ kem_ek ‖ enc(s_pub) ‖ enc(timestamp)
const MSG1_LEN: usize = 1 + 32 + EK_LEN + 48 + 24;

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

fn aead_nonce(n: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_le_bytes());
    Nonce::from(b)
}

fn hkdf64(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(&[], &mut out).expect("hkdf length");
    out
}

/// Noise SymmetricState: chaining key, handshake hash, and the current AEAD key (if any).
struct Sym {
    ck: [u8; 32],
    h: [u8; 32],
    k: Option<[u8; 32]>,
    n: u64,
}

impl Sym {
    fn new() -> Self {
        let h = if PROTOCOL_NAME.len() <= 32 {
            let mut b = [0u8; 32];
            b[..PROTOCOL_NAME.len()].copy_from_slice(PROTOCOL_NAME);
            b
        } else {
            Sha256::digest(PROTOCOL_NAME).into()
        };
        let mut s = Sym { ck: h, h, k: None, n: 0 };
        s.mix_hash(PROLOGUE);
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut d = Sha256::new();
        d.update(self.h);
        d.update(data);
        self.h = d.finalize().into();
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let okm = hkdf64(&self.ck, ikm);
        self.ck = okm[..32].try_into().expect("32");
        self.k = Some(okm[32..].try_into().expect("32"));
        self.n = 0;
    }

    fn encrypt(&mut self, pt: &[u8]) -> Vec<u8> {
        let ct = match self.k {
            Some(k) => {
                let c = ChaCha20Poly1305::new(&Key::from(k))
                    .encrypt(&aead_nonce(self.n), Payload { msg: pt, aad: &self.h })
                    .expect("seal");
                self.n += 1;
                c
            }
            None => pt.to_vec(),
        };
        self.mix_hash(&ct);
        ct
    }

    fn decrypt(&mut self, ct: &[u8]) -> Result<Vec<u8>> {
        let pt = match self.k {
            Some(k) => {
                let p = ChaCha20Poly1305::new(&Key::from(k))
                    .decrypt(&aead_nonce(self.n), Payload { msg: ct, aad: &self.h })
                    .map_err(|_| anyhow!("handshake message failed to open"))?;
                self.n += 1;
                p
            }
            None => ct.to_vec(),
        };
        self.mix_hash(ct);
        Ok(pt)
    }

    /// Noise Split: (initiator → responder key, responder → initiator key).
    fn split(&self) -> ([u8; 32], [u8; 32]) {
        let okm = hkdf64(&self.ck, &[]);
        (okm[..32].try_into().expect("32"), okm[32..].try_into().expect("32"))
    }
}

/// One direction of an established tunnel.
pub struct Half {
    aead: ChaCha20Poly1305,
    counter: u64,
}

impl Half {
    fn new(k: &[u8; 32]) -> Self {
        Half { aead: ChaCha20Poly1305::new(&Key::from(*k)), counter: 0 }
    }
    pub fn seal(&mut self, pt: &[u8]) -> Vec<u8> {
        let ct = self.aead.encrypt(&aead_nonce(self.counter), pt).expect("seal");
        self.counter += 1;
        ct
    }
    pub fn open(&mut self, ct: &[u8]) -> Result<Vec<u8>> {
        let pt = self.aead.decrypt(&aead_nonce(self.counter), ct).map_err(|_| anyhow!("frame failed to open"))?;
        self.counter += 1;
        Ok(pt)
    }
}

/// Host side, after msg1 has been read but before msg2 is sent. Only `respond` completes the handshake.
pub struct Pending {
    st: Sym,
    kem_ek: Vec<u8>,
    e_i: [u8; 32],
    s_i: [u8; 32],
    pub client_static: [u8; 32],
    pub client_eph: [u8; 32],
    pub ts_ms: u64,
}

/// Host side: read msg1 with the host's static key. Fails if the host key is wrong.
pub fn host_read(host: &StaticSecret, msg1: &[u8]) -> Result<Pending> {
    if msg1.len() != MSG1_LEN || msg1[0] != MSG1 {
        bail!("not an HT1 hello");
    }
    let e_i: [u8; 32] = msg1[1..33].try_into()?;
    let kem_ek = msg1[33..33 + EK_LEN].to_vec();
    let enc_s = &msg1[33 + EK_LEN..33 + EK_LEN + 48];
    let enc_ts = &msg1[33 + EK_LEN + 48..];

    let host_pub = PublicKey::from(host).to_bytes();
    let mut st = Sym::new();
    st.mix_hash(&host_pub);
    st.mix_hash(&e_i);
    st.mix_hash(&kem_ek);
    st.mix_key(&host.diffie_hellman(&PublicKey::from(e_i)).to_bytes()); // es
    let s_i: [u8; 32] = st.decrypt(enc_s)?.try_into().map_err(|_| anyhow!("bad hello"))?;
    st.mix_key(&host.diffie_hellman(&PublicKey::from(s_i)).to_bytes()); // ss
    let ts = st.decrypt(enc_ts)?;
    let ts_ms = u64::from_le_bytes(ts.as_slice().try_into().map_err(|_| anyhow!("bad hello"))?);
    Ok(Pending { st, kem_ek, e_i, s_i, client_static: s_i, client_eph: e_i, ts_ms })
}

impl Pending {
    /// Build msg2 carrying the welcome JSON. Returns (msg2, host→client half, client→host half).
    pub fn respond(self, welcome: &[u8]) -> Result<(Vec<u8>, Half, Half)> {
        let mut st = self.st;
        let e_r = StaticSecret::random();
        let e_r_pub = PublicKey::from(&e_r).to_bytes();
        st.mix_hash(&e_r_pub);
        st.mix_key(&e_r.diffie_hellman(&PublicKey::from(self.e_i)).to_bytes()); // ee
        st.mix_key(&e_r.diffie_hellman(&PublicKey::from(self.s_i)).to_bytes()); // se

        let ek = EncapsulationKey768::new_from_slice(&self.kem_ek).map_err(|_| anyhow!("bad ML-KEM key"))?;
        let (ct, ss) = ek.encapsulate();
        let ct = ct.as_slice().to_vec();
        st.mix_hash(&ct);
        st.mix_key(ss.as_slice());
        let payload = st.encrypt(welcome);

        let (k_i2r, k_r2i) = st.split();
        let mut msg2 = vec![MSG2];
        msg2.extend_from_slice(&e_r_pub);
        msg2.extend_from_slice(&ct);
        msg2.extend_from_slice(&payload);
        Ok((msg2, Half::new(&k_r2i), Half::new(&k_i2r)))
    }
}

/// Client side (tests and cross-implementation checks). The phone has its own implementation.
#[cfg_attr(not(test), allow(dead_code))]
pub struct Initiator {
    st: Sym,
    e: StaticSecret,
    s: StaticSecret,
    kem_dk: DecapsulationKey768,
}

/// Client side: start a handshake to a host whose static key is `host_pub`. Returns msg1.
#[cfg_attr(not(test), allow(dead_code))]
pub fn initiate(device: StaticSecret, host_pub: [u8; 32], ts_ms: u64) -> (Initiator, Vec<u8>) {
    let mut st = Sym::new();
    st.mix_hash(&host_pub);
    let e = StaticSecret::random();
    let e_pub = PublicKey::from(&e).to_bytes();
    st.mix_hash(&e_pub);
    let (kem_dk, ek) = MlKem768::generate_keypair();
    let ek_bytes = ek.to_bytes().as_slice().to_vec();
    st.mix_hash(&ek_bytes);
    st.mix_key(&e.diffie_hellman(&PublicKey::from(host_pub)).to_bytes()); // es
    let s_pub = PublicKey::from(&device).to_bytes();
    let enc_s = st.encrypt(&s_pub);
    st.mix_key(&device.diffie_hellman(&PublicKey::from(host_pub)).to_bytes()); // ss
    let enc_ts = st.encrypt(&ts_ms.to_le_bytes());

    let mut msg1 = vec![MSG1];
    msg1.extend_from_slice(&e_pub);
    msg1.extend_from_slice(&ek_bytes);
    msg1.extend_from_slice(&enc_s);
    msg1.extend_from_slice(&enc_ts);
    debug_assert_eq!(msg1.len(), MSG1_LEN);
    (Initiator { st, e, s: device, kem_dk }, msg1)
}

#[cfg_attr(not(test), allow(dead_code))]
impl Initiator {
    /// Finish with msg2. Returns (client→host half, host→client half, welcome JSON).
    pub fn finish(self, msg2: &[u8]) -> Result<(Half, Half, Vec<u8>)> {
        if msg2.len() < 1 + 32 + CT_LEN + 16 || msg2[0] != MSG2 {
            bail!("not an HT1 welcome");
        }
        let mut st = self.st;
        let e_r: [u8; 32] = msg2[1..33].try_into()?;
        st.mix_hash(&e_r);
        st.mix_key(&self.e.diffie_hellman(&PublicKey::from(e_r)).to_bytes()); // ee
        st.mix_key(&self.s.diffie_hellman(&PublicKey::from(e_r)).to_bytes()); // se
        let ct = &msg2[33..33 + CT_LEN];
        st.mix_hash(ct);
        let ss = self.kem_dk.decapsulate_slice(ct).map_err(|_| anyhow!("bad ML-KEM ciphertext"))?;
        st.mix_key(ss.as_slice());
        let welcome = st.decrypt(&msg2[33 + CT_LEN..]).map_err(|_| anyhow!("welcome failed to open: wrong host key"))?;
        let (k_i2r, k_r2i) = st.split();
        Ok((Half::new(&k_i2r), Half::new(&k_r2i), welcome))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (StaticSecret, [u8; 32], StaticSecret, [u8; 32]) {
        let host = StaticSecret::random();
        let host_pub = PublicKey::from(&host).to_bytes();
        let dev = StaticSecret::random();
        let dev_pub = PublicKey::from(&dev).to_bytes();
        (host, host_pub, dev, dev_pub)
    }

    #[test]
    fn handshake_and_frames() {
        let (host, host_pub, dev, dev_pub) = pair();
        let (init, msg1) = initiate(dev, host_pub, 42);
        let pending = host_read(&host, &msg1).unwrap();
        assert_eq!(pending.client_static, dev_pub);
        assert_eq!(pending.ts_ms, 42);
        let (msg2, mut tx, mut rx) = pending.respond(b"{\"paired\":true}").unwrap();
        let (mut ctx, mut crx, welcome) = init.finish(&msg2).unwrap();
        assert_eq!(welcome, b"{\"paired\":true}");

        let f = ctx.seal(b"hello host");
        assert_eq!(rx.open(&f).unwrap(), b"hello host");
        let g = tx.seal(b"hello phone");
        assert_eq!(crx.open(&g).unwrap(), b"hello phone");
        // replaying a frame fails (the counter has moved on)
        assert!(rx.open(&f).is_err());
    }

    #[test]
    fn wrong_host_key_fails() {
        let (_, host_pub, dev, _) = pair();
        let impostor = StaticSecret::random();
        let (_, msg1) = initiate(dev, host_pub, 0);
        assert!(host_read(&impostor, &msg1).is_err());
    }

    #[test]
    fn welcome_from_impostor_fails() {
        let (host, host_pub, dev, _) = pair();
        let (init, msg1) = initiate(dev, host_pub, 0);
        // A tampered msg2 must not be accepted: the transcript hash no longer matches.
        let fake = host_read(&host, &msg1).unwrap();
        let (mut msg2, _, _) = fake.respond(b"{}").unwrap();
        msg2[1] ^= 1;
        assert!(init.finish(&msg2).is_err());
    }

    #[test]
    fn tampered_frame_fails() {
        let (host, host_pub, dev, _) = pair();
        let (init, msg1) = initiate(dev, host_pub, 0);
        let (msg2, mut tx, mut rx) = host_read(&host, &msg1).unwrap().respond(b"{}").unwrap();
        let (mut ctx, _, _) = init.finish(&msg2).unwrap();
        let mut f = ctx.seal(b"x");
        f[0] ^= 1;
        assert!(rx.open(&f).is_err());
        let _ = tx.seal(b"unused");
    }

    #[test]
    fn tampered_hello_fails() {
        let (host, host_pub, dev, _) = pair();
        let (_, mut msg1) = initiate(dev, host_pub, 0);
        let last = msg1.len() - 1;
        msg1[last] ^= 1;
        assert!(host_read(&host, &msg1).is_err());
    }
}
