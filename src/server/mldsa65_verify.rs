//! Pure-Rust NIST FIPS 204 ML-DSA-65 signature verifier (Algorithm 3 / Algorithm 8).

const Q: i64 = 8_380_417;
const D: u32 = 13;
const TAU: usize = 49;
const GAMMA1: i32 = 1 << 19;
const GAMMA2: i32 = (Q as i32 - 1) / 32;
const K: usize = 6;
const L: usize = 5;
const BETA: i32 = 196;
const OMEGA: usize = 55;
const C_TILDE_LEN: usize = 48;
pub const PK_LEN: usize = 1952;
pub const SIG_LEN: usize = 3309;

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut cur = state[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let next = state[j];
            state[j] = cur.rotate_left(KECCAK_RHO[i]);
            cur = next;
        }
        for y in 0..5 {
            let base = 5 * y;
            let t = [
                state[base],
                state[base + 1],
                state[base + 2],
                state[base + 3],
                state[base + 4],
            ];
            for x in 0..5 {
                state[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

struct Shake {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    squeezing: bool,
}

impl Shake {
    fn new_128() -> Self {
        Self {
            state: [0; 25],
            rate: 168,
            pos: 0,
            squeezing: false,
        }
    }

    fn new_256() -> Self {
        Self {
            state: [0; 25],
            rate: 136,
            pos: 0,
            squeezing: false,
        }
    }

    fn absorb(&mut self, input: &[u8]) {
        for &b in input {
            let lane = self.pos / 8;
            let shift = (self.pos % 8) * 8;
            self.state[lane] ^= (b as u64) << shift;
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn finish_absorb(&mut self) {
        if self.squeezing {
            return;
        }
        let lane = self.pos / 8;
        let shift = (self.pos % 8) * 8;
        self.state[lane] ^= 0x1Fu64 << shift;
        let end_lane = (self.rate - 1) / 8;
        let end_shift = ((self.rate - 1) % 8) * 8;
        self.state[end_lane] ^= 0x80u64 << end_shift;
        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.squeezing = true;
    }

    fn squeeze_byte(&mut self) -> u8 {
        self.finish_absorb();
        if self.pos == self.rate {
            keccak_f1600(&mut self.state);
            self.pos = 0;
        }
        let lane = self.pos / 8;
        let shift = (self.pos % 8) * 8;
        let b = ((self.state[lane] >> shift) & 0xff) as u8;
        self.pos += 1;
        b
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        for slot in out.iter_mut() {
            *slot = self.squeeze_byte();
        }
    }
}

fn mod_q(x: i64) -> i32 {
    let r = x % Q;
    if r < 0 { (r + Q) as i32 } else { r as i32 }
}

fn mod_pow(mut base: i64, mut exp: u32) -> i64 {
    let mut res = 1i64;
    base %= Q;
    while exp > 0 {
        if exp & 1 == 1 {
            res = (res * base) % Q;
        }
        base = (base * base) % Q;
        exp >>= 1;
    }
    res
}

fn bit_rev_8(mut x: usize) -> u32 {
    let mut r = 0u32;
    for _ in 0..8 {
        r = (r << 1) | ((x & 1) as u32);
        x >>= 1;
    }
    r
}

fn ntt_zetas() -> [i64; 256] {
    let mut z = [0i64; 256];
    for (i, slot) in z.iter_mut().enumerate() {
        *slot = mod_pow(1753, bit_rev_8(i));
    }
    z
}

fn ntt(a: &mut [i32; 256], zetas: &[i64; 256]) {
    let mut k = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < 256 {
            k += 1;
            let zeta = zetas[k];
            for j in start..(start + len) {
                let t = (zeta * (a[j + len] as i64)) % Q;
                a[j + len] = mod_q(a[j] as i64 - t);
                a[j] = mod_q(a[j] as i64 + t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

fn inv_ntt(a: &mut [i32; 256], zetas: &[i64; 256]) {
    let mut k = 256usize;
    let mut len = 1usize;
    while len < 256 {
        let mut start = 0usize;
        while start < 256 {
            k -= 1;
            let zeta = Q - zetas[k];
            for j in start..(start + len) {
                let t = a[j] as i64;
                a[j] = mod_q(t + a[j + len] as i64);
                let diff = mod_q(t - a[j + len] as i64) as i64;
                a[j + len] = mod_q(zeta * diff);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    let f = 8_347_681i64; // 256^(-1) mod Q
    for slot in a.iter_mut() {
        *slot = mod_q(f * (*slot as i64));
    }
}

fn expand_a(rho: &[u8; 32]) -> [[[i32; 256]; L]; K] {
    let mut a = [[[0i32; 256]; L]; K];
    for (r, row) in a.iter_mut().enumerate() {
        for (s, poly) in row.iter_mut().enumerate() {
            let mut shake = Shake::new_128();
            shake.absorb(rho);
            shake.absorb(&[s as u8, r as u8]);
            let mut j = 0usize;
            while j < 256 {
                let b0 = shake.squeeze_byte() as u32;
                let b1 = shake.squeeze_byte() as u32;
                let b2 = (shake.squeeze_byte() & 0x7f) as u32;
                let v = b0 | (b1 << 8) | (b2 << 16);
                if (v as i64) < Q {
                    poly[j] = v as i32;
                    j += 1;
                }
            }
        }
    }
    a
}

fn sample_in_ball(c_tilde: &[u8; C_TILDE_LEN]) -> [i32; 256] {
    let mut shake = Shake::new_256();
    shake.absorb(c_tilde);
    let mut sign_bytes = [0u8; 8];
    shake.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    let mut c = [0i32; 256];
    for i in (256 - TAU)..256 {
        let j = loop {
            let b = shake.squeeze_byte() as usize;
            if b <= i {
                break b;
            }
        };
        c[i] = c[j];
        c[j] = if (signs & 1) == 1 { (Q as i32) - 1 } else { 1 };
        signs >>= 1;
    }
    c
}

fn decode_t1(bytes: &[u8]) -> [i32; 256] {
    let mut out = [0i32; 256];
    for i in 0..64 {
        let b = &bytes[5 * i..5 * i + 5];
        out[4 * i] = (b[0] as i32) | (((b[1] & 0x03) as i32) << 8);
        out[4 * i + 1] = ((b[1] >> 2) as i32) | (((b[2] & 0x0f) as i32) << 6);
        out[4 * i + 2] = ((b[2] >> 4) as i32) | (((b[3] & 0x3f) as i32) << 4);
        out[4 * i + 3] = ((b[3] >> 6) as i32) | ((b[4] as i32) << 2);
    }
    out
}

fn decode_z_poly(bytes: &[u8]) -> Option<[i32; 256]> {
    let mut out = [0i32; 256];
    let limit = GAMMA1 - BETA;
    for i in 0..64 {
        let b = &bytes[10 * i..10 * i + 10];
        let v0 = (b[0] as i32) | ((b[1] as i32) << 8) | (((b[2] & 0x0f) as i32) << 16);
        let v1 = ((b[2] >> 4) as i32) | ((b[3] as i32) << 4) | ((b[4] as i32) << 12);
        let v2 = (b[5] as i32) | ((b[6] as i32) << 8) | (((b[7] & 0x0f) as i32) << 16);
        let v3 = ((b[7] >> 4) as i32) | ((b[8] as i32) << 4) | ((b[9] as i32) << 12);
        let vals = [GAMMA1 - v0, GAMMA1 - v1, GAMMA1 - v2, GAMMA1 - v3];
        for (idx, val) in vals.into_iter().enumerate() {
            if val.abs() >= limit {
                return None;
            }
            out[4 * i + idx] = mod_q(val as i64);
        }
    }
    Some(out)
}

fn decode_hints(bytes: &[u8]) -> Option<[[u8; 256]; K]> {
    if bytes.len() != OMEGA + K {
        return None;
    }
    let mut h = [[0u8; 256]; K];
    let mut index = 0usize;
    for (i, poly) in h.iter_mut().enumerate() {
        let limit = bytes[OMEGA + i] as usize;
        if limit < index || limit > OMEGA {
            return None;
        }
        let first = index;
        while index < limit {
            if index > first && bytes[index] <= bytes[index - 1] {
                return None;
            }
            poly[bytes[index] as usize] = 1;
            index += 1;
        }
    }
    for &b in &bytes[index..OMEGA] {
        if b != 0 {
            return None;
        }
    }
    Some(h)
}

fn decompose(r: i32) -> (i32, i32) {
    let r_plus = mod_q(r as i64);
    let two_g2 = 2 * GAMMA2;
    let mut r0 = r_plus % two_g2;
    if r0 > GAMMA2 {
        r0 -= two_g2;
    }
    if r_plus - r0 == (Q as i32) - 1 {
        (0, r0 - 1)
    } else {
        ((r_plus - r0) / two_g2, r0)
    }
}

fn use_hint(hint: u8, r: i32) -> i32 {
    let m = ((Q as i32) - 1) / (2 * GAMMA2);
    let (r1, r0) = decompose(r);
    if hint == 1 {
        if r0 > 0 {
            (r1 + 1) % m
        } else {
            (r1 + m - 1) % m
        }
    } else {
        r1
    }
}

fn encode_w1(w1: &[[i32; 256]; K]) -> [u8; 768] {
    let mut out = [0u8; 768];
    let mut off = 0usize;
    for poly in w1 {
        for i in 0..128 {
            out[off] = ((poly[2 * i] & 0x0f) | ((poly[2 * i + 1] & 0x0f) << 4)) as u8;
            off += 1;
        }
    }
    out
}

/// Verifies a NIST FIPS 204 ML-DSA-65 signature over `message` with context `ctx`.
pub fn verify_mldsa65(pk: &[u8], message: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    if pk.len() != PK_LEN || sig.len() != SIG_LEN || ctx.len() > 255 {
        return false;
    }
    let rho: [u8; 32] = pk[..32].try_into().unwrap();
    let c_tilde: [u8; C_TILDE_LEN] = sig[..C_TILDE_LEN].try_into().unwrap();

    let mut z = [[0i32; 256]; L];
    for (i, poly) in z.iter_mut().enumerate() {
        let start = C_TILDE_LEN + i * 640;
        let Some(decoded) = decode_z_poly(&sig[start..start + 640]) else {
            return false;
        };
        *poly = decoded;
    }
    let Some(h) = decode_hints(&sig[C_TILDE_LEN + L * 640..]) else {
        return false;
    };

    let mut tr = [0u8; 64];
    let mut shake_tr = Shake::new_256();
    shake_tr.absorb(pk);
    shake_tr.squeeze(&mut tr);

    let mut mu = [0u8; 64];
    let mut shake_mu = Shake::new_256();
    shake_mu.absorb(&tr);
    shake_mu.absorb(&[0u8, ctx.len() as u8]);
    shake_mu.absorb(ctx);
    shake_mu.absorb(message);
    shake_mu.squeeze(&mut mu);

    let zetas = ntt_zetas();
    let a_hat = expand_a(&rho);
    let mut c_hat = sample_in_ball(&c_tilde);
    ntt(&mut c_hat, &zetas);

    for poly in z.iter_mut() {
        ntt(poly, &zetas);
    }

    let mut w1 = [[0i32; 256]; K];
    for i in 0..K {
        let mut t1 = decode_t1(&pk[32 + i * 320..32 + (i + 1) * 320]);
        for coeff in t1.iter_mut() {
            *coeff = mod_q((*coeff as i64) << D);
        }
        ntt(&mut t1, &zetas);

        let mut acc = [0i32; 256];
        for (j, z_poly) in z.iter().enumerate() {
            for n in 0..256 {
                let prod = (a_hat[i][j][n] as i64) * (z_poly[n] as i64);
                acc[n] = mod_q(acc[n] as i64 + prod);
            }
        }
        for n in 0..256 {
            let ct = (c_hat[n] as i64) * (t1[n] as i64);
            acc[n] = mod_q(acc[n] as i64 - ct);
        }
        inv_ntt(&mut acc, &zetas);

        for n in 0..256 {
            w1[i][n] = use_hint(h[i][n], acc[n]);
        }
    }

    let w1_encoded = encode_w1(&w1);
    let mut c_tilde_prime = [0u8; C_TILDE_LEN];
    let mut shake_c = Shake::new_256();
    shake_c.absorb(&mu);
    shake_c.absorb(&w1_encoded);
    shake_c.squeeze(&mut c_tilde_prime);

    c_tilde == c_tilde_prime
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use oath::golden::{GOLDEN_MLDSA65_PK_B64, GOLDEN_MLDSA65_TOKEN, GOLDEN_V2_MLDSA65_TOKEN};

    use super::*;

    #[test]
    fn verifies_golden_oath_mldsa65_signatures() {
        let pk = URL_SAFE_NO_PAD.decode(GOLDEN_MLDSA65_PK_B64).unwrap();
        assert_eq!(pk.len(), PK_LEN);

        for token in [GOLDEN_MLDSA65_TOKEN, GOLDEN_V2_MLDSA65_TOKEN] {
            let parts: Vec<&str> = token.split('.').collect();
            let msg = format!("{}.{}", parts[0], parts[1]);
            let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
            assert_eq!(sig.len(), SIG_LEN);
            assert!(verify_mldsa65(&pk, msg.as_bytes(), &sig, b""));

            let mut bad_msg = msg.into_bytes();
            bad_msg[0] ^= 0x01;
            assert!(!verify_mldsa65(&pk, &bad_msg, &sig, b""));

            let mut bad_sig = sig.clone();
            bad_sig[0] ^= 0x01;
            assert!(!verify_mldsa65(
                &pk,
                format!("{}.{}", parts[0], parts[1]).as_bytes(),
                &bad_sig,
                b""
            ));
        }
    }
}
