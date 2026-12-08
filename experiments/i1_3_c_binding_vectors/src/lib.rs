//! Minimal, dependency-free cross-language vector harness for
//! `I1.3-C-IMPL-002`.
//!
//! It re-implements SHA-256, RFC 9380 `expand_message_xmd` and the modular
//! reduction into the BLS12-381 scalar field, then asserts the exact vectors
//! produced by `src/online_budget/runtime_binding_encoding.py`.
//!
//! Scope: vector checking only. It is not wired into the circuit crates and
//! proves nothing about Runtime or ZKP semantics.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = h;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6];
            a[6] = a[5];
            a[5] = a[4];
            a[4] = a[3].wrapping_add(t1);
            a[3] = a[2];
            a[2] = a[1];
            a[1] = a[0];
            a[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(a[i]);
        }
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

/// RFC 9380 §5.3.1 `expand_message_xmd` with SHA-256.
pub fn expand_message_xmd(message: &[u8], dst: &[u8], output_length: usize) -> Vec<u8> {
    assert!(dst.len() <= 255, "DST_TOO_LONG");
    assert!(output_length <= 0xffff, "INVALID_OUTPUT_LENGTH");
    let ell = (output_length + 31) / 32;
    assert!(ell <= 255, "OUTPUT_LENGTH_TOO_LONG");

    let mut dst_prime = dst.to_vec();
    dst_prime.push(dst.len() as u8);
    let mut msg_prime = vec![0u8; 64];
    msg_prime.extend_from_slice(message);
    msg_prime.extend_from_slice(&(output_length as u16).to_be_bytes());
    msg_prime.push(0);
    msg_prime.extend_from_slice(&dst_prime);

    let b_0 = sha256(&msg_prime);
    let mut out = Vec::new();
    let mut prev = {
        let mut input = b_0.to_vec();
        input.push(1);
        input.extend_from_slice(&dst_prime);
        sha256(&input)
    };
    out.extend_from_slice(&prev);
    for i in 2..=ell {
        let mut input = xor(&b_0, &prev);
        input.push(i as u8);
        input.extend_from_slice(&dst_prime);
        prev = sha256(&input);
        out.extend_from_slice(&prev);
    }
    out.truncate(output_length);
    out
}

const MODULUS: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

fn ge(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in 0..32 {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn sub_assign(a: &mut [u8; 32], b: &[u8; 32]) {
    let mut borrow: i16 = 0;
    for i in (0..32).rev() {
        let diff = a[i] as i16 - b[i] as i16 - borrow;
        if diff < 0 {
            a[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            a[i] = diff as u8;
            borrow = 0;
        }
    }
}

fn reduce(input: &[u8]) -> [u8; 32] {
    let mut rem = [0u8; 32];
    for &byte in input {
        for bit in (0..8).rev() {
            let carry = rem[0] >> 7;
            let mut shifted = [0u8; 32];
            for i in 0..32 {
                let next = if i + 1 < 32 { rem[i + 1] >> 7 } else { 0 };
                shifted[i] = (rem[i] << 1) | next;
            }
            shifted[31] |= (byte >> bit) & 1;
            if carry == 1 {
                sub_assign(&mut shifted, &MODULUS);
            } else if ge(&shifted, &MODULUS) {
                sub_assign(&mut shifted, &MODULUS);
            }
            rem = shifted;
        }
    }
    rem
}

pub fn hash_to_fr_be(message: &[u8], dst: &[u8]) -> [u8; 32] {
    reduce(&expand_message_xmd(message, dst, 48))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_DST: &[u8] = b"QUUX-V01-CS02-with-expander-SHA256-128";

    #[test]
    fn rfc9380_xmd_sha256_vectors() {
        let cases: [(&[u8], &str); 3] = [
            (
                b"",
                "68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235",
            ),
            (
                b"abc",
                "d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615",
            ),
            (
                b"abcdef0123456789",
                "eff31487c770a893cfb36f912fbfcbff40d5661771ca4b2cb4eafe524333f5c1",
            ),
        ];
        for (message, expected) in cases {
            assert_eq!(to_hex(&expand_message_xmd(message, RFC_DST, 32)), expected);
        }
    }

    #[test]
    fn project_vectors_match_python() {
        let long_message = format!("long:{}", "x".repeat(300));
        let cases: [(&[u8], &[u8], &str, &str); 3] = [
            (
                b"",
                b"OA-RT-CALL-v1",
                "050a3ab4bc928483bd3619b2aa92239d9d77762d18482476da2400d9c4fc54971fac0162954d509a66b336887709fce3",
                "43ee2a9836e1c9cfd1e7fead15e2fef0baa03b33a3101f26c1c463e8c9707486",
            ),
            (
                b"abc",
                b"OA-RT-CALL-v1",
                "ef63562fd123f7e903807673fa2282f5b2a2fcffbeb85a3cfe278841fb2e8fab5c5b282f2e6e200c2801eca94d6cc854",
                "6f7227316eeebcb2b74f4fe1b930eea6f479efb103eb7abeef230d59af7df495",
            ),
            (
                long_message.as_bytes(),
                b"OA-RT-ARGUMENTS-v1",
                "bf951e13349b5e493de062d1b2d9a7a3e43654dabfa6de8adc94daf5b65c242781c92ccac93af97d1344875ad8091dff",
                "0111fe477d16018ad992c2bcc2c21949f1257b8641a83661e274230643122075",
            ),
        ];
        for (message, dst, uniform, element) in cases {
            assert_eq!(to_hex(&expand_message_xmd(message, dst, 48)), uniform);
            assert_eq!(to_hex(&hash_to_fr_be(message, dst)), element);
        }
    }

    #[test]
    fn non_canonical_boundary() {
        assert!(ge(&MODULUS, &MODULUS));
        let mut smaller = MODULUS;
        smaller[31] = 0x00;
        assert!(!ge(&smaller, &MODULUS));
    }

    #[test]
    fn long_input_vector_matches_python() {
        let message = format!("long:{}", "x".repeat(300));
        assert_eq!(
            to_hex(&hash_to_fr_be(message.as_bytes(), b"OA-RT-ARGUMENTS-v1")),
            "0111fe477d16018ad992c2bcc2c21949f1257b8641a83661e274230643122075"
        );
    }

    #[test]
    fn endian_round_trip() {
        for value in [0u8, 1u8, 0xffu8] {
            let mut be = [0u8; 32];
            be[31] = value;
            let mut le = be;
            le.reverse();
            let mut back = le;
            back.reverse();
            assert_eq!(be, back);
        }
    }
}
