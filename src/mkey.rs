//! Secrets a Panorama config holds encrypted under the default master key.
//!
//! PAN-OS writes a secret as `-AQ==`, the base64 of the SHA-1 of the
//! plain text (28 characters), and the base64 of the text encrypted with
//! AES-256-CBC under a key derived from the master key, with an IV of
//! zeros and PKCS#7 padding. With the default master key the AES key is a
//! constant. `decrypt` gives the plain text only when its SHA-1 equals the
//! one the value carries, so a config under another master key gives
//! `None` and never a wrong text. Seen on two lab Panorama configs on
//! 2026-12-24: every encrypted value decrypted and matched its hash.
//!
//! AES decryption and SHA-1 are written out here because nothing else in
//! the tree needs them. The decryption runs offline on a file the user
//! holds, so it makes no attempt at constant time.

use crate::snapshot::STORED_SECRET_PREFIX;

/// MD5 of the default master key and PAN-OS's fixed salt, twice.
const DEFAULT_KEY: [u8; 32] = [
    0x81, 0x03, 0x85, 0x02, 0x45, 0xb9, 0xb4, 0x8f, 0x04, 0x28, 0xc5, 0xb7, 0x4e, 0x26, 0x15, 0x52,
    0x81, 0x03, 0x85, 0x02, 0x45, 0xb9, 0xb4, 0x8f, 0x04, 0x28, 0xc5, 0xb7, 0x4e, 0x26, 0x15, 0x52,
];

/// The most cipher text `decrypt` reads: a private key is a few KiB.
const MAX_CIPHER_BYTES: usize = 256 * 1024;

/// The plain text of a value a Panorama config encrypted under the default
/// master key, or `None` for any other text and for a value under another
/// key.
pub fn decrypt(value: &str) -> Option<Vec<u8>> {
    // A long value may be wrapped over lines.
    let joined: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    let rest = joined.strip_prefix(STORED_SECRET_PREFIX)?;
    if rest.len() < 28 || !rest.is_char_boundary(28) {
        return None;
    }
    let (hash, cipher) = rest.split_at(28);
    let hash = crate::http::base64_decode(hash)?;
    let cipher = crate::http::base64_decode(cipher)?;
    if hash.len() != 20
        || cipher.is_empty()
        || cipher.len() % 16 != 0
        || cipher.len() > MAX_CIPHER_BYTES
    {
        return None;
    }
    static KEYS: std::sync::OnceLock<Keys> = std::sync::OnceLock::new();
    let keys = KEYS.get_or_init(|| round_keys(&DEFAULT_KEY));
    let mut plain = Vec::with_capacity(cipher.len());
    let mut before = [0u8; 16];
    for block in cipher.chunks(16) {
        let mut state = [0u8; 16];
        state.copy_from_slice(block);
        decrypt_block(&mut state, keys);
        plain.extend(state.iter().zip(before).map(|(byte, prev)| byte ^ prev));
        before.copy_from_slice(block);
    }
    let pad = usize::from(*plain.last()?);
    if pad == 0
        || pad > 16
        || plain[plain.len() - pad..]
            .iter()
            .any(|b| usize::from(*b) != pad)
    {
        return None;
    }
    plain.truncate(plain.len() - pad);
    (sha1(&plain)[..] == hash[..]).then_some(plain)
}

fn sha1(message: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut padded = message.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend(((message.len() as u64) * 8).to_be_bytes());
    for chunk in padded.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        for (sum, add) in h.iter_mut().zip([a, b, c, d, e]) {
            *sum = sum.wrapping_add(add);
        }
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Multiplication in GF(2^8) with the AES polynomial.
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// The AES S-box, computed from its definition (FIPS 197, section 5.1.1).
fn sbox() -> [u8; 256] {
    let mut inverse = [0u8; 256];
    for a in 1..=255u8 {
        for b in 1..=255u8 {
            if gmul(a, b) == 1 {
                inverse[usize::from(a)] = b;
                break;
            }
        }
    }
    let mut table = [0u8; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let x = inverse[i];
        *slot =
            x ^ x.rotate_left(1) ^ x.rotate_left(2) ^ x.rotate_left(3) ^ x.rotate_left(4) ^ 0x63;
    }
    table
}

struct Keys {
    rounds: [[u8; 16]; 15],
    inverse_sbox: [u8; 256],
}

fn round_keys(key: &[u8; 32]) -> Keys {
    let sbox = sbox();
    let mut inverse_sbox = [0u8; 256];
    for (i, s) in sbox.iter().enumerate() {
        inverse_sbox[usize::from(*s)] = i as u8;
    }
    let mut words = [[0u8; 4]; 60];
    for (i, word) in key.chunks(4).enumerate() {
        words[i].copy_from_slice(word);
    }
    let mut rcon = 1u8;
    for i in 8..60 {
        let mut t = words[i - 1];
        if i % 8 == 0 {
            t = [
                sbox[usize::from(t[1])] ^ rcon,
                sbox[usize::from(t[2])],
                sbox[usize::from(t[3])],
                sbox[usize::from(t[0])],
            ];
            rcon = gmul(rcon, 2);
        } else if i % 8 == 4 {
            t = t.map(|b| sbox[usize::from(b)]);
        }
        for (j, byte) in t.iter().enumerate() {
            words[i][j] = words[i - 8][j] ^ byte;
        }
    }
    let mut rounds = [[0u8; 16]; 15];
    for (r, round) in rounds.iter_mut().enumerate() {
        for c in 0..4 {
            round[c * 4..c * 4 + 4].copy_from_slice(&words[r * 4 + c]);
        }
    }
    Keys {
        rounds,
        inverse_sbox,
    }
}

/// The inverse cipher of FIPS 197, section 5.3, on one block.
fn decrypt_block(state: &mut [u8; 16], keys: &Keys) {
    let add = |state: &mut [u8; 16], round: &[u8; 16]| {
        state.iter_mut().zip(round).for_each(|(s, k)| *s ^= k);
    };
    add(state, &keys.rounds[14]);
    for round in (0..14).rev() {
        // InvShiftRows: row r moves r places to the right.
        let before = *state;
        for c in 0..4 {
            for r in 0..4 {
                state[((c + r) % 4) * 4 + r] = before[c * 4 + r];
            }
        }
        state
            .iter_mut()
            .for_each(|b| *b = keys.inverse_sbox[usize::from(*b)]);
        add(state, &keys.rounds[round]);
        if round > 0 {
            for column in state.chunks_mut(4) {
                let [a, b, c, d] = [column[0], column[1], column[2], column[3]];
                column[0] = gmul(a, 14) ^ gmul(b, 11) ^ gmul(c, 13) ^ gmul(d, 9);
                column[1] = gmul(a, 9) ^ gmul(b, 14) ^ gmul(c, 11) ^ gmul(d, 13);
                column[2] = gmul(a, 13) ^ gmul(b, 9) ^ gmul(c, 14) ^ gmul(d, 11);
                column[3] = gmul(a, 11) ^ gmul(b, 13) ^ gmul(c, 9) ^ gmul(d, 14);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made with `openssl enc -aes-256-cbc` under the default key from the
    /// invented plain texts `example-secret-value` (two blocks) and
    /// `0123456789abcdef` (one block and a block of padding).
    const TWO_BLOCKS: &str =
        "-AQ==ouuHloRfG4qSwRgpIR7LEaqmdhA=m9Wssm4d6JIhXTVDvcYt2fnUuFmStv6EuT4Ks92uSX0=";
    const FULL_BLOCK: &str =
        "-AQ==/lVn6NdpVQhSGCzfaddLsW3/jik=VwGVAaApvGcpcVb/tTsw7Oojmo7v1I0T03ArdRQ4ZMs=";

    #[test]
    fn sha1_matches_the_fips_examples() {
        let hex = |m: &[u8]| crate::sha256::hex(&sha1(m));
        assert_eq!(hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    /// FIPS 197, appendix C.3: AES-256 with the key 00 to 1f.
    #[test]
    fn the_inverse_cipher_matches_the_fips_example() {
        let mut key = [0u8; 32];
        key.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
        let mut block = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        decrypt_block(&mut block, &round_keys(&key));
        let plain: Vec<u8> = (0..16).map(|i| i * 0x11).collect();
        assert_eq!(block.to_vec(), plain);
        assert_eq!(sbox()[0x53], 0xed);
    }

    #[test]
    fn a_value_under_the_default_master_key_gives_its_text() {
        assert_eq!(decrypt(TWO_BLOCKS).unwrap(), b"example-secret-value");
        assert_eq!(decrypt(FULL_BLOCK).unwrap(), b"0123456789abcdef");
        assert_eq!(
            decrypt(&format!("  {TWO_BLOCKS}\n")).unwrap(),
            b"example-secret-value"
        );
    }

    /// A value under another key, a changed value, and anything that is no
    /// such value give nothing, and never a wrong text.
    #[test]
    fn anything_else_gives_nothing() {
        let other_hash = TWO_BLOCKS.replacen("ouuH", "ouuI", 1);
        let other_text = TWO_BLOCKS.replacen("m9Ws", "m9Wt", 1);
        let short = &TWO_BLOCKS[..TWO_BLOCKS.len() - 4];
        for value in [
            other_hash.as_str(),
            other_text.as_str(),
            short,
            "-AQ==",
            "-AQ==ouuHloRfG4qSwRgpIR7LEaqmdhA=",
            "-AQ==é-ouuHloRfG4qSwRgpIR7LEaqmdhAm9Wssm4d6JIhXTVDvcYt2Q==",
            "plain text",
            "",
        ] {
            assert_eq!(decrypt(value), None, "{value}");
        }
    }

    /// `decrypt` rebuilds the S-box (65,025 field multiplications) and the
    /// key schedule for every value, so a config with many encrypted
    /// values (or a crafted one) costs that for each. 20,000 values must
    /// convert in well under the time a whole large config takes.
    #[test]
    fn rev58_sec_many_encrypted_values_decrypt_in_reasonable_time() {
        let started = std::time::Instant::now();
        for _ in 0..20_000 {
            assert!(decrypt(TWO_BLOCKS).is_some());
        }
        let took = started.elapsed();
        eprintln!("20000 decrypts took {took:?}");
        assert!(
            took < std::time::Duration::from_secs(5),
            "20,000 values took {took:?}"
        );
    }
}

/// Mutation review of item 58: the padding checks and the size limit of
/// `decrypt`, with values forged from the inverse cipher alone.
#[cfg(test)]
mod rev58_mut {
    use super::*;

    /// A cipher text of `blocks` blocks whose last plain blocks are `tail`
    /// (the IV is fixed, so the first block cannot be chosen), and its
    /// plain text before the padding is taken off.
    fn forge(blocks: usize, tail: &[[u8; 16]]) -> (Vec<u8>, Vec<u8>) {
        assert!(blocks > tail.len());
        let keys = round_keys(&DEFAULT_KEY);
        let mut cipher = vec![[0u8; 16]; blocks];
        for (back, want) in tail.iter().rev().enumerate() {
            let at = blocks - 1 - back;
            let mut state = cipher[at];
            decrypt_block(&mut state, &keys);
            for i in 0..16 {
                cipher[at - 1][i] = state[i] ^ want[i];
            }
        }
        let mut plain = Vec::new();
        let mut before = [0u8; 16];
        for block in &cipher {
            let mut state = *block;
            decrypt_block(&mut state, &keys);
            plain.extend(state.iter().zip(before).map(|(b, p)| b ^ p));
            before = *block;
        }
        (cipher.concat(), plain)
    }

    fn value(cipher: &[u8], text: &[u8]) -> String {
        format!(
            "{STORED_SECRET_PREFIX}{}{}",
            crate::http::base64_encode(&sha1(text)),
            crate::http::base64_encode(cipher)
        )
    }

    /// The forged values are real ones: with proper padding the text comes
    /// back.
    #[test]
    fn rev58_mut_a_forged_value_with_proper_padding_gives_its_text() {
        let mut last = *b"abcdefghijklm\x03\x03\x03";
        let (cipher, plain) = forge(2, &[last]);
        let text = &plain[..plain.len() - 3];
        assert_eq!(decrypt(&value(&cipher, text)).as_deref(), Some(text));
        last[13] = 4;
        let (cipher, plain) = forge(2, &[last]);
        assert_eq!(decrypt(&value(&cipher, &plain[..plain.len() - 3])), None);
    }

    /// A last byte of 0, a pad of more than one block, and pad bytes that
    /// differ give nothing, also when the hash fits what a careless
    /// truncation would leave.
    #[test]
    fn rev58_mut_bad_padding_gives_nothing_although_the_hash_fits() {
        let zero = *b"abcdefghijklmno\x00";
        let (cipher, plain) = forge(2, &[zero]);
        assert_eq!(decrypt(&value(&cipher, &plain)), None, "pad 0");

        let mut before_last = [b'x'; 16];
        before_last[15] = 17;
        let (cipher, plain) = forge(3, &[before_last, [17; 16]]);
        assert_eq!(
            decrypt(&value(&cipher, &plain[..plain.len() - 17])),
            None,
            "pad 17"
        );

        let mixed = *b"abcdefghijklmn\x07\x02";
        let (cipher, plain) = forge(2, &[mixed]);
        assert_eq!(
            decrypt(&value(&cipher, &plain[..plain.len() - 2])),
            None,
            "pad bytes differ"
        );
    }

    /// A cipher text of exactly the limit is read and one block more is
    /// not.
    #[test]
    fn rev58_mut_the_cipher_text_is_read_up_to_the_limit_and_not_past_it() {
        assert_eq!(MAX_CIPHER_BYTES, 256 * 1024);
        let blocks = MAX_CIPHER_BYTES / 16;
        let (cipher, plain) = forge(blocks, &[[16; 16]]);
        let text = &plain[..plain.len() - 16];
        assert_eq!(decrypt(&value(&cipher, text)).as_deref(), Some(text));
        let (cipher, plain) = forge(blocks + 1, &[[16; 16]]);
        assert_eq!(decrypt(&value(&cipher, &plain[..plain.len() - 16])), None);
    }
}
