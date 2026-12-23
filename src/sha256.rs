//! In-tree SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104), for the
//! signature of a plan file (`src/planfile.rs`). Nothing else uses them:
//! TLS and the token exchange are reqwest's.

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

const BLOCK: usize = 64;

fn compress(state: &mut [u32; 8], block: &[u8; BLOCK]) {
    let mut w = [0u32; 64];
    for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*word);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        (h, g, f, e) = (g, f, e, d.wrapping_add(t1));
        (d, c, b, a) = (c, b, a, t1.wrapping_add(t2));
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// The SHA-256 digest of the parts taken as one message.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut pending: Vec<u8> = Vec::with_capacity(BLOCK * 2);
    let mut length: u64 = 0;
    for part in parts {
        length = length.wrapping_add(part.len() as u64);
        let mut rest = *part;
        if !pending.is_empty() {
            let take = (BLOCK - pending.len()).min(rest.len());
            pending.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if pending.len() < BLOCK {
                continue;
            }
            for block in pending.as_chunks::<BLOCK>().0 {
                compress(&mut state, block);
            }
            pending.clear();
        }
        let (blocks, tail) = rest.as_chunks::<BLOCK>();
        for block in blocks {
            compress(&mut state, block);
        }
        pending.extend_from_slice(tail);
    }
    pending.push(0x80);
    while pending.len() % BLOCK != 56 {
        pending.push(0);
    }
    pending.extend_from_slice(&length.wrapping_mul(8).to_be_bytes());
    for block in pending.as_chunks::<BLOCK>().0 {
        compress(&mut state, block);
    }
    let mut out = [0u8; 32];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    out
}

/// HMAC-SHA256 of `message` under `key`.
pub fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&sha256(&[key]));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let outer: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    let digest = sha256(&[&inner, message]);
    sha256(&[&outer, &digest])
}

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// True when the two are equal, in time that depends only on their lengths.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(message: &[u8]) -> String {
        hex(&sha256(&[message]))
    }

    /// FIPS 180-4 examples, and lengths around the block and padding
    /// boundaries checked against `sha256sum`.
    #[test]
    fn sha256_matches_the_published_digests() {
        assert_eq!(
            digest(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            digest(&[b'a'; 1000]),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    /// However a message is cut into parts, the digest is the same.
    #[test]
    fn the_parts_of_a_message_are_one_message() {
        let message: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let whole = sha256(&[&message]);
        for cut in [0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 299, 300] {
            let (a, b) = message.split_at(cut);
            assert_eq!(sha256(&[a, b]), whole, "cut at {cut}");
            let (b1, b2) = b.split_at(b.len() / 2);
            assert_eq!(sha256(&[a, b1, b2]), whole, "cut at {cut}");
        }
        assert_eq!(sha256(&[]), sha256(&[b""]));
    }

    /// RFC 4231 test cases 1, 2, and 6.
    #[test]
    fn hmac_matches_rfc_4231() {
        assert_eq!(
            hex(&hmac(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn same_compares_every_byte_and_the_length() {
        assert!(same(b"", b""));
        assert!(same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd"));
        assert!(!same(b"abc", b"ab"));
        assert!(!same(b"xbc", b"abc"));
    }
}

#[cfg(test)]
mod rev44b_sec_reference {
    use super::*;

    fn msg(n: usize, s: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 7 + s + n) % 256) as u8).collect()
    }

    /// Digests from Python's hashlib and hmac (a check, not a finding).
    #[test]
    fn rev44b_sec_check_sha256_and_hmac_match_python() {
        let sha: &[(usize, &str)] = &[
            (
                0,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                1,
                "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
            ),
            (
                54,
                "309a325e4df5f4b347382a88ddace0d559f9b94376cfab88413c3812d3250706",
            ),
            (
                55,
                "2b4df74d109327157816ea643cf26c3c63fa1caabc5d994c00ad55576654321e",
            ),
            (
                56,
                "c6043b173622b8d6b8ecff49dc076aafb73895e9ae1041d3272ea704f862369e",
            ),
            (
                57,
                "da272d4111ae84f64bae2c1f02e0d999d1ff9ec6187840f4dd97a9d2b4c112ac",
            ),
            (
                63,
                "a1a80e22645b527b044720630b7626e674a2da47db8f7a5bd75c985173d66200",
            ),
            (
                64,
                "daf14d6373768eb940114a21f9b8c9632eb145486f41ba86fd19282223026a78",
            ),
            (
                65,
                "21c71e4269f78406fc42251d5704d0405e2239a5bc99ee8aa0a392e7beb81e73",
            ),
            (
                111,
                "4d16368fbea2926f4b2b057b8c1d4526d1e74a7c80082305af118d73a3c34b79",
            ),
            (
                112,
                "dd68d60cc8b8965b1f0d13607da58062e85ecf0823f2a9cecbdb378ce7e63bec",
            ),
            (
                119,
                "1364fd1e043540e9ea66936b958ed302c40dfdb2f3588311e93b6eefb96bdb5e",
            ),
            (
                120,
                "68602cff8bdf10f20634fdeefc7ed4c95e19fbfc89ad23849b9095c69bf50583",
            ),
            (
                127,
                "1c886112dac91ea39e691c92f2d0f08160392df3c21eb7da564c564f954f9411",
            ),
            (
                128,
                "dc5a4fde9ca27ca2c856599c596597cde07000fcd9ec5dd49d65f3c36618f6c2",
            ),
            (
                129,
                "04b613c264552a1f28f9a0ad60f93c3fe3e09603d2f1d11eabbd9b12e617d549",
            ),
            (
                191,
                "9b71fce47e57ccbba85ccdcd8589470fdd06f7832266f172286cb6c633efc3fa",
            ),
            (
                192,
                "b099e7b429ebb7da459c4a5cd6a9e4564cb484761d9dd1c4fdb2f86d65e63353",
            ),
            (
                1000,
                "367f947bc2c5b3a90bb7fcf853ad6e250042f3c0b810b087aff74572d6ff60c4",
            ),
            (
                100000,
                "c14ff45d445abcceb9ccfd0310d601bf08a3be65663718ccc8a5f8f29e8ed945",
            ),
            (
                1000003,
                "ca5d47ff2f9a52761e21b370f04a7a16a4bd5b617e8c5eb5e3a3aed9c6d5974c",
            ),
        ];
        for (n, want) in sha {
            let m = msg(*n, 3);
            assert_eq!(hex(&sha256(&[&m])), *want, "len {n}");
            let (a, b) = m.split_at(n / 3);
            let (b, c) = b.split_at(b.len() / 2);
            assert_eq!(hex(&sha256(&[a, b, &[], c])), *want, "parts {n}");
        }
        let mac: &[(usize, usize, &str)] = &[
            (
                0,
                0,
                "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
            ),
            (
                0,
                1,
                "ef77f19d823c5eb54d4a8d3266351f48d8231c9e00b970ae69681c3acf7cfbfa",
            ),
            (
                0,
                55,
                "1ac723ff9460dd272da95cad5a154155c9886837630d31b81ca6240fd26739ff",
            ),
            (
                0,
                56,
                "7fc7893a497d60ca7325d2e93041b868bf71c81c873e359a3706917532255dd6",
            ),
            (
                0,
                64,
                "e08e1ded413b8b2756adecc4517637b71b9c7ff08dafb0b57707a8bef29dcf2c",
            ),
            (
                0,
                65,
                "2726829bee814edd6232de9b4dc3f524bcbf48923c99e5c64b72ef2e4504225e",
            ),
            (
                0,
                300,
                "478df97713b06296b3810c617730d13b68a90c16788362348f64e063fbe85df6",
            ),
            (
                0,
                70000,
                "c02b7e5c7a8635064b58e8c0bac4bb2e35af09481d3d813eb30053af1f041fbb",
            ),
            (
                1,
                0,
                "7d075c61c9ac74cc2f9823cf49852dc8956a8e7a7c7a0762e4aed28036456019",
            ),
            (
                1,
                1,
                "8cbdbe32d0625a78d071df7d5ff846af9a4d612b52c293a6f7a44d5fa144693d",
            ),
            (
                1,
                55,
                "fdb0035590b6f85738adb839bcf574d634a70dc9f067c314a9c9a5447649582d",
            ),
            (
                1,
                56,
                "4130904b2928ad13b7af31e55025505be7f6c1574a0a821c12917c21a8934ca8",
            ),
            (
                1,
                64,
                "f0eb8d3d10432de44d59cbb40bf9f79483d2957e16edb44d68858411ac41a211",
            ),
            (
                1,
                65,
                "b6e95b8f06fbd249bf6d3cba3757fe4f3c6637a9b9d25e908c3dee863c061a7b",
            ),
            (
                1,
                300,
                "d880a0cd305d9b41fe702265e666ef1f12bf67051677a32669eec0cfe028343f",
            ),
            (
                1,
                70000,
                "c3e9888a2d5b64b9c0c74ef51eecc06fbde29b893b75ea9417b4fdd11d2633a2",
            ),
            (
                31,
                0,
                "71877d54594ce058c8a2d999afa0dffe4c2a00fbfccd8c24d012ea93309b1100",
            ),
            (
                31,
                1,
                "f24ec4f0725fa6af68d305009f9bf7407b76b1d4fca60e38b1cf02579eb51963",
            ),
            (
                31,
                55,
                "9f8c5f75015396b1ab4d906e8207dfd75951183e06156335a541cf373bc13ce9",
            ),
            (
                31,
                56,
                "6ec90c1ba8aefce625acccc7aba9d26026751fa8a7014b99e4f82717523fd53c",
            ),
            (
                31,
                64,
                "136c0a8f06d1a9f613cd391f5efa568d00f1878468afe7e471720ab8bb632268",
            ),
            (
                31,
                65,
                "8858630ec140398e018deeab865eb3049d9a450c8ac3e15bf2f2a6def0f25350",
            ),
            (
                31,
                300,
                "1638f4aa3251fea357e4a1859d117593c45a4aee58c45318f0994945d93ef938",
            ),
            (
                31,
                70000,
                "fdf683ee88e278e433d8b85ff73a6a37f50fe700bb112d6daf89252b4ff7ff4d",
            ),
            (
                32,
                0,
                "6fe906b8fd56abe9e814b9a70b226c563bef4013c2fd10b57a8785d758420ad5",
            ),
            (
                32,
                1,
                "7e17a7b2447c73cdc6d46424a5f896e031b004dfbd20b09f4366ab1070a3c82d",
            ),
            (
                32,
                55,
                "58600c5b94502b2290e76a6268ea437323eea90c66cebbeb71a9e72189646e4e",
            ),
            (
                32,
                56,
                "dc6104989fcde485abf51b3b1d6781c364c6e9d09c6bf226a2faaa59b8c77bac",
            ),
            (
                32,
                64,
                "64661b0e9c77be0ea30643586bdc91ccbb08046e357eabe73e5162bc04b935f1",
            ),
            (
                32,
                65,
                "5417679894b2cdeaaaee7e8b8a4370ca49eb27edddde4e54b70a6efa477a44f4",
            ),
            (
                32,
                300,
                "05117f0905466d77d69879b20bc45ce8db60f8d58c910e0850bbd66d29f9d04f",
            ),
            (
                32,
                70000,
                "18e678bab43ef74c62b14ec76c6c5de1f992ea7022a781f544e551a15827dfb9",
            ),
            (
                33,
                0,
                "1c3cb7482542d9d7d615be0681bfd835b5e9e275d02c5f0a8178fe81cac977fc",
            ),
            (
                33,
                1,
                "d092b9cffd2bc817fcaafcd0b43bdf06f88a388bffd84d34b4cd2e5165ded51a",
            ),
            (
                33,
                55,
                "ce0858276dcdbe3feb75a3c4b343269867b2f71fc056b5eeef500d102fdad23d",
            ),
            (
                33,
                56,
                "d9f854a2e6487b745d6573ad7fa33b6e8f94ca949a1fbfcc6662705589705b75",
            ),
            (
                33,
                64,
                "52f3cf81a30813e140b21e64a1b38c71047e4fb9f55df7d16577d4e0121b8d87",
            ),
            (
                33,
                65,
                "6a647bf85bb61a0f2639f45c2e8a7ae09f93f72119ce3cf5492f32e9721e40c2",
            ),
            (
                33,
                300,
                "5857fc50037903aedcad1c2f394d23c59c280f0499a368cea4d7a4fa6e70d4fc",
            ),
            (
                33,
                70000,
                "e73b8397c2c5b99fd9cdeab6473decbde0a2abc8f9ec28a3feba7ab4fbfb5e49",
            ),
            (
                63,
                0,
                "a53b5ef6a25adc2b28221c2cf10199883e5f44136b1e9cab6f03cad84297db5b",
            ),
            (
                63,
                1,
                "cbca68b4452daba52c2f73123360a1310433dae8376d1f7ef08622608b697c00",
            ),
            (
                63,
                55,
                "d7995c4944cbb64eb3d39c5654c073d2b0d4a9db87371d6b43224b4e621d1e8c",
            ),
            (
                63,
                56,
                "7d05d23266f6a3b6589287abc17b918db5b4d11dae72c80c84fc2557113facdf",
            ),
            (
                63,
                64,
                "aedf2498ff82a087123ee0e44bd64ebeaafa2ac41724869d82417a8d694546a7",
            ),
            (
                63,
                65,
                "43e4dc4e4443095f0f11db4055e52b2535097432b27fde53a7eb1801b799d725",
            ),
            (
                63,
                300,
                "8a62539592c7044a9a9ce33137ab4a7ebbf35c643fed8eba60ec423325a8d59f",
            ),
            (
                63,
                70000,
                "6f6b6dd3f1e38dc0fa8255cc3d4f92f12b191ce7b94330451286deafde9fdefc",
            ),
            (
                64,
                0,
                "0a5275354481e68ddce23bc7467fb49f740ee0addd374ffa5df798a208599eb8",
            ),
            (
                64,
                1,
                "79babd7d878da845fbf068c530dabba0300eb7acec734268bf60fd8b2483262b",
            ),
            (
                64,
                55,
                "f9c61e02eff9f847e8c49afe983b918e79f508bc28f524bbcdff00efba390994",
            ),
            (
                64,
                56,
                "a1c17a60f3ab8677ea88b234b40d228074367ac55e5db086fcca3fba80baa153",
            ),
            (
                64,
                64,
                "59248df817f89a2759c3f3385e8f7cd86e40a9803dd48bd2d6cda16f6b6d90ab",
            ),
            (
                64,
                65,
                "5d80d64b64d32c9bf9b20425e24ec9ff686ecdf8f6196b2b841026e69f807e80",
            ),
            (
                64,
                300,
                "0ef3c1529c81b564fb40531961deccd8f420519e59c42d7ea857f86f9b4bc2a4",
            ),
            (
                64,
                70000,
                "3b25577a8b591358322c56ebba16a135929ae92e160ca9dbf425258f68ae0f9a",
            ),
            (
                65,
                0,
                "9eb8e22c1c3f7712efaca8ee83b584b45c8e2e7986390570a8a3a2e9819975c7",
            ),
            (
                65,
                1,
                "db74c8507fe0a9be7f4996a6dfa40091f01a94b2f892211436eb630ae36817e4",
            ),
            (
                65,
                55,
                "1f3286ff725f946353da25a522a9418bddf38a34088d806b56e18ff0c13e75d8",
            ),
            (
                65,
                56,
                "67a00e44d69fa06271135671e86447ee0f7e844c02ea992d7ef05f59d88e2737",
            ),
            (
                65,
                64,
                "ace2518808b84da54b4f5523955567f947149038ca9253b129bcb5a99c29f204",
            ),
            (
                65,
                65,
                "6fa09d98fbee4e8bf83ca4264e36887b32f21af14c3572922130084cd1b58cb7",
            ),
            (
                65,
                300,
                "7db6e4ef0d6b6a4d5a0c05fbdbca25d0193862c46f61c5d3e1dc9b683591b0a7",
            ),
            (
                65,
                70000,
                "a76ff01e32d16a85c7f3f89bb6d925cfea5dcde89210c7bb772343ba53280afc",
            ),
            (
                66,
                0,
                "98050add1758e9a7e0c3226baf74fb5193773de7e79bc1735009995be0ef54e4",
            ),
            (
                66,
                1,
                "29cc60d5aba4b872326b008abf75a770a38d45ca0be164a1debe6e15c5631660",
            ),
            (
                66,
                55,
                "18524b213a7efe85f072e1d7683127dcff8b3a6a1dcc16110b90c55c78d06710",
            ),
            (
                66,
                56,
                "aad1e3c3a67e150ec5ed76dbb5e1625765eeeb3fdbac97016e5935348b056218",
            ),
            (
                66,
                64,
                "d1a02629b8ad611126b2c19f49850ff8445f3fba0a8a084d3172dbc2981413c6",
            ),
            (
                66,
                65,
                "72d5d2db262a7ba740e726c54356857b0252c6bb7941e32e43b29dab3a143cfc",
            ),
            (
                66,
                300,
                "1c89a01fd9ff2b3484bfa252b76685bf308b8114ded992ad4e2d0f1fb596588e",
            ),
            (
                66,
                70000,
                "6a7e7639dcc5449826b2db79673be1b7a61e6eb2d1946ce77e64c2b23983f41f",
            ),
            (
                127,
                0,
                "d86066b0a3c55658a27234e689a8d6b47140c29fff2589b4b7ae47fddddda56b",
            ),
            (
                127,
                1,
                "b9c0908e162511ffebdc86cd936053b1a4094099c9e0b0acd5a1d95ccd2e45e4",
            ),
            (
                127,
                55,
                "87d5c7dd7d72a12712ced6efb1ad6d74db283ec891a431406a91e600c9428a22",
            ),
            (
                127,
                56,
                "fb14afdf574a25f80dd2d8cd5d1e805ebfa4be781dc7e74202f1a5341b798e7b",
            ),
            (
                127,
                64,
                "d401c73ea4174d55b00ca40003ccc456220feebdb1b7d3f318814d102b88ed5b",
            ),
            (
                127,
                65,
                "ff8df77cd1db16af5b8164ee8572cd1a38c56a30d33381151cf907d4a060ecb3",
            ),
            (
                127,
                300,
                "500af8d873f7a0aed55f6bd19f0c7339e7dac150821d22908215443ede15a2a1",
            ),
            (
                127,
                70000,
                "7e84cc5cb7749421f245a05d3c5ea8b6c2e34cd58a092755be72d2db5f8dcc92",
            ),
            (
                128,
                0,
                "a460a04e2eca6a4716b15bf09a75f9522699ad063d042b2f1a3ffe5e37c0a720",
            ),
            (
                128,
                1,
                "c6f80e05d6fb45cdf20891e0ea639a09fd8e2e3258ad614a40048074545021f2",
            ),
            (
                128,
                55,
                "8d5b3248f74013f2e4c4bdd23fa65ab0ff5867c3730d72674f360f46652560bc",
            ),
            (
                128,
                56,
                "d332f817aa7c09a999e7e3ab9e4d22f6bca5a6e9efdc2f39430f6fa05a60d547",
            ),
            (
                128,
                64,
                "ab8e036db15e50d4f652c2c6037a4f5b16844540fb0b3961efe91e3470ac3588",
            ),
            (
                128,
                65,
                "89ea1b9821ffff3b9a7e6e44420d0e6c9d6346d8aab1fea3d9770a03278d0957",
            ),
            (
                128,
                300,
                "50603dd6b1545cdb0ec8207df6183be5983f20575f8696b489e8c0552ebfc4c5",
            ),
            (
                128,
                70000,
                "139387c949685e9d2f6fbdc4a22c088564143dfce7a3d8d3d6d7f2b47a3512b1",
            ),
            (
                131,
                0,
                "e5609c771bcc676d17a6e2062c20f3ba9544fa0bda69a7842628daa2e20f7836",
            ),
            (
                131,
                1,
                "ae84fc2f70da3f5f597a5c5af75cb4817eb9360f93be92ea9f8057d7370d88cf",
            ),
            (
                131,
                55,
                "104c0200e2e7ab5a8b577ef2b7507b4f0d5a5dc7c6119513af864ad82a9e0f8c",
            ),
            (
                131,
                56,
                "b0be423fdc2645b193510b8caeda9a08efcfa97b030f98e4559db308d83916a6",
            ),
            (
                131,
                64,
                "ce2ee0f02ed768b59e376b450c91ececc3fb27d140fb3f60b368fc582a9acef7",
            ),
            (
                131,
                65,
                "bd82bc0e83272e4ae866f84fba7ee17d8d81a43994ab485e8ecbbca8ad2f407d",
            ),
            (
                131,
                300,
                "f453c133c3161a4db2823ad152b9aefdb9dfd075fc2314efc9aefa1e82e4b5d1",
            ),
            (
                131,
                70000,
                "000dc8cbb7c916039f7398ddeb23faaf5e30bbdbc9b05a68d1aa259663dfe651",
            ),
            (
                200,
                0,
                "46a406b4a4f15adcdcb666b3e458603d8daeed783f7ee0c85e231f1588e0ba65",
            ),
            (
                200,
                1,
                "2a5c882ccb6911b5bb8cfbcff15d695ac91d955af17bb94e898ebcca77a6a9e7",
            ),
            (
                200,
                55,
                "40b668b6625ddfeb1ae2be3cfac5fa71a303d9556ef2825ca2fed0f0c2fa2ff5",
            ),
            (
                200,
                56,
                "4833e7bce89495413c085e426861d4499d7fdf12bb60b1e2dd121cc2176f857e",
            ),
            (
                200,
                64,
                "386e3933f9bd362b22ebb279451a9008c16e52912072dd299799e60c2339187b",
            ),
            (
                200,
                65,
                "9803d3f5f10fbe22b4042122a2db6173e55ed50cbbf670bdecaa5282b87b57d5",
            ),
            (
                200,
                300,
                "ea32154d5ea980b5f873970750b06e7c3a5f8f40902c77e854c6aafa1520dbfb",
            ),
            (
                200,
                70000,
                "eb6d1778bcaf18c92bbdb324bb268b4ad48daa1601cdee69778bfc6ab18478e3",
            ),
        ];
        for (k, n, want) in mac {
            assert_eq!(
                hex(&hmac(&msg(*k, 11), &msg(*n, 5))),
                *want,
                "key {k} len {n}"
            );
        }
    }
}
