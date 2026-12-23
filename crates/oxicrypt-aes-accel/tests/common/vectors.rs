//! Published answers of the two operations, for the unit tests of each module
//! and the tests of its state.

#![allow(unreachable_pub)]

/// The key schedule of FIPS 197 Appendix A.1, whose first words are the key.
#[rustfmt::skip]
const SCHEDULE: [u32; 44] = [
    0x2b7e_1516, 0x28ae_d2a6, 0xabf7_1588, 0x09cf_4f3c,
    0xa0fa_fe17, 0x8854_2cb1, 0x23a3_3939, 0x2a6c_7605,
    0xf2c2_95f2, 0x7a96_b943, 0x5935_807a, 0x7359_f67f,
    0x3d80_477d, 0x4716_fe3e, 0x1e23_7e44, 0x6d7a_883b,
    0xef44_a541, 0xa852_5b7f, 0xb671_253b, 0xdb0b_ad00,
    0xd4d1_c6f8, 0x7c83_9d87, 0xcaf2_b8bc, 0x11f9_15bc,
    0x6d88_a37a, 0x110b_3efd, 0xdbf9_8641, 0xca00_93fd,
    0x4e54_f70e, 0x5f5f_c9f3, 0x84a6_4fb2, 0x4ea6_dc4f,
    0xead2_7321, 0xb58d_bad2, 0x312b_f560, 0x7f8d_292f,
    0xac77_66f3, 0x19fa_dc21, 0x28d1_2941, 0x575c_006e,
    0xd014_f9a8, 0xc9ee_2589, 0xe13f_0cc8, 0xb663_0ca6,
];

/// [`SCHEDULE`] as bytes, for 10 rounds.
pub fn schedule() -> std::vec::Vec<u8> {
    SCHEDULE.iter().flat_map(|w| w.to_be_bytes()).collect()
}

/// The input and output of FIPS 197 Appendix B, under the same key.
pub const PLAINTEXT: [u8; 16] = 0x3243_f6a8_885a_308d_3131_98a2_e037_0734_u128.to_be_bytes();
pub const CIPHERTEXT: [u8; 16] = 0x3925_841d_02dc_09fb_dc11_8597_196a_0b32_u128.to_be_bytes();

/// The hash subkey H, the ciphertext block C and X1 = C * H of test case 2 of
/// McGrew and Viega, "The Galois/Counter Mode of Operation (GCM)".
pub const SUBKEY: [u8; 16] = 0x66e9_4bd4_ef8a_2c3b_884c_fa59_ca34_2b2e_u128.to_be_bytes();
pub const BLOCK: [u8; 16] = 0x0388_dace_60b6_a392_f328_c2b9_71b2_fe78_u128.to_be_bytes();
pub const PRODUCT: [u8; 16] = 0x5e2e_c746_9170_6288_2c85_b068_5353_deb7_u128.to_be_bytes();
