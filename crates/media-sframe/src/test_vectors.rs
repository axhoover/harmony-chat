//! RFC 9605 Appendix C test vectors, transcribed VERBATIM from the published RFC
//! text (https://www.rfc-editor.org/rfc/rfc9605, Appendix C) — the specification's
//! own ground truth. Generated offline from the RFC; DO NOT hand-edit.
#![allow(clippy::unreadable_literal)]

pub(crate) struct HeaderVec {
    pub kid: u64,
    pub ctr: u64,
    pub header_hex: &'static str,
}

pub(crate) struct AeadVec {
    pub cipher_suite: u16,
    pub key_hex: &'static str,
    pub enc_key_hex: &'static str,
    pub auth_key_hex: &'static str,
    pub nonce_hex: &'static str,
    pub aad_hex: &'static str,
    pub pt_hex: &'static str,
    pub ct_hex: &'static str,
}

pub(crate) struct SframeVec {
    pub cipher_suite: u16,
    pub kid: u64,
    pub ctr: u64,
    pub base_key_hex: &'static str,
    pub sframe_secret_hex: &'static str,
    pub sframe_key_hex: &'static str,
    pub sframe_salt_hex: &'static str,
    pub metadata_hex: &'static str,
    pub nonce_hex: &'static str,
    pub pt_hex: &'static str,
    pub ct_hex: &'static str,
}

pub(crate) const HEADER_VECTORS: &[HeaderVec] = &[
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0000000000000000,
        header_hex: "00",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0000000000000001,
        header_hex: "01",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x00000000000000ff,
        header_hex: "08ff",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0000000000000100,
        header_hex: "090100",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x000000000000ffff,
        header_hex: "09ffff",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0000000000010000,
        header_hex: "0a010000",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0000000000ffffff,
        header_hex: "0affffff",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0000000001000000,
        header_hex: "0b01000000",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x00000000ffffffff,
        header_hex: "0bffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0000000100000000,
        header_hex: "0c0100000000",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x000000ffffffffff,
        header_hex: "0cffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0000010000000000,
        header_hex: "0d010000000000",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0000ffffffffffff,
        header_hex: "0dffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0001000000000000,
        header_hex: "0e01000000000000",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x00ffffffffffffff,
        header_hex: "0effffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0x0100000000000000,
        header_hex: "0f0100000000000000",
    },
    HeaderVec {
        kid: 0x0000000000000000,
        ctr: 0xffffffffffffffff,
        header_hex: "0fffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0000000000000000,
        header_hex: "10",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0000000000000001,
        header_hex: "11",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x00000000000000ff,
        header_hex: "18ff",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0000000000000100,
        header_hex: "190100",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x000000000000ffff,
        header_hex: "19ffff",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0000000000010000,
        header_hex: "1a010000",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0000000000ffffff,
        header_hex: "1affffff",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0000000001000000,
        header_hex: "1b01000000",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x00000000ffffffff,
        header_hex: "1bffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0000000100000000,
        header_hex: "1c0100000000",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x000000ffffffffff,
        header_hex: "1cffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0000010000000000,
        header_hex: "1d010000000000",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0000ffffffffffff,
        header_hex: "1dffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0001000000000000,
        header_hex: "1e01000000000000",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x00ffffffffffffff,
        header_hex: "1effffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0x0100000000000000,
        header_hex: "1f0100000000000000",
    },
    HeaderVec {
        kid: 0x0000000000000001,
        ctr: 0xffffffffffffffff,
        header_hex: "1fffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0000000000000000,
        header_hex: "80ff",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0000000000000001,
        header_hex: "81ff",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x00000000000000ff,
        header_hex: "88ffff",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0000000000000100,
        header_hex: "89ff0100",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x000000000000ffff,
        header_hex: "89ffffff",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0000000000010000,
        header_hex: "8aff010000",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0000000000ffffff,
        header_hex: "8affffffff",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0000000001000000,
        header_hex: "8bff01000000",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x00000000ffffffff,
        header_hex: "8bffffffffff",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0000000100000000,
        header_hex: "8cff0100000000",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x000000ffffffffff,
        header_hex: "8cffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0000010000000000,
        header_hex: "8dff010000000000",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0000ffffffffffff,
        header_hex: "8dffffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0001000000000000,
        header_hex: "8eff01000000000000",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x00ffffffffffffff,
        header_hex: "8effffffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0x0100000000000000,
        header_hex: "8fff0100000000000000",
    },
    HeaderVec {
        kid: 0x00000000000000ff,
        ctr: 0xffffffffffffffff,
        header_hex: "8fffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0000000000000000,
        header_hex: "900100",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0000000000000001,
        header_hex: "910100",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x00000000000000ff,
        header_hex: "980100ff",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0000000000000100,
        header_hex: "9901000100",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x000000000000ffff,
        header_hex: "990100ffff",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0000000000010000,
        header_hex: "9a0100010000",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0000000000ffffff,
        header_hex: "9a0100ffffff",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0000000001000000,
        header_hex: "9b010001000000",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x00000000ffffffff,
        header_hex: "9b0100ffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0000000100000000,
        header_hex: "9c01000100000000",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x000000ffffffffff,
        header_hex: "9c0100ffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0000010000000000,
        header_hex: "9d0100010000000000",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0000ffffffffffff,
        header_hex: "9d0100ffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0001000000000000,
        header_hex: "9e010001000000000000",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x00ffffffffffffff,
        header_hex: "9e0100ffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0x0100000000000000,
        header_hex: "9f01000100000000000000",
    },
    HeaderVec {
        kid: 0x0000000000000100,
        ctr: 0xffffffffffffffff,
        header_hex: "9f0100ffffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0000000000000000,
        header_hex: "90ffff",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0000000000000001,
        header_hex: "91ffff",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x00000000000000ff,
        header_hex: "98ffffff",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0000000000000100,
        header_hex: "99ffff0100",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x000000000000ffff,
        header_hex: "99ffffffff",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0000000000010000,
        header_hex: "9affff010000",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0000000000ffffff,
        header_hex: "9affffffffff",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0000000001000000,
        header_hex: "9bffff01000000",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x00000000ffffffff,
        header_hex: "9bffffffffffff",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0000000100000000,
        header_hex: "9cffff0100000000",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x000000ffffffffff,
        header_hex: "9cffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0000010000000000,
        header_hex: "9dffff010000000000",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0000ffffffffffff,
        header_hex: "9dffffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0001000000000000,
        header_hex: "9effff01000000000000",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x00ffffffffffffff,
        header_hex: "9effffffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0x0100000000000000,
        header_hex: "9fffff0100000000000000",
    },
    HeaderVec {
        kid: 0x000000000000ffff,
        ctr: 0xffffffffffffffff,
        header_hex: "9fffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0000000000000000,
        header_hex: "a0010000",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0000000000000001,
        header_hex: "a1010000",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x00000000000000ff,
        header_hex: "a8010000ff",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0000000000000100,
        header_hex: "a90100000100",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x000000000000ffff,
        header_hex: "a9010000ffff",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0000000000010000,
        header_hex: "aa010000010000",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0000000000ffffff,
        header_hex: "aa010000ffffff",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0000000001000000,
        header_hex: "ab01000001000000",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x00000000ffffffff,
        header_hex: "ab010000ffffffff",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0000000100000000,
        header_hex: "ac0100000100000000",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x000000ffffffffff,
        header_hex: "ac010000ffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0000010000000000,
        header_hex: "ad010000010000000000",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0000ffffffffffff,
        header_hex: "ad010000ffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0001000000000000,
        header_hex: "ae01000001000000000000",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x00ffffffffffffff,
        header_hex: "ae010000ffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0x0100000000000000,
        header_hex: "af0100000100000000000000",
    },
    HeaderVec {
        kid: 0x0000000000010000,
        ctr: 0xffffffffffffffff,
        header_hex: "af010000ffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0000000000000000,
        header_hex: "a0ffffff",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0000000000000001,
        header_hex: "a1ffffff",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x00000000000000ff,
        header_hex: "a8ffffffff",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0000000000000100,
        header_hex: "a9ffffff0100",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x000000000000ffff,
        header_hex: "a9ffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0000000000010000,
        header_hex: "aaffffff010000",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0000000000ffffff,
        header_hex: "aaffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0000000001000000,
        header_hex: "abffffff01000000",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x00000000ffffffff,
        header_hex: "abffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0000000100000000,
        header_hex: "acffffff0100000000",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x000000ffffffffff,
        header_hex: "acffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0000010000000000,
        header_hex: "adffffff010000000000",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0000ffffffffffff,
        header_hex: "adffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0001000000000000,
        header_hex: "aeffffff01000000000000",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x00ffffffffffffff,
        header_hex: "aeffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0x0100000000000000,
        header_hex: "afffffff0100000000000000",
    },
    HeaderVec {
        kid: 0x0000000000ffffff,
        ctr: 0xffffffffffffffff,
        header_hex: "afffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0000000000000000,
        header_hex: "b001000000",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0000000000000001,
        header_hex: "b101000000",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x00000000000000ff,
        header_hex: "b801000000ff",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0000000000000100,
        header_hex: "b9010000000100",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x000000000000ffff,
        header_hex: "b901000000ffff",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0000000000010000,
        header_hex: "ba01000000010000",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0000000000ffffff,
        header_hex: "ba01000000ffffff",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0000000001000000,
        header_hex: "bb0100000001000000",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x00000000ffffffff,
        header_hex: "bb01000000ffffffff",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0000000100000000,
        header_hex: "bc010000000100000000",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x000000ffffffffff,
        header_hex: "bc01000000ffffffffff",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0000010000000000,
        header_hex: "bd01000000010000000000",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0000ffffffffffff,
        header_hex: "bd01000000ffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0001000000000000,
        header_hex: "be0100000001000000000000",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x00ffffffffffffff,
        header_hex: "be01000000ffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0x0100000000000000,
        header_hex: "bf010000000100000000000000",
    },
    HeaderVec {
        kid: 0x0000000001000000,
        ctr: 0xffffffffffffffff,
        header_hex: "bf01000000ffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0000000000000000,
        header_hex: "b0ffffffff",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0000000000000001,
        header_hex: "b1ffffffff",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x00000000000000ff,
        header_hex: "b8ffffffffff",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0000000000000100,
        header_hex: "b9ffffffff0100",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x000000000000ffff,
        header_hex: "b9ffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0000000000010000,
        header_hex: "baffffffff010000",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0000000000ffffff,
        header_hex: "baffffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0000000001000000,
        header_hex: "bbffffffff01000000",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x00000000ffffffff,
        header_hex: "bbffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0000000100000000,
        header_hex: "bcffffffff0100000000",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x000000ffffffffff,
        header_hex: "bcffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0000010000000000,
        header_hex: "bdffffffff010000000000",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0000ffffffffffff,
        header_hex: "bdffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0001000000000000,
        header_hex: "beffffffff01000000000000",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x00ffffffffffffff,
        header_hex: "beffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0x0100000000000000,
        header_hex: "bfffffffff0100000000000000",
    },
    HeaderVec {
        kid: 0x00000000ffffffff,
        ctr: 0xffffffffffffffff,
        header_hex: "bfffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0000000000000000,
        header_hex: "c00100000000",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0000000000000001,
        header_hex: "c10100000000",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x00000000000000ff,
        header_hex: "c80100000000ff",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0000000000000100,
        header_hex: "c901000000000100",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x000000000000ffff,
        header_hex: "c90100000000ffff",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0000000000010000,
        header_hex: "ca0100000000010000",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0000000000ffffff,
        header_hex: "ca0100000000ffffff",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0000000001000000,
        header_hex: "cb010000000001000000",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x00000000ffffffff,
        header_hex: "cb0100000000ffffffff",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0000000100000000,
        header_hex: "cc01000000000100000000",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x000000ffffffffff,
        header_hex: "cc0100000000ffffffffff",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0000010000000000,
        header_hex: "cd0100000000010000000000",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0000ffffffffffff,
        header_hex: "cd0100000000ffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0001000000000000,
        header_hex: "ce010000000001000000000000",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x00ffffffffffffff,
        header_hex: "ce0100000000ffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0x0100000000000000,
        header_hex: "cf01000000000100000000000000",
    },
    HeaderVec {
        kid: 0x0000000100000000,
        ctr: 0xffffffffffffffff,
        header_hex: "cf0100000000ffffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0000000000000000,
        header_hex: "c0ffffffffff",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0000000000000001,
        header_hex: "c1ffffffffff",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x00000000000000ff,
        header_hex: "c8ffffffffffff",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0000000000000100,
        header_hex: "c9ffffffffff0100",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x000000000000ffff,
        header_hex: "c9ffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0000000000010000,
        header_hex: "caffffffffff010000",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0000000000ffffff,
        header_hex: "caffffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0000000001000000,
        header_hex: "cbffffffffff01000000",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x00000000ffffffff,
        header_hex: "cbffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0000000100000000,
        header_hex: "ccffffffffff0100000000",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x000000ffffffffff,
        header_hex: "ccffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0000010000000000,
        header_hex: "cdffffffffff010000000000",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0000ffffffffffff,
        header_hex: "cdffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0001000000000000,
        header_hex: "ceffffffffff01000000000000",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x00ffffffffffffff,
        header_hex: "ceffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0x0100000000000000,
        header_hex: "cfffffffffff0100000000000000",
    },
    HeaderVec {
        kid: 0x000000ffffffffff,
        ctr: 0xffffffffffffffff,
        header_hex: "cfffffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0000000000000000,
        header_hex: "d0010000000000",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0000000000000001,
        header_hex: "d1010000000000",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x00000000000000ff,
        header_hex: "d8010000000000ff",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0000000000000100,
        header_hex: "d90100000000000100",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x000000000000ffff,
        header_hex: "d9010000000000ffff",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0000000000010000,
        header_hex: "da010000000000010000",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0000000000ffffff,
        header_hex: "da010000000000ffffff",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0000000001000000,
        header_hex: "db01000000000001000000",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x00000000ffffffff,
        header_hex: "db010000000000ffffffff",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0000000100000000,
        header_hex: "dc0100000000000100000000",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x000000ffffffffff,
        header_hex: "dc010000000000ffffffffff",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0000010000000000,
        header_hex: "dd010000000000010000000000",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0000ffffffffffff,
        header_hex: "dd010000000000ffffffffffff",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0001000000000000,
        header_hex: "de01000000000001000000000000",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x00ffffffffffffff,
        header_hex: "de010000000000ffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0x0100000000000000,
        header_hex: "df0100000000000100000000000000",
    },
    HeaderVec {
        kid: 0x0000010000000000,
        ctr: 0xffffffffffffffff,
        header_hex: "df010000000000ffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0000000000000000,
        header_hex: "d0ffffffffffff",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0000000000000001,
        header_hex: "d1ffffffffffff",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x00000000000000ff,
        header_hex: "d8ffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0000000000000100,
        header_hex: "d9ffffffffffff0100",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x000000000000ffff,
        header_hex: "d9ffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0000000000010000,
        header_hex: "daffffffffffff010000",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0000000000ffffff,
        header_hex: "daffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0000000001000000,
        header_hex: "dbffffffffffff01000000",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x00000000ffffffff,
        header_hex: "dbffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0000000100000000,
        header_hex: "dcffffffffffff0100000000",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x000000ffffffffff,
        header_hex: "dcffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0000010000000000,
        header_hex: "ddffffffffffff010000000000",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0000ffffffffffff,
        header_hex: "ddffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0001000000000000,
        header_hex: "deffffffffffff01000000000000",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x00ffffffffffffff,
        header_hex: "deffffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0x0100000000000000,
        header_hex: "dfffffffffffff0100000000000000",
    },
    HeaderVec {
        kid: 0x0000ffffffffffff,
        ctr: 0xffffffffffffffff,
        header_hex: "dfffffffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0000000000000000,
        header_hex: "e001000000000000",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0000000000000001,
        header_hex: "e101000000000000",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x00000000000000ff,
        header_hex: "e801000000000000ff",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0000000000000100,
        header_hex: "e9010000000000000100",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x000000000000ffff,
        header_hex: "e901000000000000ffff",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0000000000010000,
        header_hex: "ea01000000000000010000",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0000000000ffffff,
        header_hex: "ea01000000000000ffffff",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0000000001000000,
        header_hex: "eb0100000000000001000000",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x00000000ffffffff,
        header_hex: "eb01000000000000ffffffff",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0000000100000000,
        header_hex: "ec010000000000000100000000",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x000000ffffffffff,
        header_hex: "ec01000000000000ffffffffff",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0000010000000000,
        header_hex: "ed01000000000000010000000000",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0000ffffffffffff,
        header_hex: "ed01000000000000ffffffffffff",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0001000000000000,
        header_hex: "ee0100000000000001000000000000",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x00ffffffffffffff,
        header_hex: "ee01000000000000ffffffffffffff",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0x0100000000000000,
        header_hex: "ef010000000000000100000000000000",
    },
    HeaderVec {
        kid: 0x0001000000000000,
        ctr: 0xffffffffffffffff,
        header_hex: "ef01000000000000ffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0000000000000000,
        header_hex: "e0ffffffffffffff",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0000000000000001,
        header_hex: "e1ffffffffffffff",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x00000000000000ff,
        header_hex: "e8ffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0000000000000100,
        header_hex: "e9ffffffffffffff0100",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x000000000000ffff,
        header_hex: "e9ffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0000000000010000,
        header_hex: "eaffffffffffffff010000",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0000000000ffffff,
        header_hex: "eaffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0000000001000000,
        header_hex: "ebffffffffffffff01000000",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x00000000ffffffff,
        header_hex: "ebffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0000000100000000,
        header_hex: "ecffffffffffffff0100000000",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x000000ffffffffff,
        header_hex: "ecffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0000010000000000,
        header_hex: "edffffffffffffff010000000000",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0000ffffffffffff,
        header_hex: "edffffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0001000000000000,
        header_hex: "eeffffffffffffff01000000000000",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x00ffffffffffffff,
        header_hex: "eeffffffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0x0100000000000000,
        header_hex: "efffffffffffffff0100000000000000",
    },
    HeaderVec {
        kid: 0x00ffffffffffffff,
        ctr: 0xffffffffffffffff,
        header_hex: "efffffffffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0000000000000000,
        header_hex: "f00100000000000000",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0000000000000001,
        header_hex: "f10100000000000000",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x00000000000000ff,
        header_hex: "f80100000000000000ff",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0000000000000100,
        header_hex: "f901000000000000000100",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x000000000000ffff,
        header_hex: "f90100000000000000ffff",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0000000000010000,
        header_hex: "fa0100000000000000010000",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0000000000ffffff,
        header_hex: "fa0100000000000000ffffff",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0000000001000000,
        header_hex: "fb010000000000000001000000",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x00000000ffffffff,
        header_hex: "fb0100000000000000ffffffff",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0000000100000000,
        header_hex: "fc01000000000000000100000000",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x000000ffffffffff,
        header_hex: "fc0100000000000000ffffffffff",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0000010000000000,
        header_hex: "fd0100000000000000010000000000",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0000ffffffffffff,
        header_hex: "fd0100000000000000ffffffffffff",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0001000000000000,
        header_hex: "fe010000000000000001000000000000",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x00ffffffffffffff,
        header_hex: "fe0100000000000000ffffffffffffff",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0x0100000000000000,
        header_hex: "ff01000000000000000100000000000000",
    },
    HeaderVec {
        kid: 0x0100000000000000,
        ctr: 0xffffffffffffffff,
        header_hex: "ff0100000000000000ffffffffffffffff",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0000000000000000,
        header_hex: "f0ffffffffffffffff",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0000000000000001,
        header_hex: "f1ffffffffffffffff",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x00000000000000ff,
        header_hex: "f8ffffffffffffffffff",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0000000000000100,
        header_hex: "f9ffffffffffffffff0100",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x000000000000ffff,
        header_hex: "f9ffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0000000000010000,
        header_hex: "faffffffffffffffff010000",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0000000000ffffff,
        header_hex: "faffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0000000001000000,
        header_hex: "fbffffffffffffffff01000000",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x00000000ffffffff,
        header_hex: "fbffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0000000100000000,
        header_hex: "fcffffffffffffffff0100000000",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x000000ffffffffff,
        header_hex: "fcffffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0000010000000000,
        header_hex: "fdffffffffffffffff010000000000",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0000ffffffffffff,
        header_hex: "fdffffffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0001000000000000,
        header_hex: "feffffffffffffffff01000000000000",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x00ffffffffffffff,
        header_hex: "feffffffffffffffffffffffffffffff",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0x0100000000000000,
        header_hex: "ffffffffffffffffff0100000000000000",
    },
    HeaderVec {
        kid: 0xffffffffffffffff,
        ctr: 0xffffffffffffffff,
        header_hex: "ffffffffffffffffffffffffffffffffff",
    },
];

pub(crate) const AEAD_VECTORS: &[AeadVec] = &[
    AeadVec {
        cipher_suite: 0x0001,
        key_hex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        enc_key_hex: "000102030405060708090a0b0c0d0e0f",
        auth_key_hex: "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        nonce_hex: "101112131415161718191a1b",
        aad_hex: "4945544620534672616d65205747",
        pt_hex: "64726166742d696574662d736672616d652d656e63",
        ct_hex: "6339af04ada1d064688a442b8dc69d5b6bfa40f4bef0583e8081069cc60705",
    },
    AeadVec {
        cipher_suite: 0x0002,
        key_hex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        enc_key_hex: "000102030405060708090a0b0c0d0e0f",
        auth_key_hex: "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        nonce_hex: "101112131415161718191a1b",
        aad_hex: "4945544620534672616d65205747",
        pt_hex: "64726166742d696574662d736672616d652d656e63",
        ct_hex: "6339af04ada1d064688a442b8dc69d5b6bfa40f4be6e93b7da076927bb",
    },
    AeadVec {
        cipher_suite: 0x0003,
        key_hex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        enc_key_hex: "000102030405060708090a0b0c0d0e0f",
        auth_key_hex: "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        nonce_hex: "101112131415161718191a1b",
        aad_hex: "4945544620534672616d65205747",
        pt_hex: "64726166742d696574662d736672616d652d656e63",
        ct_hex: "6339af04ada1d064688a442b8dc69d5b6bfa40f4be09480509",
    },
];

pub(crate) const SFRAME_VECTORS: &[SframeVec] = &[
    SframeVec {
        cipher_suite: 0x0001,
        kid: 0x0000000000000123,
        ctr: 0x0000000000004567,
        base_key_hex: "000102030405060708090a0b0c0d0e0f",
        sframe_secret_hex: "d926952ca8b7ec4a95941d1ada3a5203ceff8cceee34f574d23909eb314c40c0",
        sframe_key_hex: "3f7d9a7c83ae8e1c8a11ae695ab59314b367e359fadac7b9c46b2bc6f81f46e16b96f0811868d59402b7e870102720b3",
        sframe_salt_hex: "50b29329a04dc0f184ac3168",
        metadata_hex: "4945544620534672616d65205747",
        nonce_hex: "50b29329a04dc0f184ac740f",
        pt_hex: "64726166742d696574662d736672616d652d656e63",
        ct_hex: "9901234567449408b6f490086165b9d6f62b24ae1a59a56486b4ae8ed036b88912e24f11",
    },
    SframeVec {
        cipher_suite: 0x0002,
        kid: 0x0000000000000123,
        ctr: 0x0000000000004567,
        base_key_hex: "000102030405060708090a0b0c0d0e0f",
        sframe_secret_hex: "d926952ca8b7ec4a95941d1ada3a5203ceff8cceee34f574d23909eb314c40c0",
        sframe_key_hex: "e2ec5c797540310483b16bf6e7a570d2a27d192fe869c7ccd8584a8d9dab91549fbe553f5113461ec6aa83bf3865553e",
        sframe_salt_hex: "e68ac8dd3d02fbcd368c5577",
        metadata_hex: "4945544620534672616d65205747",
        nonce_hex: "e68ac8dd3d02fbcd368c1010",
        pt_hex: "64726166742d696574662d736672616d652d656e63",
        ct_hex: "99012345673f31438db4d09434e43afa0f8a2f00867a2be085046a9f5cb4f101d607",
    },
    SframeVec {
        cipher_suite: 0x0003,
        kid: 0x0000000000000123,
        ctr: 0x0000000000004567,
        base_key_hex: "000102030405060708090a0b0c0d0e0f",
        sframe_secret_hex: "d926952ca8b7ec4a95941d1ada3a5203ceff8cceee34f574d23909eb314c40c0",
        sframe_key_hex: "2c5703089cbb8c583475e4fc461d97d18809df79b6d550f78eb6d50ffa80d89211d57909934f46f5405e38cd583c69fe",
        sframe_salt_hex: "38c16e4f5159700c00c7f350",
        metadata_hex: "4945544620534672616d65205747",
        nonce_hex: "38c16e4f5159700c00c7b637",
        pt_hex: "64726166742d696574662d736672616d652d656e63",
        ct_hex: "990123456717fc8af28a5a695afcfc6c8df6358a17e26b2fcb3bae32e443",
    },
    SframeVec {
        cipher_suite: 0x0004,
        kid: 0x0000000000000123,
        ctr: 0x0000000000004567,
        base_key_hex: "000102030405060708090a0b0c0d0e0f",
        sframe_secret_hex: "d926952ca8b7ec4a95941d1ada3a5203ceff8cceee34f574d23909eb314c40c0",
        sframe_key_hex: "d34f547f4ca4f9a7447006fe7fcbf768",
        sframe_salt_hex: "75234edefe07819026751816",
        metadata_hex: "4945544620534672616d65205747",
        nonce_hex: "75234edefe07819026755d71",
        pt_hex: "64726166742d696574662d736672616d652d656e63",
        ct_hex: "9901234567b7412c2513a1b66dbb48841bbaf17f598751176ad847681a69c6d0b091c07018ce4adb34eb",
    },
    SframeVec {
        cipher_suite: 0x0005,
        kid: 0x0000000000000123,
        ctr: 0x0000000000004567,
        base_key_hex: "000102030405060708090a0b0c0d0e0f",
        sframe_secret_hex: "0fc3ea6de6aac97a35f194cf9bed94d4b5230f1cb45a785c9fe5dce9c188938ab6ba005bc4c0a19181599e9d1bcf7b74aca48b60bf5e254e546d809313e083a3",
        sframe_key_hex: "d3e27b0d4a5ae9e55df01a70e6d4d28d969b246e2936f4b7a5d9b494da6b9633",
        sframe_salt_hex: "84991c167b8cd23c93708ec7",
        metadata_hex: "4945544620534672616d65205747",
        nonce_hex: "84991c167b8cd23c9370cba0",
        pt_hex: "64726166742d696574662d736672616d652d656e63",
        ct_hex: "990123456794f509d36e9beacb0e261d99c7d1e972f1fed787d4049f17ca21353c1cc24d56ceabced279",
    },
];
