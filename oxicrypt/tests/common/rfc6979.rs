//! The ECDSA signatures of RFC 6979 A.2.5 (P-256 with SHA-256) and A.2.6
//! (P-384 with SHA-384), as hexadecimal text. The DER of each is written
//! out beside it, and is what `openssl asn1parse` reads back as `r` and `s`.

/// The key and the signatures of one curve.
pub(crate) struct Vectors {
    /// `Ux` and `Uy`.
    pub(crate) x: &'static str,
    pub(crate) y: &'static str,
    pub(crate) signed: [Signed; 2],
}

/// One signature.
pub(crate) struct Signed {
    pub(crate) message: &'static str,
    pub(crate) r: &'static str,
    pub(crate) s: &'static str,
    /// The bytes of the DER encoding before `r`, and between `r` and `s`.
    pub(crate) before_r: &'static str,
    pub(crate) before_s: &'static str,
}

impl Vectors {
    /// `0x04 || X || Y`.
    pub(crate) fn public_key(&self) -> String {
        format!("04{}{}", self.x, self.y)
    }
}

impl Signed {
    /// `r || s`.
    pub(crate) fn raw(&self) -> String {
        format!("{}{}", self.r, self.s)
    }

    pub(crate) fn der(&self) -> String {
        format!("{}{}{}{}", self.before_r, self.r, self.before_s, self.s)
    }
}

pub(crate) const P256: Vectors = Vectors {
    x: "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
    y: "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
    signed: [
        Signed {
            message: "sample",
            r: "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            s: "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
            before_r: "3046022100",
            before_s: "022100",
        },
        Signed {
            message: "test",
            r: "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
            s: "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
            before_r: "3045022100",
            before_s: "0220",
        },
    ],
};

pub(crate) const P384: Vectors = Vectors {
    x: "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64\
        DEF8F0EA9055866064A254515480BC13",
    y: "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1\
        288B231C3AE0D4FE7344FD2533264720",
    signed: [
        Signed {
            message: "sample",
            r: "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C\
                81A648152E44ACF96E36DD1E80FABE46",
            s: "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F\
                A329C145786E679E7B82C71A38628AC8",
            before_r: "3066023100",
            before_s: "023100",
        },
        Signed {
            message: "test",
            r: "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB\
                0542A7F0812998DA8F1DD3CA3CF023DB",
            s: "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0\
                6A739F040649A667BF3B828246BAA5A5",
            before_r: "3066023100",
            before_s: "023100",
        },
    ],
};
