//! Field arithmetic modulo `2^255 - 19` for CryptoNote hash-to-point.
//!
//! This is a direct port of the field representation used by the reference
//! `crypto-ops.c`. Limbs alternate between 26 and 25 bits. The implementation
//! favours clarity over the reference's hand scheduled carry chains; every
//! operation still produces the same canonical field element.

#[derive(Clone, Debug)]
pub(crate) struct FieldElement(pub [i128; 10]);

const EXP_PM2: [u8; 32] = [
    0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];
const EXP_QM5D8: [u8; 32] = [
    0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f,
];

const FE_MA: FieldElement = FieldElement([-486662, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
const FE_MA2: FieldElement = FieldElement([-12721188, -3529, 0, 0, 0, 0, 0, 0, 0, 0]);
const FE_SQRTM1: FieldElement = FieldElement([
    -32595792, -7943725, 9377950, 3500415, 12389472, -272473, -25146209, -2005654, 326686, 11406482,
]);
const FE_FFFB1: FieldElement = FieldElement([
    -31702527, -2466483, -26106795, -12203692, -12169197, -321052, 14850977, -10296299, -16929438,
    -407568,
]);
const FE_FFFB2: FieldElement = FieldElement([
    8166131, -6741800, -17040804, 3154616, 21461005, 1466302, -30876704, -6368709, 10503587,
    -13363080,
]);
const FE_FFFB3: FieldElement = FieldElement([
    -13620103, 14639558, 4532995, 7679154, 16815101, -15883539, -22863840, -14813421, 13716513,
    -6477756,
]);
const FE_FFFB4: FieldElement = FieldElement([
    -21786234, -12173074, 21573800, 4524538, -4645904, 16204591, 8012863, -8444712, 3212926,
    6885324,
]);

impl FieldElement {
    pub fn zero() -> Self {
        Self([0; 10])
    }

    pub fn one() -> Self {
        let mut out = Self::zero();
        out.0[0] = 1;
        out
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut h = [0_i128; 10];
        h[0] = i128::from(load_4(bytes, 0));
        h[1] = i128::from(load_3(bytes, 4)) << 6;
        h[2] = i128::from(load_3(bytes, 7)) << 5;
        h[3] = i128::from(load_3(bytes, 10)) << 3;
        h[4] = i128::from(load_3(bytes, 13)) << 2;
        h[5] = i128::from(load_4(bytes, 16));
        h[6] = i128::from(load_3(bytes, 20)) << 7;
        h[7] = i128::from(load_3(bytes, 23)) << 5;
        h[8] = i128::from(load_3(bytes, 26)) << 4;
        h[9] = i128::from(load_3(bytes, 29)) << 2;

        let carry9 = (h[9] + (1_i128 << 24)) >> 25;
        h[0] += carry9 * 19;
        h[9] -= carry9 << 25;
        let carry1 = (h[1] + (1_i128 << 24)) >> 25;
        h[2] += carry1;
        h[1] -= carry1 << 25;
        let carry3 = (h[3] + (1_i128 << 24)) >> 25;
        h[4] += carry3;
        h[3] -= carry3 << 25;
        let carry5 = (h[5] + (1_i128 << 24)) >> 25;
        h[6] += carry5;
        h[5] -= carry5 << 25;
        let carry7 = (h[7] + (1_i128 << 24)) >> 25;
        h[8] += carry7;
        h[7] -= carry7 << 25;

        let carry0 = (h[0] + (1_i128 << 25)) >> 26;
        h[1] += carry0;
        h[0] -= carry0 << 26;
        let carry2 = (h[2] + (1_i128 << 25)) >> 26;
        h[3] += carry2;
        h[2] -= carry2 << 26;
        let carry4 = (h[4] + (1_i128 << 25)) >> 26;
        h[5] += carry4;
        h[4] -= carry4 << 26;
        let carry6 = (h[6] + (1_i128 << 25)) >> 26;
        h[7] += carry6;
        h[6] -= carry6 << 26;
        let carry8 = (h[8] + (1_i128 << 25)) >> 26;
        h[9] += carry8;
        h[8] -= carry8 << 26;
        Self(h)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        let mut h = self.0;
        let mut q = (19 * h[9] + (1_i128 << 24)) >> 25;
        q = (h[0] + q) >> 26;
        q = (h[1] + q) >> 25;
        q = (h[2] + q) >> 26;
        q = (h[3] + q) >> 25;
        q = (h[4] + q) >> 26;
        q = (h[5] + q) >> 25;
        q = (h[6] + q) >> 26;
        q = (h[7] + q) >> 25;
        q = (h[8] + q) >> 26;
        q = (h[9] + q) >> 25;
        h[0] += 19 * q;

        for index in 0..9 {
            let bits = limb_bits(index);
            let carry = h[index] >> bits;
            h[index + 1] += carry;
            h[index] -= carry << bits;
        }
        let carry9 = h[9] >> 25;
        h[9] -= carry9 << 25;

        let mut out = [0_u8; 32];
        out[0] = h[0] as u8;
        out[1] = (h[0] >> 8) as u8;
        out[2] = (h[0] >> 16) as u8;
        out[3] = ((h[0] >> 24) | (h[1] << 2)) as u8;
        out[4] = (h[1] >> 6) as u8;
        out[5] = (h[1] >> 14) as u8;
        out[6] = ((h[1] >> 22) | (h[2] << 3)) as u8;
        out[7] = (h[2] >> 5) as u8;
        out[8] = (h[2] >> 13) as u8;
        out[9] = ((h[2] >> 21) | (h[3] << 5)) as u8;
        out[10] = (h[3] >> 3) as u8;
        out[11] = (h[3] >> 11) as u8;
        out[12] = ((h[3] >> 19) | (h[4] << 6)) as u8;
        out[13] = (h[4] >> 2) as u8;
        out[14] = (h[4] >> 10) as u8;
        out[15] = (h[4] >> 18) as u8;
        out[16] = h[5] as u8;
        out[17] = (h[5] >> 8) as u8;
        out[18] = (h[5] >> 16) as u8;
        out[19] = ((h[5] >> 24) | (h[6] << 1)) as u8;
        out[20] = (h[6] >> 7) as u8;
        out[21] = (h[6] >> 15) as u8;
        out[22] = ((h[6] >> 23) | (h[7] << 3)) as u8;
        out[23] = (h[7] >> 5) as u8;
        out[24] = (h[7] >> 13) as u8;
        out[25] = ((h[7] >> 21) | (h[8] << 4)) as u8;
        out[26] = (h[8] >> 4) as u8;
        out[27] = (h[8] >> 12) as u8;
        out[28] = ((h[8] >> 20) | (h[9] << 6)) as u8;
        out[29] = (h[9] >> 2) as u8;
        out[30] = (h[9] >> 10) as u8;
        out[31] = (h[9] >> 18) as u8;
        out
    }

    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = self.clone();
        for index in 0..10 {
            out.0[index] += rhs.0[index];
        }
        out.normalized()
    }

    pub fn sub(&self, rhs: &Self) -> Self {
        let mut out = self.clone();
        for index in 0..10 {
            out.0[index] -= rhs.0[index];
        }
        out.normalized()
    }

    pub fn neg(&self) -> Self {
        let mut out = Self::zero();
        for index in 0..10 {
            out.0[index] = -self.0[index];
        }
        out.normalized()
    }

    pub fn mul(&self, rhs: &Self) -> Self {
        let mut out = [0_i128; 10];
        for left in 0..10 {
            for right in 0..10 {
                let product = self.0[left] * rhs.0[right];
                let index = left + right;
                // Odd limbs start one bit higher than even limbs. Products of
                // two odd limbs therefore need a factor of two in the same
                // output limb. Limbs at or above 2^255 fold back with 19.
                let odd_product = index % 2 == 0 && left % 2 == 1;
                if index < 10 {
                    out[index] += product * if odd_product { 2 } else { 1 };
                } else {
                    out[index - 10] += product * if odd_product { 38 } else { 19 };
                }
            }
        }
        Self(out).normalized()
    }

    pub fn square(&self) -> Self {
        self.mul(self)
    }

    pub fn square2(&self) -> Self {
        let squared = self.square();
        squared.add(&squared)
    }

    pub fn invert(&self) -> Self {
        self.pow(&EXP_PM2)
    }

    pub fn is_nonzero(&self) -> bool {
        self.to_bytes().iter().any(|byte| *byte != 0)
    }

    pub fn is_negative(&self) -> bool {
        self.to_bytes()[0] & 1 == 1
    }

    fn pow(&self, exponent: &[u8; 32]) -> Self {
        let mut result = Self::one();
        for byte in exponent.iter().rev() {
            for bit in (0..8).rev() {
                result = result.square();
                if (byte >> bit) & 1 == 1 {
                    result = result.mul(self);
                }
            }
        }
        result
    }

    fn normalized(mut self) -> Self {
        // Two passes suffice for the bounds produced by add, sub, and mul. A
        // third pass keeps this robust for the reference's signed constants.
        for _ in 0..3 {
            for index in 0..9 {
                let bits = limb_bits(index);
                let carry = self.0[index] >> bits;
                self.0[index] -= carry << bits;
                self.0[index + 1] += carry;
            }
            let carry = self.0[9] >> 25;
            self.0[9] -= carry << 25;
            self.0[0] += carry * 19;
        }
        self
    }
}

/// Projective point returned by `ge_fromfe_frombytes_vartime`.
pub(crate) struct ProjectivePoint {
    pub x: FieldElement,
    pub y: FieldElement,
    pub z: FieldElement,
}

impl ProjectivePoint {
    /// Compress using `ge_tobytes`: affine `y` with the sign of affine `x`.
    pub fn to_bytes(&self) -> [u8; 32] {
        let reciprocal = self.z.invert();
        let x = self.x.mul(&reciprocal);
        let y = self.y.mul(&reciprocal);
        let mut out = y.to_bytes();
        out[31] ^= u8::from(x.is_negative()) << 7;
        out
    }
}

/// `ge_fromfe_frombytes_vartime`, the CryptoNote Elligator map.
pub(crate) fn from_fe_bytes(bytes: &[u8; 32]) -> ProjectivePoint {
    let u = FieldElement::from_bytes(bytes);
    let v = u.square2();
    let w = v.add(&FieldElement::one());
    let x = w.square().add(&FE_MA2.mul(&v));
    let mut r_x = div_pow_m1(&w, &x);
    let x_check = r_x.square().mul(&x);
    let mut y = w.sub(&x_check);
    let mut z = FE_MA.clone();
    let sign;

    if y.is_nonzero() {
        y = w.add(&x_check);
        if y.is_nonzero() {
            let x_negative = x_check.mul(&FE_SQRTM1);
            y = w.sub(&x_negative);
            if y.is_nonzero() {
                r_x = r_x.mul(&FE_FFFB3);
            } else {
                r_x = r_x.mul(&FE_FFFB4);
            }
            sign = true;
        } else {
            r_x = r_x.mul(&FE_FFFB1);
            sign = false;
        }
    } else {
        r_x = r_x.mul(&FE_FFFB2);
        sign = false;
    }

    if !sign {
        // Only the non-negative path scales by u and v. The negative path
        // deliberately leaves z = -A, exactly as in the C reference.
        r_x = r_x.mul(&u);
        z = z.mul(&v);
    }
    if r_x.is_negative() != sign {
        r_x = r_x.neg();
    }
    let r_z = z.add(&w);
    let r_y = z.sub(&w);
    r_x = r_x.mul(&r_z);
    ProjectivePoint {
        x: r_x,
        y: r_y,
        z: r_z,
    }
}

/// `fe_divpowm1`: `u * v^3 * (u * v^7)^((q - 5) / 8)`.
fn div_pow_m1(u: &FieldElement, v: &FieldElement) -> FieldElement {
    let v3 = v.square().mul(v);
    let uv7 = v3.square().mul(v).mul(u);
    uv7.pow(&EXP_QM5D8).mul(&v3).mul(u)
}

fn limb_bits(index: usize) -> u32 {
    if index % 2 == 0 {
        26
    } else {
        25
    }
}

fn load_3(bytes: &[u8; 32], offset: usize) -> u32 {
    u32::from(bytes[offset])
        | (u32::from(bytes[offset + 1]) << 8)
        | (u32::from(bytes[offset + 2]) << 16)
}

fn load_4(bytes: &[u8; 32], offset: usize) -> u32 {
    u32::from(bytes[offset])
        | (u32::from(bytes[offset + 1]) << 8)
        | (u32::from(bytes[offset + 2]) << 16)
        | (u32::from(bytes[offset + 3]) << 24)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn constants_serialize_correctly() {
        assert_eq!(
            hex(&FE_MA.to_bytes()),
            "e792f8ffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        );
        assert_eq!(
            hex(&FE_MA2.to_bytes()),
            "c9e33ddbc8ffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        );
        assert_eq!(
            hex(&FE_SQRTM1.to_bytes()),
            "b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b"
        );
        assert_eq!(
            hex(&FE_FFFB1.to_bytes()),
            "ee411c327569a7228d732ab9a80494d1e319fb4137c5a920171bd6daeffb717e"
        );
        assert_eq!(
            hex(&FE_FFFB2.to_bytes()),
            "e09a7c608364ded2dff756044603de51be5f16c0b751d491f62c5a040a1e064d"
        );
        assert_eq!(
            hex(&FE_FFFB3.to_bytes()),
            "662c3017877d1b58294296a54eff2440eda20d3f404695b8ef08c2140d114a67"
        );
        assert_eq!(
            hex(&FE_FFFB4.to_bytes()),
            "8691b3b603193d85494a3fa108fc46ee2e43f77e88f4c026f9db671003f3431a"
        );
    }
}
