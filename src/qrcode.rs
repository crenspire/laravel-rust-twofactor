//! A minimal QR code encoder (ISO/IEC 18004), enough to draw an `otpauth://` URI: byte mode,
//! error correction level M, versions 1 to 40, and the mask with the lowest penalty.

use std::fmt::Write as _;

/// The error when text is longer than a QR code holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("The text is too long for a QR code.")]
pub struct QrCodeTooLong;

/// Returns an SVG image of a QR code holding `text`, `size` pixels wide and high, with the quiet
/// zone of four modules that scanners need.
///
/// # Errors
///
/// Returns [`QrCodeTooLong`] for text longer than a version 40 symbol holds.
pub fn qr_code_svg(text: &str, size: u32) -> Result<String, QrCodeTooLong> {
    let qr = QrCode::encode(text.as_bytes())?;

    const QUIET: usize = 4;
    let n = qr.size + 2 * QUIET;
    let mut path = String::new();
    for y in 0..qr.size {
        for x in 0..qr.size {
            if qr.modules[y][x] {
                let _ = write!(path, "M{} {}h1v1h-1z", x + QUIET, y + QUIET);
            }
        }
    }

    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 {n} {n}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#ffffff"/><path fill="#000000" d="{path}"/></svg>"##
    ))
}

/// Error correction codewords per block, and the number of blocks, for level M, indexed by
/// version (index 0 is unused).
const ECC_PER_BLOCK: [usize; 41] = [
    0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
];
const ECC_BLOCKS: [usize; 41] = [
    0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31,
    33, 35, 37, 38, 40, 43, 45, 47, 49,
];

/// The two format bits of error correction level M.
const FORMAT_LEVEL_M: usize = 0;

/// An encoded symbol: `modules[y][x]` is true for a dark module.
pub(crate) struct QrCode {
    pub(crate) version: usize,
    pub(crate) size: usize,
    pub(crate) modules: Vec<Vec<bool>>,
    function: Vec<Vec<bool>>,
}

impl QrCode {
    pub(crate) fn encode(data: &[u8]) -> Result<Self, QrCodeTooLong> {
        let version = (1..=40)
            .find(|&v| 4 + count_bits(v) + 8 * data.len() <= data_codewords(v) * 8)
            .ok_or(QrCodeTooLong)?;

        // The data bits: byte mode, the length, the bytes, a terminator, and padding.
        let capacity = data_codewords(version) * 8;
        let mut bits: Vec<bool> = Vec::with_capacity(capacity);
        append(&mut bits, 0b0100, 4);
        append(&mut bits, data.len(), count_bits(version));
        for &byte in data {
            append(&mut bits, usize::from(byte), 8);
        }
        let terminator = 4.min(capacity - bits.len());
        append(&mut bits, 0, terminator);
        let pad = (8 - bits.len() % 8) % 8;
        append(&mut bits, 0, pad);
        let mut pad_byte = 0xec;
        while bits.len() < capacity {
            append(&mut bits, pad_byte, 8);
            pad_byte ^= 0xec ^ 0x11;
        }
        let mut codewords = vec![0_u8; bits.len() / 8];
        for (i, &bit) in bits.iter().enumerate() {
            if bit {
                codewords[i >> 3] |= 1 << (7 - (i & 7));
            }
        }

        let size = version * 4 + 17;
        let mut qr = Self {
            version,
            size,
            modules: vec![vec![false; size]; size],
            function: vec![vec![false; size]; size],
        };
        qr.draw_function_patterns();
        qr.draw_codewords(&add_ecc(&codewords, version));

        let mut best = (0, usize::MAX);
        for mask in 0..8 {
            qr.apply_mask(mask);
            qr.draw_format_bits(mask);
            let penalty = qr.penalty();
            if penalty < best.1 {
                best = (mask, penalty);
            }
            qr.apply_mask(mask); // XOR again to undo it.
        }
        qr.apply_mask(best.0);
        qr.draw_format_bits(best.0);

        Ok(qr)
    }

    fn set(&mut self, x: usize, y: usize, dark: bool) {
        self.modules[y][x] = dark;
        self.function[y][x] = true;
    }

    fn draw_function_patterns(&mut self) {
        for i in 0..self.size {
            self.set(6, i, i % 2 == 0);
            self.set(i, 6, i % 2 == 0);
        }

        self.draw_finder(3, 3);
        self.draw_finder(self.size - 4, 3);
        self.draw_finder(3, self.size - 4);

        let positions = self.alignment_positions();
        let last = positions.len().saturating_sub(1);
        for (i, &x) in positions.iter().enumerate() {
            for (j, &y) in positions.iter().enumerate() {
                if (i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0) {
                    continue;
                }
                for dy in -2_i32..=2 {
                    for dx in -2_i32..=2 {
                        let dark = dx.abs().max(dy.abs()) != 1;
                        self.set(offset(x, dx), offset(y, dy), dark);
                    }
                }
            }
        }

        // Reserve the format areas; draw_format_bits fills them in.
        self.draw_format_bits(0);
        self.draw_version();
    }

    fn draw_finder(&mut self, cx: usize, cy: usize) {
        for dy in -4_i32..=4 {
            for dx in -4_i32..=4 {
                let (x, y) = (cx as i32 + dx, cy as i32 + dy);
                if x < 0 || y < 0 || x >= self.size as i32 || y >= self.size as i32 {
                    continue;
                }
                let dist = dx.abs().max(dy.abs());
                self.set(x as usize, y as usize, dist != 2 && dist != 4);
            }
        }
    }

    fn alignment_positions(&self) -> Vec<usize> {
        if self.version == 1 {
            return Vec::new();
        }
        let count = self.version / 7 + 2;
        let step = (self.version * 8 + count * 3 + 5) / (count * 4 - 4) * 2;
        let mut positions = vec![0; count];
        positions[0] = 6;
        let mut pos = self.size - 7;
        for i in (1..count).rev() {
            positions[i] = pos;
            pos = pos.saturating_sub(step);
        }

        positions
    }

    fn draw_format_bits(&mut self, mask: usize) {
        let data = FORMAT_LEVEL_M << 3 | mask;
        let mut rem = data;
        for _ in 0..10 {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        let bits = (data << 10 | rem) ^ 0x5412;
        let bit = |i: usize| (bits >> i) & 1 == 1;

        for i in 0..=5 {
            self.set(8, i, bit(i));
        }
        self.set(8, 7, bit(6));
        self.set(8, 8, bit(7));
        self.set(7, 8, bit(8));
        for i in 9..15 {
            self.set(14 - i, 8, bit(i));
        }

        for i in 0..8 {
            self.set(self.size - 1 - i, 8, bit(i));
        }
        for i in 8..15 {
            self.set(8, self.size - 15 + i, bit(i));
        }
        self.set(8, self.size - 8, true);
    }

    fn draw_version(&mut self) {
        if self.version < 7 {
            return;
        }
        let mut rem = self.version;
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
        }
        let bits = self.version << 12 | rem;
        for i in 0..18 {
            let dark = (bits >> i) & 1 == 1;
            let (a, b) = (self.size - 11 + i % 3, i / 3);
            self.set(a, b, dark);
            self.set(b, a, dark);
        }
    }

    /// Places data in the zigzag order of the standard, two columns at a time from the right,
    /// skipping the vertical timing pattern.
    fn draw_codewords(&mut self, data: &[u8]) {
        let mut i = 0;
        let mut right = self.size - 1;
        loop {
            if right == 6 {
                right = 5;
            }
            for vert in 0..self.size {
                for j in 0..2 {
                    let x = right - j;
                    let y = if (right + 1) & 2 == 0 {
                        self.size - 1 - vert
                    } else {
                        vert
                    };
                    if !self.function[y][x] && i < data.len() * 8 {
                        self.modules[y][x] = (data[i >> 3] >> (7 - (i & 7))) & 1 == 1;
                        i += 1;
                    }
                }
            }
            if right < 3 {
                break;
            }
            right -= 2;
        }
    }

    fn apply_mask(&mut self, mask: usize) {
        for y in 0..self.size {
            for x in 0..self.size {
                if self.function[y][x] {
                    continue;
                }
                let invert = match mask {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                self.modules[y][x] ^= invert;
            }
        }
    }

    /// Scores the symbol by the four rules of the standard: long runs, 2x2 blocks, finder-like
    /// patterns, and an unbalanced share of dark modules.
    fn penalty(&self) -> usize {
        let n = self.size;
        let at = |x: usize, y: usize, vertical: bool| {
            if vertical {
                self.modules[x][y]
            } else {
                self.modules[y][x]
            }
        };
        const FINDER_LIKE: [[bool; 11]; 2] = [
            [true, false, true, true, true, false, true, false, false, false, false],
            [false, false, false, false, true, false, true, true, true, false, true],
        ];

        let mut score = 0;
        for vertical in [false, true] {
            for y in 0..n {
                let mut run = 1;
                for x in 1..=n {
                    if x < n && at(x, y, vertical) == at(x - 1, y, vertical) {
                        run += 1;
                        continue;
                    }
                    if run >= 5 {
                        score += 3 + run - 5;
                    }
                    run = 1;
                }
                for x in 0..n.saturating_sub(10) {
                    for pattern in &FINDER_LIKE {
                        if pattern
                            .iter()
                            .enumerate()
                            .all(|(k, &dark)| at(x + k, y, vertical) == dark)
                        {
                            score += 40;
                        }
                    }
                }
            }
        }

        let mut dark = 0;
        for y in 0..n {
            for x in 0..n {
                if self.modules[y][x] {
                    dark += 1;
                }
                if x + 1 < n && y + 1 < n {
                    let c = self.modules[y][x];
                    if c == self.modules[y][x + 1] && c == self.modules[y + 1][x] && c == self.modules[y + 1][x + 1] {
                        score += 3;
                    }
                }
            }
        }
        let percent = dark * 100 / (n * n);
        score + percent.abs_diff(50) / 5 * 10
    }
}

fn offset(base: usize, delta: i32) -> usize {
    (base as i32 + delta) as usize
}

fn append(bits: &mut Vec<bool>, value: usize, length: usize) {
    for i in (0..length).rev() {
        bits.push((value >> i) & 1 == 1);
    }
}

/// The width of the byte mode length field.
fn count_bits(version: usize) -> usize {
    if version <= 9 { 8 } else { 16 }
}

/// The number of modules that hold data and error correction in a symbol of `version`.
fn raw_modules(version: usize) -> usize {
    let mut result = (16 * version + 128) * version + 64;
    if version >= 2 {
        let align = version / 7 + 2;
        result -= (25 * align - 10) * align - 55;
        if version >= 7 {
            result -= 36;
        }
    }

    result
}

/// The number of 8-bit data codewords in a symbol of `version` at level M.
fn data_codewords(version: usize) -> usize {
    raw_modules(version) / 8 - ECC_PER_BLOCK[version] * ECC_BLOCKS[version]
}

/// Splits `data` into the blocks of `version`, appends each block's Reed-Solomon error
/// correction, and interleaves the blocks.
fn add_ecc(data: &[u8], version: usize) -> Vec<u8> {
    let (blocks, ecc_len) = (ECC_BLOCKS[version], ECC_PER_BLOCK[version]);
    let raw = raw_modules(version) / 8;
    let short = blocks - raw % blocks;
    let short_len = raw / blocks;

    let divisor = rs_divisor(ecc_len);
    let mut all: Vec<Vec<u8>> = Vec::with_capacity(blocks);
    let mut k = 0;
    for i in 0..blocks {
        let data_len = short_len - ecc_len + usize::from(i >= short);
        let mut block = data[k..k + data_len].to_vec();
        k += data_len;
        let ecc = rs_remainder(&block, &divisor);
        if i < short {
            block.push(0);
        }
        block.extend(ecc);
        all.push(block);
    }

    let mut result = Vec::with_capacity(raw);
    for i in 0..all[0].len() {
        for (j, block) in all.iter().enumerate() {
            if i != short_len - ecc_len || j >= short {
                result.push(block[i]);
            }
        }
    }

    result
}

fn rs_divisor(degree: usize) -> Vec<u8> {
    let mut result = vec![0_u8; degree];
    result[degree - 1] = 1;
    let mut root = 1_u8;
    for _ in 0..degree {
        for j in 0..degree {
            result[j] = gf_mul(result[j], root);
            if j + 1 < degree {
                result[j] ^= result[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }

    result
}

fn rs_remainder(data: &[u8], divisor: &[u8]) -> Vec<u8> {
    let mut result = vec![0_u8; divisor.len()];
    for &byte in data {
        let factor = byte ^ result[0];
        result.remove(0);
        result.push(0);
        for (r, &coef) in result.iter_mut().zip(divisor) {
            *r ^= gf_mul(coef, factor);
        }
    }

    result
}

/// Multiplies in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1.
fn gf_mul(x: u8, y: u8) -> u8 {
    let mut z: u32 = 0;
    for i in (0..8).rev() {
        z = (z << 1) ^ ((z >> 7) * 0x11d);
        z ^= u32::from((y >> i) & 1) * u32::from(x);
    }

    z as u8
}
