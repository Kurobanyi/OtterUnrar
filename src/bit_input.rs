// UnRAR source code may be used in any software to handle RAR archives
// without limitations free of charge, but cannot be used to develop RAR
// (WinRAR) compatible archiver and to re-create RAR compression algorithm,
// which is proprietary.
//
// Port de `getbits.hpp` (UnRAR 7.2.4): lector de bits MSB-first.

pub struct BitInput<'a> {
    pub buf: &'a [u8],
    pub in_addr: usize,
    pub in_bit: usize,
}

impl<'a> BitInput<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            in_addr: 0,
            in_bit: 0,
        }
    }

    #[inline]
    pub fn byte_at(&self, idx: usize) -> u8 {
        self.buf.get(idx).copied().unwrap_or(0)
    }

    #[inline]
    pub fn addbits(&mut self, bits: usize) {
        let total = bits + self.in_bit;
        self.in_addr += total >> 3;
        self.in_bit = total & 7;
    }

    /// Devuelve 16 bits alineados a la izquierda desde `(in_addr, in_bit)`.
    #[inline]
    pub fn getbits(&self) -> u32 {
        let a = self.in_addr;
        let bit_field = if a + 4 <= self.buf.len() {
            let v = u32::from_be_bytes([
                self.buf[a],
                self.buf[a + 1],
                self.buf[a + 2],
                self.buf[a + 3],
            ]);
            v >> (16 - self.in_bit)
        } else {
            let mut v = (self.byte_at(a) as u32) << 16;
            v |= (self.byte_at(a + 1) as u32) << 8;
            v |= self.byte_at(a + 2) as u32;
            v >> (8 - self.in_bit)
        };
        bit_field & 0xFFFF
    }

    /// Devuelve 32 bits alineados a la izquierda desde `(in_addr, in_bit)`.
    #[inline]
    pub fn getbits32(&self) -> u32 {
        let a = self.in_addr;
        let mut v = if a + 4 <= self.buf.len() {
            u32::from_be_bytes([
                self.buf[a],
                self.buf[a + 1],
                self.buf[a + 2],
                self.buf[a + 3],
            ])
        } else {
            u32::from_be_bytes([
                self.byte_at(a),
                self.byte_at(a + 1),
                self.byte_at(a + 2),
                self.byte_at(a + 3),
            ])
        };
        v <<= self.in_bit;
        if self.in_bit != 0 {
            v |= (self.byte_at(a + 4) as u32) >> (8 - self.in_bit);
        }
        v
    }

    /// Devuelve 64 bits alineados a la izquierda desde `(in_addr, in_bit)`.
    #[inline]
    pub fn getbits64(&self) -> u64 {
        let a = self.in_addr;
        let mut v = if a + 8 <= self.buf.len() {
            u64::from_be_bytes([
                self.buf[a],
                self.buf[a + 1],
                self.buf[a + 2],
                self.buf[a + 3],
                self.buf[a + 4],
                self.buf[a + 5],
                self.buf[a + 6],
                self.buf[a + 7],
            ])
        } else {
            let mut b = [0u8; 8];
            for (i, slot) in b.iter_mut().enumerate() {
                *slot = self.byte_at(a + i);
            }
            u64::from_be_bytes(b)
        };
        v <<= self.in_bit;
        if self.in_bit != 0 {
            v |= (self.byte_at(a + 8) as u64) >> (8 - self.in_bit);
        }
        v
    }

    #[inline]
    pub fn align_to_byte(&mut self) {
        let rem = (8 - self.in_bit) & 7;
        self.addbits(rem);
    }
}
