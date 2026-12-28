// UnRAR source code may be used in any software to handle RAR archives
// without limitations free of charge, but cannot be used to develop RAR
// (WinRAR) compatible archiver and to re-create RAR compression algorithm,
// which is proprietary.
//
// Port de `getbits.hpp` (UnRAR 7.2.4): lector de bits MSB-first.

use std::borrow::Cow;
use std::io::Read;

pub struct BitInput<'a> {
    buf: Cow<'a, [u8]>,
    base: usize,
    reader: Option<&'a mut dyn Read>,
    error: Option<std::io::Error>,
    pub in_addr: usize,
    pub in_bit: usize,
}

impl<'a> BitInput<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self {
            buf: Cow::Borrowed(buf),
            base: 0,
            reader: None,
            error: None,
            in_addr: 0,
            in_bit: 0,
        }
    }

    pub fn stream(reader: &'a mut dyn Read) -> Self {
        let mut input = Self::new(&[]);
        input.buf = Cow::Owned(Vec::with_capacity(256 * 1024 + 16));
        input.reader = Some(reader);
        input.refill();
        input
    }

    pub fn end(&self) -> usize {
        self.base + self.buf.len()
    }

    // Las posiciones de bloque son absolutas. Se conservan los bytes de
    // anticipación y el bit actual al desplazar la ventana de entrada.
    #[cold]
    fn refill(&mut self) {
        let Some(reader) = self.reader.as_mut() else {
            return;
        };
        let buf = self.buf.to_mut();
        let consumed = (self.in_addr - self.base).min(buf.len());
        let keep = buf.len() - consumed;
        buf.copy_within(consumed.., 0);
        self.base += consumed;
        buf.resize(keep + 256 * 1024, 0);
        let mut n = keep;
        while n < buf.len() {
            match reader.read(&mut buf[n..]) {
                Ok(0) => {
                    self.reader = None;
                    break;
                }
                Ok(count) => n += count,
                Err(err) => {
                    self.error = Some(err);
                    self.reader = None;
                    break;
                }
            }
        }
        buf.truncate(n);
    }

    pub fn finish(&mut self) -> Result<(), String> {
        if let Some(err) = self.error.take() {
            return Err(err.to_string());
        }
        // El último símbolo puede preceder al relleno o al final físico.
        if let Some(reader) = self.reader.take() {
            let buf = self.buf.to_mut();
            while reader
                .read(&mut buf[..256 * 1024])
                .map_err(|e| e.to_string())?
                != 0
            {}
        }
        Ok(())
    }

    #[inline]
    pub fn byte_at(&self, idx: usize) -> u8 {
        self.buf.get(idx - self.base).copied().unwrap_or(0)
    }

    #[inline(always)]
    pub fn addbits(&mut self, bits: usize) {
        let total = bits + self.in_bit;
        self.in_addr += total >> 3;
        self.in_bit = total & 7;
        if self.reader.is_some() && self.in_addr + 16 >= self.end() {
            self.refill();
        }
    }

    /// Devuelve 16 bits alineados a la izquierda desde `(in_addr, in_bit)`.
    #[inline(always)]
    pub fn getbits(&self) -> u32 {
        let a = self.in_addr - self.base;
        let bit_field = if a + 4 <= self.buf.len() {
            let v = u32::from_be_bytes([
                self.buf[a],
                self.buf[a + 1],
                self.buf[a + 2],
                self.buf[a + 3],
            ]);
            v >> (16 - self.in_bit)
        } else {
            let mut v = (self.byte_at(self.in_addr) as u32) << 16;
            v |= (self.byte_at(self.in_addr + 1) as u32) << 8;
            v |= self.byte_at(self.in_addr + 2) as u32;
            v >> (8 - self.in_bit)
        };
        bit_field & 0xFFFF
    }

    /// Devuelve 32 bits alineados a la izquierda desde `(in_addr, in_bit)`.
    #[inline(always)]
    pub fn getbits32(&self) -> u32 {
        let a = self.in_addr - self.base;
        let mut v = if a + 4 <= self.buf.len() {
            u32::from_be_bytes([
                self.buf[a],
                self.buf[a + 1],
                self.buf[a + 2],
                self.buf[a + 3],
            ])
        } else {
            u32::from_be_bytes([
                self.byte_at(self.in_addr),
                self.byte_at(self.in_addr + 1),
                self.byte_at(self.in_addr + 2),
                self.byte_at(self.in_addr + 3),
            ])
        };
        v <<= self.in_bit;
        if self.in_bit != 0 {
            v |= (self.byte_at(self.in_addr + 4) as u32) >> (8 - self.in_bit);
        }
        v
    }

    /// Devuelve 64 bits alineados a la izquierda desde `(in_addr, in_bit)`.
    #[inline(always)]
    pub fn getbits64(&self) -> u64 {
        let a = self.in_addr - self.base;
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
                *slot = self.byte_at(self.in_addr + i);
            }
            u64::from_be_bytes(b)
        };
        v <<= self.in_bit;
        if self.in_bit != 0 {
            v |= (self.byte_at(self.in_addr + 8) as u64) >> (8 - self.in_bit);
        }
        v
    }

    #[inline]
    pub fn align_to_byte(&mut self) {
        let rem = (8 - self.in_bit) & 7;
        self.addbits(rem);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unaligned_reads_across_refills() {
        let bytes: Vec<u8> = (0..600_000usize).map(|i| (i * 73) as u8).collect();
        let mut reader = bytes.as_slice();
        let mut stream = BitInput::stream(&mut reader);
        let mut reference = BitInput::new(&bytes);
        while reference.in_addr < bytes.len() {
            assert_eq!(stream.getbits64(), reference.getbits64());
            assert_eq!(stream.getbits32(), reference.getbits32());
            assert_eq!(stream.getbits(), reference.getbits());
            stream.addbits(37);
            reference.addbits(37);
        }
        stream.finish().unwrap();
    }

    #[test]
    fn late_read_error_is_not_padding() {
        struct Failed;
        impl Read for Failed {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("datos truncados"))
            }
        }
        let mut reader = std::io::repeat(0).take(256 * 1024).chain(Failed);
        let mut input = BitInput::stream(&mut reader);
        assert_eq!(input.finish().unwrap_err(), "datos truncados");
    }
}
