// UnRAR source code may be used in any software to handle RAR archives
// without limitations free of charge, but cannot be used to develop RAR
// (WinRAR) compatible archiver and to re-create RAR compression algorithm,
// which is proprietary.
//
// Port de `unpack30.cpp` (UnRAR 7.2.4): descompresor LZ de RAR 3.0 (v29).
// Nota: bloques PPMd y bytecode RarVM personalizado se reportan explícitamente si aparecen.

use crate::bit_input::BitInput;
use crate::ppmd::ModelPpm;
use crate::unpack50::{decode_number, make_decode_tables, DecodeTable};

const NC30: usize = 299;
const DC30: usize = 60;
const LDC30: usize = 17;
const RC30: usize = 28;
const BC30: usize = 20;
const HUFF_TABLE_SIZE30: usize = NC30 + DC30 + RC30 + LDC30;
const LOW_DIST_REP_COUNT: usize = 16;

const L_DECODE: [usize; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const L_BITS: [usize; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const SD_DECODE: [usize; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SD_BITS: [usize; 8] = [2, 2, 3, 4, 5, 6, 6, 6];
const D_BIT_LENGTH_COUNTS: [usize; 19] = [
    4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12,
];

fn build_dist_tables() -> ([usize; DC30], [usize; DC30]) {
    let mut ddecode = [0usize; DC30];
    let mut dbits = [0usize; DC30];
    let mut dist = 0usize;
    let mut slot = 0usize;
    for (bit_len, &count) in D_BIT_LENGTH_COUNTS.iter().enumerate() {
        for _ in 0..count {
            ddecode[slot] = dist;
            dbits[slot] = bit_len;
            slot += 1;
            dist += 1usize << bit_len;
        }
    }
    (ddecode, dbits)
}

#[derive(Default, Clone)]
struct BlockTables30 {
    ld: DecodeTable,
    dd: DecodeTable,
    ldd: DecodeTable,
    rd: DecodeTable,
    bd: DecodeTable,
}

pub struct Unpacker30 {
    window: Vec<u8>,
    win_mask: usize,
    win_size: usize,
    unp_ptr: usize,
    wr_ptr: usize,
    prev_ptr: usize,
    first_win_done: bool,
    old_dist: [usize; 4],
    last_length: usize,
    prev_low_dist: usize,
    low_dist_rep_count: usize,
    old_table: [u8; HUFF_TABLE_SIZE30],
    tables: BlockTables30,
    tables_read: bool,
    is_ppm: bool,
    ppm_esc_char: u8,
    ppm: ModelPpm,
    written_file_size: u64,
    dest_unp_size: u64,
}

impl Unpacker30 {
    pub fn new(win_size: usize) -> Self {
        let ws = win_size.next_power_of_two().max(0x10000);
        Self {
            window: vec![0u8; ws],
            win_mask: ws - 1,
            win_size: ws,
            unp_ptr: 0,
            wr_ptr: 0,
            prev_ptr: 0,
            first_win_done: false,
            old_dist: [usize::MAX; 4],
            last_length: 0,
            prev_low_dist: 0,
            low_dist_rep_count: 0,
            old_table: [0u8; HUFF_TABLE_SIZE30],
            tables: BlockTables30::default(),
            tables_read: false,
            is_ppm: false,
            ppm_esc_char: 2,
            ppm: ModelPpm::default(),
            written_file_size: 0,
            dest_unp_size: 0,
        }
    }

    #[inline]
    fn insert_old_dist(&mut self, distance: usize) {
        self.old_dist[3] = self.old_dist[2];
        self.old_dist[2] = self.old_dist[1];
        self.old_dist[1] = self.old_dist[0];
        self.old_dist[0] = distance;
    }

    #[inline]
    fn copy_string(&mut self, mut length: usize, distance: usize) {
        let mut src_ptr = self.unp_ptr.wrapping_sub(distance);
        if distance > self.unp_ptr {
            src_ptr = src_ptr.wrapping_add(self.win_size);
            if distance > self.win_size || !self.first_win_done {
                while length > 0 {
                    self.window[self.unp_ptr] = 0;
                    self.unp_ptr = (self.unp_ptr + 1) & self.win_mask;
                    length -= 1;
                }
                return;
            }
        }
        while length > 0 {
            let b = self.window[src_ptr & self.win_mask];
            self.window[self.unp_ptr] = b;
            src_ptr = src_ptr.wrapping_add(1);
            self.unp_ptr = (self.unp_ptr + 1) & self.win_mask;
            length -= 1;
        }
    }

    fn flush_window(&mut self, out: &mut impl FnMut(&[u8])) {
        if self.written_file_size >= self.dest_unp_size {
            self.wr_ptr = self.unp_ptr;
            return;
        }
        let emit = |slice: &[u8], written: &mut u64, dest: u64, cb: &mut dyn FnMut(&[u8])| {
            if *written >= dest {
                return;
            }
            let left = (dest - *written) as usize;
            let n = slice.len().min(left);
            cb(&slice[..n]);
            *written += slice.len() as u64;
        };
        if self.unp_ptr < self.wr_ptr {
            emit(
                &self.window[self.wr_ptr..self.win_size],
                &mut self.written_file_size,
                self.dest_unp_size,
                out,
            );
            emit(
                &self.window[..self.unp_ptr],
                &mut self.written_file_size,
                self.dest_unp_size,
                out,
            );
        } else if self.unp_ptr > self.wr_ptr {
            emit(
                &self.window[self.wr_ptr..self.unp_ptr],
                &mut self.written_file_size,
                self.dest_unp_size,
                out,
            );
        }
        self.wr_ptr = self.unp_ptr;
    }

    fn read_tables30(&mut self, inp: &mut BitInput<'_>) -> Result<(), &'static str> {
        inp.align_to_byte();
        if inp.in_addr >= inp.buf.len() {
            return Err("EOF inesperado leyendo tablas Huffman RAR3");
        }
        let bit_field = inp.getbits();
        if (bit_field & 0x8000) != 0 {
            self.is_ppm = true;
            if !self.ppm.decode_init(inp, &mut self.ppm_esc_char) {
                return Err("Fallo inicializando bloque PPMd RAR3");
            }
            self.tables_read = true;
            return Ok(());
        }
        self.is_ppm = false;
        self.prev_low_dist = 0;
        self.low_dist_rep_count = 0;
        if (bit_field & 0x4000) == 0 {
            self.old_table.fill(0);
        }
        inp.addbits(2);

        let mut bit_length = [0u8; BC30];
        let mut i = 0usize;
        while i < BC30 {
            let len = (inp.getbits() >> 12) as u8;
            inp.addbits(4);
            if len == 15 {
                let mut zero_count = (inp.getbits() >> 12) as usize;
                inp.addbits(4);
                if zero_count == 0 {
                    bit_length[i] = 15;
                    i += 1;
                } else {
                    zero_count += 2;
                    while zero_count > 0 && i < BC30 {
                        bit_length[i] = 0;
                        i += 1;
                        zero_count -= 1;
                    }
                }
            } else {
                bit_length[i] = len;
                i += 1;
            }
        }
        make_decode_tables(&bit_length, &mut self.tables.bd, BC30);

        let mut table = [0u8; HUFF_TABLE_SIZE30];
        let mut i = 0usize;
        while i < HUFF_TABLE_SIZE30 {
            if inp.in_addr > inp.buf.len() {
                return Err("Tabla Huffman RAR3 truncada");
            }
            let number = decode_number(inp, &self.tables.bd);
            if number < 16 {
                table[i] = (number as u8 + self.old_table[i]) & 0xF;
                i += 1;
            } else if number < 18 {
                let mut n = if number == 16 {
                    let v = (inp.getbits() >> 13) as usize + 3;
                    inp.addbits(3);
                    v
                } else {
                    let v = (inp.getbits() >> 9) as usize + 11;
                    inp.addbits(7);
                    v
                };
                if i == 0 {
                    return Err("Código repeat inválido al inicio de tabla RAR3");
                }
                while n > 0 && i < HUFF_TABLE_SIZE30 {
                    table[i] = table[i - 1];
                    i += 1;
                    n -= 1;
                }
            } else {
                let mut n = if number == 18 {
                    let v = (inp.getbits() >> 13) as usize + 3;
                    inp.addbits(3);
                    v
                } else {
                    let v = (inp.getbits() >> 9) as usize + 11;
                    inp.addbits(7);
                    v
                };
                while n > 0 && i < HUFF_TABLE_SIZE30 {
                    table[i] = 0;
                    i += 1;
                    n -= 1;
                }
            }
        }

        self.tables_read = true;
        make_decode_tables(&table[..NC30], &mut self.tables.ld, NC30);
        make_decode_tables(&table[NC30..NC30 + DC30], &mut self.tables.dd, DC30);
        make_decode_tables(
            &table[NC30 + DC30..NC30 + DC30 + LDC30],
            &mut self.tables.ldd,
            LDC30,
        );
        make_decode_tables(
            &table[NC30 + DC30 + LDC30..NC30 + DC30 + LDC30 + RC30],
            &mut self.tables.rd,
            RC30,
        );
        self.old_table = table;
        Ok(())
    }

    pub fn unpack_entry(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        solid: bool,
        mut out: impl FnMut(&[u8]),
    ) -> Result<(), &'static str> {
        let (ddecode, dbits) = build_dist_tables();

        if !solid {
            self.old_dist = [usize::MAX; 4];
            self.last_length = 0;
            self.prev_low_dist = 0;
            self.low_dist_rep_count = 0;
            self.old_table.fill(0);
            self.tables = BlockTables30::default();
            self.tables_read = false;
            self.is_ppm = false;
            self.unp_ptr = 0;
            self.wr_ptr = 0;
            self.prev_ptr = 0;
            self.first_win_done = false;
        }
        self.written_file_size = 0;
        self.dest_unp_size = unpacked_size;

        if unpacked_size == 0 {
            return Ok(());
        }

        let mut inp = BitInput::new(packed);
        if !solid || !self.tables_read {
            self.read_tables30(&mut inp)?;
        }

        loop {
            self.unp_ptr &= self.win_mask;
            self.first_win_done |= self.prev_ptr > self.unp_ptr;
            self.prev_ptr = self.unp_ptr;

            if ((self.wr_ptr.wrapping_sub(self.unp_ptr)) & self.win_mask) <= 260
                && self.wr_ptr != self.unp_ptr
            {
                self.flush_window(&mut out);
                if self.written_file_size >= self.dest_unp_size {
                    return Ok(());
                }
            }
            if self.is_ppm {
                let Some(ch) = self.ppm.decode_char(&mut inp) else {
                    self.ppm.clean_up();
                    self.is_ppm = false;
                    break;
                };
                if ch == self.ppm_esc_char {
                    let Some(next) = self.ppm.decode_char(&mut inp) else {
                        self.ppm.clean_up();
                        self.is_ppm = false;
                        break;
                    };
                    match next {
                        0 => {
                            self.read_tables30(&mut inp)?;
                            continue;
                        }
                        2 => break,
                        3 => return Err("Filtro VM PPMd RAR3 (rarvm.cpp) aún no portado"),
                        4 => {
                            let mut distance = 0usize;
                            let mut length = 0usize;
                            let mut failed = false;
                            for i in 0..4 {
                                let Some(b) = self.ppm.decode_char(&mut inp) else {
                                    failed = true;
                                    break;
                                };
                                if i == 3 {
                                    length = b as usize;
                                } else {
                                    distance = (distance << 8) | (b as usize);
                                }
                            }
                            if failed {
                                self.ppm.clean_up();
                                self.is_ppm = false;
                                break;
                            }
                            self.copy_string(length + 32, distance + 2);
                            continue;
                        }
                        5 => {
                            let Some(len) = self.ppm.decode_char(&mut inp) else {
                                self.ppm.clean_up();
                                self.is_ppm = false;
                                break;
                            };
                            self.copy_string((len as usize) + 4, 1);
                            continue;
                        }
                        _ => {} // next == 1: emitir esc_char literal
                    }
                }
                self.window[self.unp_ptr] = ch;
                self.unp_ptr = (self.unp_ptr + 1) & self.win_mask;
                continue;
            }
            if inp.in_addr > inp.buf.len() {
                break;
            }

            let number = decode_number(&mut inp, &self.tables.ld);
            if number < 256 {
                self.window[self.unp_ptr] = number as u8;
                self.unp_ptr = (self.unp_ptr + 1) & self.win_mask;
                continue;
            }
            if number >= 271 {
                let idx = number - 271;
                if idx >= L_DECODE.len() {
                    break;
                }
                let mut length = L_DECODE[idx] + 3;
                let bits = L_BITS[idx];
                if bits > 0 {
                    length += (inp.getbits() >> (16 - bits)) as usize;
                    inp.addbits(bits);
                }
                let dist_number = decode_number(&mut inp, &self.tables.dd);
                let mut distance = ddecode[dist_number.min(DC30 - 1)] + 1;
                let db = dbits[dist_number.min(DC30 - 1)];
                if db > 0 {
                    if dist_number > 9 {
                        if db > 4 {
                            distance += ((inp.getbits() >> (20 - db)) as usize) << 4;
                            inp.addbits(db - 4);
                        }
                        if self.low_dist_rep_count > 0 {
                            self.low_dist_rep_count -= 1;
                            distance += self.prev_low_dist;
                        } else {
                            let low_dist = decode_number(&mut inp, &self.tables.ldd);
                            if low_dist == 16 {
                                self.low_dist_rep_count = LOW_DIST_REP_COUNT - 1;
                                distance += self.prev_low_dist;
                            } else {
                                distance += low_dist;
                                self.prev_low_dist = low_dist;
                            }
                        }
                    } else {
                        distance += (inp.getbits() >> (16 - db)) as usize;
                        inp.addbits(db);
                    }
                }
                if distance >= 0x2000 {
                    length += 1;
                    if distance >= 0x40000 {
                        length += 1;
                    }
                }
                self.insert_old_dist(distance);
                self.last_length = length;
                self.copy_string(length, distance);
                continue;
            }
            if number == 256 {
                let new_table = (inp.getbits() & 0x8000) != 0;
                inp.addbits(1);
                let new_file = if new_table {
                    false
                } else {
                    let nf = (inp.getbits() & 0x8000) != 0;
                    inp.addbits(1);
                    nf
                };
                if new_table {
                    self.read_tables30(&mut inp)?;
                    continue;
                }
                if new_file {
                    break;
                }
                self.read_tables30(&mut inp)?;
                continue;
            }
            if number == 257 {
                return Err("Filtro VM RAR3 (rarvm.cpp) aún no portado");
            }
            if number == 258 {
                if self.last_length != 0 {
                    let d = self.old_dist[0];
                    self.copy_string(self.last_length, d);
                }
                continue;
            }
            if number < 263 {
                let dist_num = number - 259;
                let distance = self.old_dist[dist_num];
                for i in (1..=dist_num).rev() {
                    self.old_dist[i] = self.old_dist[i - 1];
                }
                self.old_dist[0] = distance;
                let len_num = decode_number(&mut inp, &self.tables.rd).min(L_DECODE.len() - 1);
                let mut length = L_DECODE[len_num] + 2;
                let bits = L_BITS[len_num];
                if bits > 0 {
                    length += (inp.getbits() >> (16 - bits)) as usize;
                    inp.addbits(bits);
                }
                self.last_length = length;
                self.copy_string(length, distance);
                continue;
            }
            // 263..271
            let idx = number - 263;
            let mut distance = SD_DECODE[idx] + 1;
            let bits = SD_BITS[idx];
            if bits > 0 {
                distance += (inp.getbits() >> (16 - bits)) as usize;
                inp.addbits(bits);
            }
            self.insert_old_dist(distance);
            self.last_length = 2;
            self.copy_string(2, distance);
        }

        self.flush_window(&mut out);
        Ok(())
    }
}
