//! Headless VT emulator with a replay ring: the guest-side half of
//! sleep-proof PTY multiplexing. PTY output bytes stream through a
//! [`ByteRing`] (escape-boundary-safe records keyed by
//! `(generation, sequence)`) and a [`HeadlessVt`] (full grid state),
//! so a reconnecting client either catches up with a [`ReplayPlan::Delta`]
//! or redraws atomically from a [`ReplayPlan::Snapshot`].
//!
//! Pure `std` logic, zero `unsafe`: this module runs inside the tiny
//! guest agent binary, so it uses no async runtime, no libc, and no
//! new dependencies (only `serde` derives, for snapshots crossing
//! the multiplexer's control channel).

use std::collections::VecDeque;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

// ---------------------------------------------------------------------------
// Display width (in-tree CJK/combining table; no unicode tables crate)
// ---------------------------------------------------------------------------

/// Half-open `[start, end]` codepoint ranges (inclusive) of zero-width
/// (combining/format) characters.
const COMBINING_RANGES: &[(u32, u32)] = &[
    (0x0300, 0x036F),
    (0x0483, 0x0489),
    (0x0591, 0x05BD),
    (0x05BF, 0x05BF),
    (0x05C1, 0x05C2),
    (0x05C4, 0x05C5),
    (0x05C7, 0x05C7),
    (0x0610, 0x061A),
    (0x064B, 0x065F),
    (0x0670, 0x0670),
    (0x06D6, 0x06DC),
    (0x06DF, 0x06E4),
    (0x06E7, 0x06E8),
    (0x06EA, 0x06ED),
    (0x0901, 0x0903),
    (0x093B, 0x093B),
    (0x093E, 0x094D),
    (0x0951, 0x0957),
    (0x0962, 0x0963),
    (0x0981, 0x0983),
    (0x09BC, 0x09BC),
    (0x09BE, 0x09CD),
    (0x09D7, 0x09D7),
    (0x0A01, 0x0A03),
    (0x0A3C, 0x0A3C),
    (0x0A3E, 0x0A4D),
    (0x0ABC, 0x0ABC),
    (0x0ABE, 0x0ACD),
    (0x0B01, 0x0B03),
    (0x0B3E, 0x0B4D),
    (0x0B55, 0x0B57),
    (0x0B82, 0x0B83),
    (0x0BBE, 0x0BCD),
    (0x0BD7, 0x0BD7),
    (0x0C00, 0x0C04),
    (0x0C3E, 0x0C4D),
    (0x0C55, 0x0C56),
    (0x0C62, 0x0C63),
    (0x0C81, 0x0C83),
    (0x0CBC, 0x0CBC),
    (0x0CC6, 0x0CC8),
    (0x0CCA, 0x0CCD),
    (0x0CD5, 0x0CD6),
    (0x0D01, 0x0D03),
    (0x0D3E, 0x0D4D),
    (0x0D57, 0x0D57),
    (0x0D62, 0x0D63),
    (0x0D81, 0x0D83),
    (0x0DCF, 0x0DD4),
    (0x0DD6, 0x0DD6),
    (0x0E31, 0x0E31),
    (0x0E34, 0x0E3A),
    (0x0E47, 0x0E4E),
    (0x0EB1, 0x0EB1),
    (0x0EB4, 0x0EBC),
    (0x0EC8, 0x0ECD),
    (0x0F18, 0x0F19),
    (0x0F35, 0x0F35),
    (0x0F37, 0x0F37),
    (0x0F39, 0x0F39),
    (0x0F41, 0x0F47),
    (0x0F49, 0x0F4D),
    (0x0F71, 0x0F84),
    (0x0F86, 0x0F87),
    (0x0F8D, 0x0F97),
    (0x0F99, 0x0FBC),
    (0x0FC6, 0x0FC6),
    (0x102B, 0x103E),
    (0x1050, 0x109D),
    (0x135D, 0x135F),
    (0x1712, 0x1714),
    (0x1732, 0x1734),
    (0x1752, 0x1753),
    (0x1772, 0x1773),
    (0x17B4, 0x17D3),
    (0x17DD, 0x17DD),
    (0x180B, 0x180D),
    (0x18A9, 0x18A9),
    (0x1920, 0x192B),
    (0x1930, 0x193B),
    (0x19B0, 0x19C0),
    (0x19C8, 0x19C9),
    (0x1A17, 0x1A1B),
    (0x1A55, 0x1A5E),
    (0x1A60, 0x1A7C),
    (0x1A7F, 0x1A7F),
    (0x1AB0, 0x1AFF),
    (0x1B00, 0x1B04),
    (0x1B34, 0x1B44),
    (0x1B6B, 0x1B73),
    (0x1B80, 0x1B82),
    (0x1BA1, 0x1BAD),
    (0x1BE6, 0x1BF3),
    (0x1C24, 0x1C37),
    (0x1CD0, 0x1CD2),
    (0x1CD4, 0x1CE8),
    (0x1CED, 0x1CED),
    (0x1CF2, 0x1CF3),
    (0x1DC0, 0x1DF9),
    (0x1DFB, 0x1DFF),
    (0x20D0, 0x20F0),
    (0x2CEF, 0x2CF1),
    (0x2DE0, 0x2DFF),
    (0x302A, 0x302F),
    (0x3099, 0x309A),
    (0xA66F, 0xA672),
    (0xA674, 0xA67D),
    (0xA69E, 0xA69F),
    (0xA6F0, 0xA6F1),
    (0xA802, 0xA802),
    (0xA806, 0xA806),
    (0xA80B, 0xA80B),
    (0xA823, 0xA827),
    (0xA82C, 0xA82C),
    (0xA8C4, 0xA8C5),
    (0xA8E0, 0xA8F1),
    (0xA8FF, 0xA8FF),
    (0xA926, 0xA92D),
    (0xA947, 0xA953),
    (0xA980, 0xA983),
    (0xA9B4, 0xA9C0),
    (0xA9E5, 0xA9E5),
    (0xAA29, 0xAA36),
    (0xAA43, 0xAA43),
    (0xAA4C, 0xAA4D),
    (0xAA7B, 0xAA7D),
    (0xAAB0, 0xAAB0),
    (0xAAB2, 0xAAB4),
    (0xAAB7, 0xAAB8),
    (0xAABE, 0xAABF),
    (0xAAC1, 0xAAC1),
    (0xAAEB, 0xAAEF),
    (0xAAF5, 0xAAF6),
    (0xABE3, 0xABEA),
    (0xABEC, 0xABED),
    (0xFB1E, 0xFB1E),
    (0xFE00, 0xFE0F),
    (0xFE20, 0xFE2F),
    (0x101FD, 0x101FD),
    (0x102E0, 0x102E0),
    (0x10376, 0x1037A),
    (0x10A01, 0x10A03),
    (0x10A05, 0x10A06),
    (0x10A0C, 0x10A0F),
    (0x10A38, 0x10A3A),
    (0x10A3F, 0x10A3F),
    (0x10AE5, 0x10AE6),
    (0x10D24, 0x10D27),
    (0x10F46, 0x10F50),
    (0x11001, 0x11001),
    (0x11038, 0x11046),
    (0x1107F, 0x11082),
    (0x110B0, 0x110BA),
    (0x11100, 0x11102),
    (0x11127, 0x11134),
    (0x11145, 0x11146),
    (0x11173, 0x11173),
    (0x11180, 0x11182),
    (0x111B3, 0x111C0),
    (0x111C9, 0x111CC),
    (0x111CE, 0x111CE),
    (0x1122C, 0x11237),
    (0x112DF, 0x112EA),
    (0x112F0, 0x112F1),
    (0x11300, 0x11303),
    (0x1133B, 0x1133C),
    (0x1133E, 0x11344),
    (0x11347, 0x11348),
    (0x1134B, 0x1134D),
    (0x11357, 0x11357),
    (0x11362, 0x11363),
    (0x11366, 0x1136C),
    (0x11370, 0x11374),
    (0x113BB, 0x113C0),
    (0x113CE, 0x113CE),
    (0x113D0, 0x113D0),
    (0x113D1, 0x113D1),
    (0x113D2, 0x113D2),
    (0x113D3, 0x113D3),
    (0x11435, 0x11446),
    (0x1145E, 0x1145E),
    (0x114B0, 0x114C3),
    (0x115AF, 0x115B5),
    (0x115B8, 0x115C0),
    (0x115DC, 0x115DD),
    (0x11630, 0x11640),
    (0x116AB, 0x116B7),
    (0x1171D, 0x1172B),
    (0x1182C, 0x1183A),
    (0x11930, 0x11935),
    (0x11937, 0x11938),
    (0x1193B, 0x1193C),
    (0x1193E, 0x1193E),
    (0x11943, 0x11943),
    (0x119D1, 0x119D7),
    (0x119DA, 0x119E0),
    (0x119E4, 0x119E4),
    (0x11A01, 0x11A0A),
    (0x11A33, 0x11A39),
    (0x11A3B, 0x11A3E),
    (0x11A51, 0x11A56),
    (0x11A59, 0x11A5B),
    (0x11A8A, 0x11A96),
    (0x11A98, 0x11A99),
    (0x11C30, 0x11C3F),
    (0x11C92, 0x11CA7),
    (0x11CAA, 0x11CB2),
    (0x11CB4, 0x11CB5),
    (0x11D31, 0x11D36),
    (0x11D3A, 0x11D3A),
    (0x11D3C, 0x11D3D),
    (0x11D3F, 0x11D45),
    (0x11D47, 0x11D47),
    (0x11D8A, 0x11D8E),
    (0x11D90, 0x11D91),
    (0x11D93, 0x11D94),
    (0x11D96, 0x11D96),
    (0x11D97, 0x11D97),
    (0x11EF2, 0x11EF6),
    (0x11F00, 0x11F01),
    (0x11F34, 0x11F3A),
    (0x11F3E, 0x11F42),
    (0x13440, 0x13440),
    (0x13447, 0x13455),
    (0x16AF0, 0x16AF4),
    (0x16B30, 0x16B36),
    (0x16F4F, 0x16F4F),
    (0x16F8F, 0x16F92),
    (0x1BCA0, 0x1BCA3),
    (0x1D165, 0x1D169),
    (0x1D16D, 0x1D172),
    (0x1D173, 0x1D17A),
    (0x1D17B, 0x1D182),
    (0x1D185, 0x1D18B),
    (0x1D1AA, 0x1D1AD),
    (0x1D242, 0x1D244),
    (0x1DA00, 0x1DA36),
    (0x1DA3B, 0x1DA6C),
    (0x1DA75, 0x1DA75),
    (0x1DA84, 0x1DA84),
    (0x1DA9B, 0x1DA9F),
    (0x1DAA1, 0x1DAAF),
    (0x1E000, 0x1E006),
    (0x1E008, 0x1E018),
    (0x1E01B, 0x1E021),
    (0x1E023, 0x1E024),
    (0x1E026, 0x1E02A),
    (0x1E130, 0x1E136),
    (0x1E2AE, 0x1E2AE),
    (0x1E2C0, 0x1E2F9),
    (0x1E4EC, 0x1E4F9),
    (0x1F1E6, 0x1F1FF),
    (0xE0020, 0xE007F),
    (0xE0100, 0xE01EF),
];

/// Half-open `[start, end]` codepoint ranges (inclusive) of double-width
/// (East Asian wide/fullwidth) characters, plus the common emoji blocks
/// TUIs increasingly emit.
const WIDE_RANGES: &[(u32, u32)] = &[
    (0x1100, 0x115F),
    (0x231A, 0x231B),
    (0x2329, 0x232A),
    (0x23E9, 0x23EC),
    (0x23F0, 0x23F0),
    (0x23F3, 0x23F3),
    (0x25FD, 0x25FE),
    (0x2614, 0x2615),
    (0x2648, 0x2653),
    (0x267F, 0x267F),
    (0x2693, 0x2693),
    (0x26A1, 0x26A1),
    (0x26AA, 0x26AB),
    (0x26BD, 0x26BE),
    (0x26C4, 0x26C5),
    (0x26CE, 0x26CE),
    (0x26D4, 0x26D4),
    (0x26EA, 0x26EA),
    (0x26F2, 0x26F3),
    (0x26F5, 0x26F5),
    (0x26FA, 0x26FA),
    (0x26FD, 0x26FD),
    (0x2705, 0x2705),
    (0x270A, 0x270B),
    (0x2728, 0x2728),
    (0x274C, 0x274C),
    (0x274E, 0x274E),
    (0x2753, 0x2755),
    (0x2757, 0x2757),
    (0x2795, 0x2797),
    (0x27B0, 0x27B0),
    (0x27BF, 0x27BF),
    (0x2B1B, 0x2B1C),
    (0x2B50, 0x2B50),
    (0x2B55, 0x2B55),
    (0x2C04, 0x2C04),
    (0x2CE3, 0x2CE4),
    (0x2CEC, 0x2CEE),
    (0x2CF3, 0x2CF3),
    (0x2CF6, 0x2CF6),
    (0x2DA0, 0x2DA6),
    (0x2DA8, 0x2DAE),
    (0x2DB0, 0x2DB6),
    (0x2DB8, 0x2DBE),
    (0x2DC0, 0x2DC6),
    (0x2DC8, 0x2DCE),
    (0x2DD0, 0x2DD6),
    (0x2DD8, 0x2DDE),
    (0x2E80, 0x2E99),
    (0x2E9B, 0x2EF3),
    (0x2F00, 0x2FD5),
    (0x2FF0, 0x2FFB),
    (0x3000, 0x3029),
    (0x3030, 0x303E),
    (0x3041, 0x3096),
    (0x3099, 0x30FF),
    (0x3105, 0x312D),
    (0x3131, 0x318E),
    (0x3190, 0x31BA),
    (0x31C0, 0x31E3),
    (0x31F0, 0x321E),
    (0x3220, 0x3247),
    (0x3250, 0x32FE),
    (0x3300, 0x4DBF),
    (0x4E00, 0xA48C),
    (0xA490, 0xA4C6),
    (0xA960, 0xA97C),
    (0xAC00, 0xD7A3),
    (0xF900, 0xFAFF),
    (0xFE10, 0xFE19),
    (0xFE30, 0xFE52),
    (0xFE54, 0xFE66),
    (0xFE68, 0xFE6B),
    (0xFF00, 0xFF60),
    (0xFFE0, 0xFFE6),
    (0x16FE0, 0x16FE0),
    (0x17000, 0x187EC),
    (0x18800, 0x18AF2),
    (0x1AFF0, 0x1AFF3),
    (0x1AFF5, 0x1AFFB),
    (0x1AFFD, 0x1AFFE),
    (0x1B000, 0x1B001),
    (0x1F004, 0x1F004),
    (0x1F0CF, 0x1F0CF),
    (0x1F18E, 0x1F18E),
    (0x1F191, 0x1F19A),
    (0x1F200, 0x1F202),
    (0x1F210, 0x1F23B),
    (0x1F240, 0x1F248),
    (0x1F250, 0x1F251),
    (0x1F300, 0x1F64F),
    (0x1F680, 0x1F6FF),
    (0x1F700, 0x1F77F),
    (0x1F780, 0x1F7FF),
    (0x1F800, 0x1F8FF),
    (0x1F900, 0x1F9FF),
    (0x1FA00, 0x1FA6F),
    (0x1FA70, 0x1FAFF),
    (0x20000, 0x2FFFD),
    (0x30000, 0x3FFFD),
];

fn in_ranges(ranges: &[(u32, u32)], value: u32) -> bool {
    ranges
        .binary_search_by(|&(lo, hi)| {
            if value < lo {
                std::cmp::Ordering::Greater
            } else if value > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Terminal display width of one character: `0` for controls and
/// combining marks, `2` for East Asian wide/fullwidth and emoji,
/// `1` for everything else.
pub fn char_display_width(ch: char) -> u8 {
    let value = ch as u32;
    if value < 0x20 || (0x7F..=0x9F).contains(&value) {
        return 0;
    }
    if in_ranges(COMBINING_RANGES, value) {
        return 0;
    }
    if in_ranges(WIDE_RANGES, value) {
        return 2;
    }
    1
}

// ---------------------------------------------------------------------------
// Cells
// ---------------------------------------------------------------------------

/// Cell foreground/background color.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum VtColor {
    /// Terminal default (reset with 39/49).
    #[default]
    Default,
    /// Base 16 ANSI color (0-15).
    Ansi(u8),
    /// 256-color palette index.
    Palette(u8),
    /// Truecolor.
    Rgb(u8, u8, u8),
}

/// SGR attribute bitflags on [`CellAttrs::flags`].
pub const ATTR_BOLD: u16 = 1 << 0;
pub const ATTR_FAINT: u16 = 1 << 1;
pub const ATTR_ITALIC: u16 = 1 << 2;
pub const ATTR_UNDERLINE: u16 = 1 << 3;
pub const ATTR_BLINK: u16 = 1 << 4;
pub const ATTR_REVERSE: u16 = 1 << 5;
pub const ATTR_STRIKE: u16 = 1 << 6;
pub const ATTR_CONCEAL: u16 = 1 << 7;

/// SGR pen state carried by every cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CellAttrs {
    pub fg: VtColor,
    pub bg: VtColor,
    pub flags: u16,
}

/// Wide-character cell role: a width-2 glyph occupies its head cell
/// plus a [`CellWidth::Tail`] placeholder in the next column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CellWidth {
    /// Ordinary single-column cell.
    #[default]
    Narrow,
    /// Left half of a width-2 glyph.
    WideHead,
    /// Right half of a width-2 glyph (renders nothing alone).
    Tail,
}

/// Maximum combining marks retained per cell (extras drop; the base
/// glyph always survives).
pub const CELL_MARKS: usize = 2;

/// One grid cell: base glyph, combining marks, width role, pen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtCell {
    pub ch: char,
    pub marks: [char; CELL_MARKS],
    pub n_marks: u8,
    pub wide: CellWidth,
    pub attrs: CellAttrs,
}

impl Default for VtCell {
    fn default() -> Self {
        VtCell {
            ch: ' ',
            marks: ['\0'; CELL_MARKS],
            n_marks: 0,
            wide: CellWidth::Narrow,
            attrs: CellAttrs::default(),
        }
    }
}

impl VtCell {
    /// Blank cell under the given pen.
    fn blank(attrs: CellAttrs) -> Self {
        VtCell {
            attrs,
            ..VtCell::default()
        }
    }

    /// Append a combining mark when capacity allows.
    fn push_mark(&mut self, mark: char) {
        if (self.n_marks as usize) < CELL_MARKS {
            self.marks[self.n_marks as usize] = mark;
            self.n_marks += 1;
        }
    }

    /// Rendered text of this cell (base plus retained marks; tails
    /// render empty since the head already drew the glyph).
    fn text_into(&self, out: &mut String) {
        if self.wide == CellWidth::Tail {
            return;
        }
        out.push(self.ch);
        for mark in self.marks.iter().take(self.n_marks as usize) {
            out.push(*mark);
        }
    }
}

// ---------------------------------------------------------------------------
// Boundary lexer (record splitting for the replay ring)
// ---------------------------------------------------------------------------

/// OSC/DCS payload ceiling: strings running past this abort back to
/// `Ground` (a well-formed string never approaches it; a runaway one
/// must not hold the ring's pending buffer hostage).
pub const OSC_DCS_MAX: usize = 16 * 1024;
/// Maximum nested string depth (`ESC ]` inside `ESC ]` ...): deeper
/// nesting aborts back to `Ground`.
pub const MAX_STRING_DEPTH: u32 = 64;
/// Runaway CSI ceiling: a CSI sequence with no final byte past this
/// aborts back to `Ground` (real CSI sequences are a few bytes).
pub const CSI_ABORT_LEN: usize = 64 * 1024;

/// Structural position in the byte stream. This lexer finds record
/// boundaries only — it never interprets parameters (that is
/// [`HeadlessVt`]'s parser, a separate machine with a separate job).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LexerState {
    /// Between sequences (and between UTF-8 codepoints): a record
    /// may end here.
    Ground,
    /// After `ESC`: dispatching the sequence introducer.
    Esc,
    /// Inside `CSI ...`: consuming until a final byte (`0x40..=0x7E`).
    Csi,
    /// Inside `OSC ...`: consuming until BEL/ST, with payload length.
    Osc {
        /// Payload bytes consumed so far (for the [`OSC_DCS_MAX`] clamp).
        len: usize,
    },
    /// Inside `DCS`/`SOS`/`PM`/`APC ...`: ST-terminated like OSC.
    Dcs {
        /// Payload bytes consumed so far (for the [`OSC_DCS_MAX`] clamp).
        len: usize,
    },
    /// Inside a multi-byte UTF-8 codepoint: a record must not split
    /// the remaining continuation bytes (count kept on the lexer).
    Utf8Cont,
}

/// Byte-at-a-time structural lexer. One-byte reads split anywhere —
/// even mid-escape or mid-codepoint — without losing position,
/// because every byte transitions the machine exactly once.
#[derive(Debug, Clone, Copy)]
pub struct BoundaryLexer {
    state: LexerState,
    /// Open-string nesting depth (reset on every return to `Ground`
    /// and on every escape that abandons string context).
    string_depth: u32,
    /// Continuation bytes still expected in [`LexerState::Utf8Cont`].
    utf8_remaining: u8,
    /// Parameter bytes consumed in [`LexerState::Csi`].
    csi_len: usize,
}

impl Default for BoundaryLexer {
    fn default() -> Self {
        BoundaryLexer {
            state: LexerState::Ground,
            string_depth: 0,
            utf8_remaining: 0,
            csi_len: 0,
        }
    }
}

impl BoundaryLexer {
    /// Fresh lexer in `Ground`.
    pub fn new() -> Self {
        BoundaryLexer::default()
    }

    /// Current structural state.
    pub fn state(&self) -> LexerState {
        self.state
    }

    /// Whether a record boundary is legal here (only `Ground`).
    pub fn is_ground(&self) -> bool {
        self.state == LexerState::Ground
    }

    /// Reset to `Ground` (generation rotation).
    pub fn reset(&mut self) {
        *self = BoundaryLexer::default();
    }

    /// Consume one byte.
    pub fn feed(&mut self, byte: u8) {
        match self.state {
            LexerState::Ground => self.feed_ground(byte),
            LexerState::Esc => self.feed_esc(byte),
            LexerState::Csi => self.feed_csi(byte),
            LexerState::Osc { len } => self.feed_string(byte, len, true),
            LexerState::Dcs { len } => self.feed_string(byte, len, false),
            LexerState::Utf8Cont => self.feed_utf8_cont(byte),
        }
    }

    /// Consume a slice (identical to feeding byte by byte).
    pub fn feed_slice(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.feed(byte);
        }
    }

    fn feed_ground(&mut self, byte: u8) {
        match byte {
            0x1B => self.state = LexerState::Esc,
            0xC2..=0xDF => {
                self.utf8_remaining = 1;
                self.state = LexerState::Utf8Cont;
            }
            0xE0..=0xEF => {
                self.utf8_remaining = 2;
                self.state = LexerState::Utf8Cont;
            }
            0xF0..=0xF4 => {
                self.utf8_remaining = 3;
                self.state = LexerState::Utf8Cont;
            }
            _ => {}
        }
    }

    fn feed_esc(&mut self, byte: u8) {
        match byte {
            b'[' => {
                // A CSI here abandons any open string (ECMA-48 abort).
                self.string_depth = 0;
                self.csi_len = 0;
                self.state = LexerState::Csi;
            }
            b']' => self.enter_string(true),
            b'P' | b'X' | b'^' | b'_' => self.enter_string(false),
            _ => {
                // Anything else (stray ST, charset selects, `M`, ...)
                // ends escape processing — and any string it cut.
                self.string_depth = 0;
                self.state = LexerState::Ground;
                // The byte itself may open fresh structure (`ESC ESC
                // [` nests): re-dispatch it as Ground input. This
                // recurses at most once: Ground never re-enters Esc
                // handling for a non-ESC byte... except ESC itself,
                // which lands back in Esc (bounded: one level).
                if byte == 0x1B {
                    self.state = LexerState::Esc;
                } else {
                    self.feed_ground(byte);
                }
            }
        }
    }

    fn enter_string(&mut self, osc: bool) {
        self.string_depth += 1;
        if self.string_depth > MAX_STRING_DEPTH {
            self.string_depth = 0;
            self.state = LexerState::Ground;
        } else if osc {
            self.state = LexerState::Osc { len: 0 };
        } else {
            self.state = LexerState::Dcs { len: 0 };
        }
    }

    fn feed_csi(&mut self, byte: u8) {
        match byte {
            0x1B => self.state = LexerState::Esc,
            0x40..=0x7E => {
                self.string_depth = 0;
                self.state = LexerState::Ground;
            }
            _ => {
                self.csi_len += 1;
                if self.csi_len > CSI_ABORT_LEN {
                    self.string_depth = 0;
                    self.state = LexerState::Ground;
                }
            }
        }
    }

    fn feed_string(&mut self, byte: u8, len: usize, osc: bool) {
        match byte {
            // BEL terminates OSC (accepted for DCS too: harmless, and
            // it can only shorten a runaway, never split a record
            // mid-string since BEL ends strings on every emulator).
            0x07 => {
                self.string_depth = 0;
                self.state = LexerState::Ground;
            }
            // ESC may start ST (`ESC \`, dispatched next byte) or
            // abort the string — either way the string ends here.
            0x1B => self.state = LexerState::Esc,
            // CAN/SUB abort strings unconditionally.
            0x18 | 0x1A => {
                self.string_depth = 0;
                self.state = LexerState::Ground;
            }
            _ => {
                let len = len + 1;
                if len > OSC_DCS_MAX {
                    self.string_depth = 0;
                    self.state = LexerState::Ground;
                } else if osc {
                    self.state = LexerState::Osc { len };
                } else {
                    self.state = LexerState::Dcs { len };
                }
            }
        }
    }

    fn feed_utf8_cont(&mut self, byte: u8) {
        if (0x80..=0xBF).contains(&byte) {
            self.utf8_remaining = self.utf8_remaining.saturating_sub(1);
            if self.utf8_remaining == 0 {
                self.state = LexerState::Ground;
            }
        } else {
            // Invalid continuation: resync by re-dispatching this
            // byte as Ground input (an ESC here still opens a
            // sequence; a fresh lead still opens a codepoint).
            self.state = LexerState::Ground;
            self.utf8_remaining = 0;
            self.feed_ground(byte);
        }
    }
}

// ---------------------------------------------------------------------------
// Replay ring
// ---------------------------------------------------------------------------

/// Total payload bytes retained across finalized records plus the
/// pending (unfinalized) buffer.
pub const BYTE_RING_BYTE_CAP: usize = 512 * 1024;
/// Finalized records retained (whole records evict oldest-first).
pub const BYTE_RING_RECORD_CAP: usize = 4096;
/// Target record payload: the ring cuts a record at the first
/// `Ground` position at or past this many pending bytes.
const RECORD_TARGET_BYTES: usize = 1024;

/// One finalized replay record: an escape-boundary-safe byte run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRecord {
    /// Generation that produced these bytes (bumped on resize).
    pub gen: u64,
    /// Monotonic sequence within the generation (from 0).
    pub seq: u64,
    /// The bytes (never split mid-sequence or mid-codepoint).
    pub bytes: Vec<u8>,
}

/// Bounded record journal over a PTY byte stream. Bytes accumulate
/// in a pending buffer and finalize into records ONLY at
/// [`LexerState::Ground`] positions, so a replayed record never
/// starts or ends mid-escape or mid-codepoint; over-capacity evicts
/// whole oldest records first.
#[derive(Debug, Default)]
pub struct ByteRing {
    gen: Option<u64>,
    next_seq: u64,
    records: VecDeque<ByteRecord>,
    /// Payload bytes held by finalized records.
    records_bytes: usize,
    pending: Vec<u8>,
    lexer: BoundaryLexer,
}

impl ByteRing {
    /// Empty ring (generation assigned by the first ingest).
    pub fn new() -> Self {
        ByteRing::default()
    }

    /// Current generation (`None` before the first ingest).
    pub fn current_gen(&self) -> Option<u64> {
        self.gen
    }

    /// Sequence of the newest finalized record, if any.
    pub fn latest_seq(&self) -> Option<u64> {
        self.records.back().map(|record| record.seq)
    }

    /// Sequence of the oldest retained record, if any.
    pub fn oldest_seq(&self) -> Option<u64> {
        self.records.front().map(|record| record.seq)
    }

    /// Finalized record count.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no record has finalized yet.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Bytes currently retained (finalized records plus pending).
    pub fn bytes_used(&self) -> usize {
        self.records_bytes + self.pending.len()
    }

    /// Pending (unfinalized) bytes held for a `Ground` position.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Ingest stream bytes under `gen`: records finalize at `Ground`
    /// positions past the target size. A new generation rotates the
    /// journal — old records clear (their clients redraw from a
    /// snapshot instead), the sequence restarts at 0, and any pending
    /// fragment carries over under the new generation with the lexer
    /// position intact (the bytes are identical; only the label
    /// changes, and the bytes already reached the VT state a
    /// snapshot renders).
    pub fn ingest(&mut self, gen: u64, data: &[u8]) {
        if self.gen != Some(gen) {
            self.rotate(gen);
        }
        for &byte in data {
            self.lexer.feed(byte);
            self.pending.push(byte);
            if self.pending.len() >= RECORD_TARGET_BYTES && self.lexer.is_ground() {
                self.finalize();
            }
        }
    }

    /// Finalize pending bytes when the lexer rests in `Ground`.
    /// Returns whether nothing remains unfinalized (`false` means
    /// bytes are still held mid-sequence — call again after more
    /// input; the VT snapshot path never waits on this).
    pub fn flush(&mut self) -> bool {
        if self.pending.is_empty() {
            return true;
        }
        if self.lexer.is_ground() {
            self.finalize();
            return true;
        }
        false
    }

    /// Records at-or-after `from_seq` in `gen` for a Delta replay:
    /// `None` when the generation rotated (client must snapshot) or
    /// when the needed records already evicted (gap — client must
    /// snapshot); `Some` (possibly empty) when the window covers the
    /// client. Cursors are "next expected", so a fresh client at 0
    /// receives record 0 (no off-by-one).
    pub fn records_from(&self, gen: u64, from_seq: u64) -> Option<Vec<&ByteRecord>> {
        if self.gen != Some(gen) {
            return None;
        }
        let Some(oldest) = self.oldest_seq() else {
            return Some(Vec::new());
        };
        let from = from_seq;
        if from < oldest {
            return None;
        }
        Some(
            self.records
                .iter()
                .filter(|record| record.seq >= from)
                .collect(),
        )
    }

    fn rotate(&mut self, gen: u64) {
        if self.lexer.is_ground() {
            // Rested bytes belong to the retired generation: drop
            // them outright (the VT already consumed them, so
            // snapshots still render them).
            self.pending.clear();
        }
        // Mid-sequence fragments carry under the new generation
        // with the lexer position intact (see `ingest`).
        self.gen = Some(gen);
        self.next_seq = 0;
        self.records.clear();
        self.records_bytes = 0;
    }

    fn finalize(&mut self) {
        debug_assert!(self.lexer.is_ground());
        debug_assert!(!self.pending.is_empty());
        let gen = self.gen.expect("ingest assigns gen before finalizing");
        let bytes = std::mem::take(&mut self.pending);
        self.records_bytes += bytes.len();
        self.records.push_back(ByteRecord {
            gen,
            seq: self.next_seq,
            bytes,
        });
        self.next_seq += 1;
        while self.records.len() > BYTE_RING_RECORD_CAP || self.bytes_used() > BYTE_RING_BYTE_CAP {
            let Some(evicted) = self.records.pop_front() else {
                break;
            };
            self.records_bytes -= evicted.bytes.len();
        }
    }
}

// ---------------------------------------------------------------------------
// Headless VT
// ---------------------------------------------------------------------------

/// Grid dimension bounds (columns and rows clamp into this range).
pub const VT_MIN_DIM: u16 = 1;
pub const VT_MAX_DIM: u16 = 512;
/// Primary-screen scrollback lines retained.
pub const VT_SCROLLBACK_LINES: usize = 2000;
/// Title characters retained (control-stripped prefix).
pub const VT_TITLE_MAX_CHARS: usize = 256;
/// Clipboard payload bytes retained when OSC 52 is allowed.
pub const VT_CLIPBOARD_MAX: usize = 256 * 1024;
/// How long the multiplexer waits for a query answer from elsewhere
/// before injecting the synthetic [`VtQueryReply`] (the VT itself
/// answers immediately; this bounds any outer fallback path).
pub const QUERY_FALLBACK: Duration = Duration::from_millis(300);

/// Output policy: what the emulator retains from OSC strings.
/// Titles are always control-stripped and length-capped; the
/// clipboard (OSC 52) additionally needs an explicit opt-in, and
/// title retention itself can be switched off for untrusted panes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtPolicy {
    /// Retain OSC 52 clipboard payloads (default: ignore).
    pub allow_osc52: bool,
    /// Retain OSC 0/1/2 window titles, sanitized (default: retain).
    pub allow_title: bool,
}

impl Default for VtPolicy {
    fn default() -> Self {
        VtPolicy {
            allow_osc52: false,
            allow_title: true,
        }
    }
}

impl VtPolicy {
    /// Strip control characters and cap length for window titles.
    pub fn sanitize_title(raw: &str) -> String {
        raw.chars()
            .filter(|ch| !ch.is_control())
            .take(VT_TITLE_MAX_CHARS)
            .collect()
    }
}

/// G0/G1 charset slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Charset {
    Ascii,
    DecGraphics,
}

/// Public G0/G1 charset slot (snapshot field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VtCharset {
    /// Plain ASCII.
    Ascii,
    /// DEC Special Graphics (line drawing).
    DecGraphics,
}

impl From<Charset> for VtCharset {
    fn from(set: Charset) -> Self {
        match set {
            Charset::Ascii => VtCharset::Ascii,
            Charset::DecGraphics => VtCharset::DecGraphics,
        }
    }
}

impl From<VtCharset> for Charset {
    fn from(set: VtCharset) -> Self {
        match set {
            VtCharset::Ascii => Charset::Ascii,
            VtCharset::DecGraphics => Charset::DecGraphics,
        }
    }
}

/// Translate one GL byte through the DEC Special Graphics set
/// (ncurses borders); bytes outside `0x5F..=0x7E` pass through.
fn dec_graphics(byte: u8) -> char {
    match byte {
        0x5F => '\u{00A0}',
        b'`' => '◆',
        b'a' => '▒',
        b'b' => '\u{2409}',
        b'c' => '\u{240C}',
        b'd' => '\u{240D}',
        b'e' => '\u{240A}',
        b'f' => '°',
        b'g' => '±',
        b'h' => '\u{2424}',
        b'i' => '\u{240B}',
        b'j' => '┘',
        b'k' => '┐',
        b'l' => '┌',
        b'm' => '└',
        b'n' => '┼',
        b'o' => '⎺',
        b'p' => '⎻',
        b'q' => '─',
        b'r' => '⎼',
        b's' => '⎽',
        b't' => '├',
        b'u' => '┤',
        b'v' => '┴',
        b'w' => '┬',
        b'x' => '│',
        b'y' => '≤',
        b'z' => '≥',
        b'{' => 'π',
        b'|' => '≠',
        b'}' => '£',
        b'~' => '·',
        _ => byte as char,
    }
}

/// Parser position (the VT's own full machine — unlike
/// [`BoundaryLexer`], it collects parameters and acts on them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseState {
    Ground,
    Esc,
    /// After `ESC (` / `ESC )`: charset slot 0/1 awaits selection.
    EscCharset(u8),
    /// After `ESC #` / `ESC %`: swallow one byte.
    EscSkip,
    Csi,
    Osc,
    Dcs,
    /// Mid-codepoint UTF-8 accumulation.
    Utf8 {
        remaining: u8,
        value: u32,
    },
}

/// Which ST-terminated string is open (for `ESC \` dispatch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenString {
    Osc,
    Dcs,
}

/// Saved cursor slot (DECSC/DECRC, shared with 1048).
#[derive(Debug, Clone, Copy)]
struct SavedCursor {
    row: usize,
    col: usize,
    pen: CellAttrs,
    g0: Charset,
    g1: Charset,
    gl: u8,
}

/// Pure-Rust headless terminal emulator: grid, scrollback, alt
/// screen, SGR pen, modes, and title. It renders PTY output into
/// state (never pixels) so snapshots can redraw late joiners.
#[derive(Debug)]
pub struct HeadlessVt {
    cols: usize,
    rows: usize,
    primary: Vec<Vec<VtCell>>,
    alt: Vec<Vec<VtCell>>,
    alt_active: bool,
    scrollback: VecDeque<Vec<VtCell>>,
    cursor_row: usize,
    cursor_col: usize,
    saved: Option<SavedCursor>,
    /// Scroll region, 0-based inclusive.
    region_top: usize,
    region_bottom: usize,
    pen: CellAttrs,
    wrap_pending: bool,
    awm: bool,
    irm: bool,
    origin: bool,
    cursor_visible: bool,
    /// Tracked DEC modes with real behavior (subset restored on
    /// snapshot; kept sorted).
    dec_modes: Vec<u16>,
    g0: Charset,
    g1: Charset,
    gl: u8,
    tabs: Vec<bool>,
    title: String,
    policy: VtPolicy,
    clipboard: Option<String>,
    replies: VecDeque<VtQueryReply>,
    // Parser accumulation.
    parse: ParseState,
    csi_params: Vec<u16>,
    csi_current: u32,
    csi_private: bool,
    osc: Vec<u8>,
    dcs_len: usize,
    /// ESC arrived inside a string: the next byte either terminates
    /// it (`\`) or aborts it (anything else, fresh escape).
    str_term_armed: bool,
    open_string: Option<OpenString>,
}

impl HeadlessVt {
    /// Fresh emulator at `cols` x `rows` (each clamped `1..=512`).
    pub fn new(cols: u16, rows: u16) -> Self {
        let cols = cols.clamp(VT_MIN_DIM, VT_MAX_DIM) as usize;
        let rows = rows.clamp(VT_MIN_DIM, VT_MAX_DIM) as usize;
        let mut vt = HeadlessVt {
            cols,
            rows,
            primary: Vec::new(),
            alt: Vec::new(),
            alt_active: false,
            scrollback: VecDeque::new(),
            cursor_row: 0,
            cursor_col: 0,
            saved: None,
            region_top: 0,
            region_bottom: 0,
            pen: CellAttrs::default(),
            wrap_pending: false,
            awm: true,
            irm: false,
            origin: false,
            cursor_visible: true,
            dec_modes: Vec::new(),
            g0: Charset::Ascii,
            g1: Charset::Ascii,
            gl: 0,
            tabs: Vec::new(),
            title: String::new(),
            policy: VtPolicy::default(),
            clipboard: None,
            replies: VecDeque::new(),
            parse: ParseState::Ground,
            csi_params: Vec::new(),
            csi_current: 0,
            csi_private: false,
            osc: Vec::new(),
            dcs_len: 0,
            str_term_armed: false,
            open_string: None,
        };
        vt.reset_state();
        vt
    }

    /// Full reset to constructor state (RIS; dimensions kept).
    fn reset_state(&mut self) {
        self.primary = blank_grid(self.cols, self.rows);
        self.alt = blank_grid(self.cols, self.rows);
        self.alt_active = false;
        self.scrollback.clear();
        self.cursor_row = 0;
        self.cursor_col = 0;
        self.saved = None;
        self.region_top = 0;
        self.region_bottom = self.rows - 1;
        self.pen = CellAttrs::default();
        self.wrap_pending = false;
        self.awm = true;
        self.irm = false;
        self.origin = false;
        self.cursor_visible = true;
        self.dec_modes = vec![7, 25];
        self.g0 = Charset::Ascii;
        self.g1 = Charset::Ascii;
        self.gl = 0;
        self.reset_tabs();
        self.title.clear();
        self.clipboard = None;
        self.replies.clear();
        self.parse = ParseState::Ground;
        self.csi_params.clear();
        self.csi_current = 0;
        self.csi_private = false;
        self.osc.clear();
        self.dcs_len = 0;
        self.str_term_armed = false;
        self.open_string = None;
    }

    fn reset_tabs(&mut self) {
        self.tabs = (0..self.cols).map(|col| col % 8 == 0 && col != 0).collect();
    }

    /// Current dimensions.
    pub fn dims(&self) -> (u16, u16) {
        (self.cols as u16, self.rows as u16)
    }

    /// Visible cell (active screen), if in range.
    pub fn cell(&self, row: usize, col: usize) -> Option<&VtCell> {
        self.grid().get(row).and_then(|line| line.get(col))
    }

    /// Visible row as plain text (wide tails skipped, marks kept).
    pub fn row_text(&self, row: usize) -> String {
        let mut out = String::new();
        if let Some(line) = self.grid().get(row) {
            for cell in line {
                cell.text_into(&mut out);
            }
        }
        out
    }

    /// Cursor position, 0-based.
    pub fn cursor(&self) -> (usize, usize) {
        (self.cursor_row, self.cursor_col)
    }

    /// Cursor visibility (DECTCEM).
    pub fn cursor_visible(&self) -> bool {
        self.cursor_visible
    }

    /// Sanitized window title (OSC 0/1/2).
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Tracked active DEC modes, sorted.
    pub fn active_modes(&self) -> &[u16] {
        &self.dec_modes
    }

    /// Insert mode (IRM) state.
    pub fn insert_mode(&self) -> bool {
        self.irm
    }

    /// Whether the alternate screen is active.
    pub fn alt_active(&self) -> bool {
        self.alt_active
    }

    /// Retained scrollback line count.
    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    /// Latest OSC 52 clipboard payload, when allowed and received.
    pub fn clipboard(&self) -> Option<&str> {
        self.clipboard.as_deref()
    }

    /// OSC 52 clipboard policy (default: ignored).
    pub fn set_allow_osc52(&mut self, allow: bool) {
        self.policy.allow_osc52 = allow;
        if !allow {
            self.clipboard = None;
        }
    }

    /// Current output policy.
    pub fn policy(&self) -> VtPolicy {
        self.policy
    }

    /// Replace the output policy (disabling a retention clears it).
    pub fn set_policy(&mut self, policy: VtPolicy) {
        self.policy = policy;
        if !policy.allow_osc52 {
            self.clipboard = None;
        }
        if !policy.allow_title {
            self.title.clear();
        }
    }

    /// Drain queued synthetic query replies.
    pub fn take_replies(&mut self) -> Vec<VtQueryReply> {
        self.replies.drain(..).collect()
    }

    fn grid(&self) -> &Vec<Vec<VtCell>> {
        if self.alt_active {
            &self.alt
        } else {
            &self.primary
        }
    }

    fn grid_mut(&mut self) -> &mut Vec<Vec<VtCell>> {
        if self.alt_active {
            &mut self.alt
        } else {
            &mut self.primary
        }
    }

    /// Resize (each dimension clamped `1..=512`): content keeps its
    /// top-left position, the cursor clamps in, the scroll region
    /// resets to full, and tab stops reset (no reflow — the
    /// multiplexer bumps the generation so clients snapshot).
    pub fn resize(&mut self, cols: u16, rows: u16) {
        let cols = cols.clamp(VT_MIN_DIM, VT_MAX_DIM) as usize;
        let rows = rows.clamp(VT_MIN_DIM, VT_MAX_DIM) as usize;
        self.cols = cols;
        self.rows = rows;
        for grid in [&mut self.primary, &mut self.alt] {
            grid.resize_with(rows, || vec![VtCell::default(); cols]);
            for line in grid.iter_mut() {
                line.resize(cols, VtCell::default());
            }
        }
        for line in self.scrollback.iter_mut() {
            line.resize(cols, VtCell::default());
        }
        self.cursor_row = self.cursor_row.min(rows - 1);
        self.cursor_col = self.cursor_col.min(cols - 1);
        self.region_top = 0;
        self.region_bottom = rows - 1;
        self.wrap_pending = false;
        self.reset_tabs();
    }

    /// Feed PTY output bytes.
    pub fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.feed_byte(byte);
        }
    }

    fn feed_byte(&mut self, byte: u8) {
        match self.parse {
            ParseState::Ground => self.ground_byte(byte),
            ParseState::Esc => self.esc_byte(byte),
            ParseState::EscCharset(slot) => {
                self.parse = ParseState::Ground;
                let set = match byte {
                    b'0' => Charset::DecGraphics,
                    _ => Charset::Ascii,
                };
                if slot == 0 {
                    self.g0 = set;
                } else {
                    self.g1 = set;
                }
            }
            ParseState::EscSkip => self.parse = ParseState::Ground,
            ParseState::Csi => self.csi_byte(byte),
            ParseState::Osc => self.osc_byte(byte),
            ParseState::Dcs => self.dcs_byte(byte),
            ParseState::Utf8 { remaining, value } => self.utf8_byte(byte, remaining, value),
        }
    }

    fn ground_byte(&mut self, byte: u8) {
        match byte {
            0x1B => self.parse = ParseState::Esc,
            0x07 => {}
            0x08 => self.backspace(),
            0x09 => self.tab_forward(),
            0x0A..=0x0C => self.linefeed(),
            0x0D => self.carriage_return(),
            0x0E => self.gl = 1,
            0x0F => self.gl = 0,
            0x00..=0x1F | 0x7F => {}
            0x20..=0x7E => {
                let set = if self.gl == 0 { self.g0 } else { self.g1 };
                let ch = match set {
                    Charset::Ascii => byte as char,
                    Charset::DecGraphics => dec_graphics(byte),
                };
                self.put_char(ch);
            }
            0xC2..=0xDF => {
                self.parse = ParseState::Utf8 {
                    remaining: 1,
                    value: (byte & 0x1F) as u32,
                };
            }
            0xE0..=0xEF => {
                self.parse = ParseState::Utf8 {
                    remaining: 2,
                    value: (byte & 0x0F) as u32,
                };
            }
            0xF0..=0xF4 => {
                self.parse = ParseState::Utf8 {
                    remaining: 3,
                    value: (byte & 0x07) as u32,
                };
            }
            _ => self.put_char('\u{FFFD}'),
        }
    }

    fn utf8_byte(&mut self, byte: u8, remaining: u8, value: u32) {
        if !(0x80..=0xBF).contains(&byte) {
            // Invalid continuation: emit a replacement, then
            // re-dispatch this byte (an ESC here still escapes).
            self.parse = ParseState::Ground;
            self.put_char('\u{FFFD}');
            self.ground_byte(byte);
            return;
        }
        let value = (value << 6) | ((byte & 0x3F) as u32);
        if remaining <= 1 {
            self.parse = ParseState::Ground;
            match char::from_u32(value) {
                Some(ch) => self.put_char(ch),
                None => self.put_char('\u{FFFD}'),
            }
        } else {
            self.parse = ParseState::Utf8 {
                remaining: remaining - 1,
                value,
            };
        }
    }

    /// Place one printable character (controls never reach here).
    fn put_char(&mut self, ch: char) {
        match char_display_width(ch) {
            0 => self.put_mark(ch),
            2 => self.put_wide(ch),
            _ => {
                self.commit_wrap();
                let (row, col) = (self.cursor_row, self.cursor_col);
                if self.irm {
                    self.shift_right(row, col, 1);
                }
                self.set_cell(row, col, ch, CellWidth::Narrow);
                self.advance_col();
            }
        }
    }

    /// Attach a zero-width mark to the previous cell (same row, else
    /// the previous row's last cell, else the origin).
    fn put_mark(&mut self, mark: char) {
        let (row, col) = if self.cursor_col > 0 {
            (self.cursor_row, self.cursor_col - 1)
        } else if self.cursor_row > 0 {
            (self.cursor_row - 1, self.cols - 1)
        } else {
            (0, 0)
        };
        // Marks on a tail belong to its head.
        let (row, col) = if self.grid()[row][col].wide == CellWidth::Tail && col > 0 {
            (row, col - 1)
        } else {
            (row, col)
        };
        self.grid_mut()[row][col].push_mark(mark);
    }

    /// Place a width-2 glyph, wrapping first when only one column
    /// remains (with AWM; without it the glyph clips to its head).
    fn put_wide(&mut self, ch: char) {
        self.commit_wrap();
        if self.cursor_col + 1 >= self.cols {
            if !self.awm {
                let (row, col) = (self.cursor_row, self.cursor_col);
                self.set_cell(row, col, ch, CellWidth::Narrow);
                return;
            }
            self.wrap_cursor();
        }
        let (row, col) = (self.cursor_row, self.cursor_col);
        if self.irm {
            self.shift_right(row, col, 2);
        }
        self.set_cell(row, col, ch, CellWidth::WideHead);
        self.set_cell(row, col + 1, ' ', CellWidth::Tail);
        self.cursor_col += 2;
        if self.cursor_col >= self.cols {
            self.cursor_col = self.cols - 1;
            if self.awm {
                self.wrap_pending = true;
            }
        }
    }

    /// Set one cell, splitting any wide glyph underneath or beside
    /// it (a half-overwritten wide glyph degrades to blanks, never
    /// a dangling tail).
    fn set_cell(&mut self, row: usize, col: usize, ch: char, wide: CellWidth) {
        let cols = self.cols;
        let pen = self.pen;
        if self.grid()[row][col].wide == CellWidth::Tail && col > 0 {
            self.grid_mut()[row][col - 1] = VtCell::blank(pen);
        }
        if self.grid()[row][col].wide == CellWidth::WideHead && col + 1 < cols {
            self.grid_mut()[row][col + 1] = VtCell::blank(pen);
        }
        // A head placed left of a foreign tail (or vice versa)
        // orphans it: blank the neighbor.
        if wide == CellWidth::WideHead && col + 1 < cols {
            let neighbor = self.grid()[row][col + 1].wide;
            if neighbor == CellWidth::Tail {
                // Overwritten below; nothing to do.
            } else if neighbor == CellWidth::WideHead && col + 2 < cols {
                self.grid_mut()[row][col + 2] = VtCell::blank(pen);
            }
        }
        let mut cell = VtCell::blank(pen);
        cell.ch = ch;
        cell.wide = wide;
        self.grid_mut()[row][col] = cell;
    }

    /// Blank one cell (erase paths), clearing wide partners.
    fn erase_cell(&mut self, row: usize, col: usize) {
        self.set_cell(row, col, ' ', CellWidth::Narrow);
    }

    /// Shift a row segment right by `by` (IRM / ICH), dropping
    /// overflow and splitting wide glyphs at both seams.
    fn shift_right(&mut self, row: usize, from: usize, by: usize) {
        if from >= self.cols || by == 0 {
            return;
        }
        let by = by.min(self.cols - from);
        let cols = self.cols;
        let pen = self.pen;
        let line = &mut self.grid_mut()[row];
        line.copy_within(from..cols - by, from + by);
        for cell in line.iter_mut().skip(from).take(by) {
            *cell = VtCell::blank(pen);
        }
        // Splitting a wide glyph at either seam blanks both halves.
        for seam in [from, from + by] {
            if seam < cols && line[seam].wide == CellWidth::Tail {
                line[seam] = VtCell::blank(pen);
                if seam > 0 {
                    line[seam - 1] = VtCell::blank(pen);
                }
            }
        }
    }

    /// Advance past one narrow cell, arming the wrap.
    fn advance_col(&mut self) {
        self.cursor_col += 1;
        if self.cursor_col >= self.cols {
            self.cursor_col = self.cols - 1;
            if self.awm {
                self.wrap_pending = true;
            }
        }
    }

    /// Honor a pending wrap before printing or moving down.
    fn commit_wrap(&mut self) {
        if self.wrap_pending {
            self.wrap_pending = false;
            self.wrap_cursor();
        }
    }

    /// Wrap to the next line start, scrolling the region.
    fn wrap_cursor(&mut self) {
        self.cursor_col = 0;
        if self.cursor_row == self.region_bottom {
            self.scroll_up(1);
        } else if self.cursor_row + 1 < self.rows {
            self.cursor_row += 1;
        }
    }

    fn carriage_return(&mut self) {
        self.wrap_pending = false;
        self.cursor_col = 0;
    }

    fn linefeed(&mut self) {
        self.wrap_pending = false;
        if self.cursor_row == self.region_bottom {
            self.scroll_up(1);
        } else if self.cursor_row + 1 < self.rows {
            self.cursor_row += 1;
        }
    }

    fn backspace(&mut self) {
        self.wrap_pending = false;
        self.cursor_col = self.cursor_col.saturating_sub(1);
    }

    fn tab_forward(&mut self) {
        self.wrap_pending = false;
        for col in self.cursor_col + 1..self.cols {
            if self.tabs[col] {
                self.cursor_col = col;
                return;
            }
        }
        self.cursor_col = self.cols - 1;
    }

    fn tab_back(&mut self, count: usize) {
        self.wrap_pending = false;
        for _ in 0..count {
            let mut found = false;
            for col in (0..self.cursor_col).rev() {
                if self.tabs[col] {
                    self.cursor_col = col;
                    found = true;
                    break;
                }
            }
            if !found {
                self.cursor_col = 0;
            }
        }
    }

    /// Scroll the region up by `n` (lines leaving a full-screen
    /// primary region enter the scrollback).
    fn scroll_up(&mut self, n: usize) {
        let span = self.region_bottom - self.region_top + 1;
        let n = n.min(span);
        let full_primary =
            !self.alt_active && self.region_top == 0 && self.region_bottom + 1 == self.rows;
        let pen = self.pen;
        let cols = self.cols;
        let (top, bottom) = (self.region_top, self.region_bottom);
        for _ in 0..n {
            let removed = self.grid_mut().remove(top);
            self.grid_mut()
                .insert(bottom, vec![VtCell::blank(pen); cols]);
            if full_primary {
                self.scrollback.push_back(removed);
                while self.scrollback.len() > VT_SCROLLBACK_LINES {
                    self.scrollback.pop_front();
                }
            }
        }
    }

    /// Scroll the region down by `n` (blank lines enter at the top;
    /// nothing enters the scrollback).
    fn scroll_down(&mut self, n: usize) {
        let span = self.region_bottom - self.region_top + 1;
        let n = n.min(span);
        let pen = self.pen;
        let cols = self.cols;
        let (top, bottom) = (self.region_top, self.region_bottom);
        for _ in 0..n {
            self.grid_mut().remove(bottom);
            self.grid_mut().insert(top, vec![VtCell::blank(pen); cols]);
        }
    }

    /// Reverse index (ESC M): up, scrolling the region down at its top.
    fn reverse_index(&mut self) {
        self.wrap_pending = false;
        if self.cursor_row == self.region_top {
            self.scroll_down(1);
        } else {
            self.cursor_row = self.cursor_row.saturating_sub(1);
        }
    }

    fn esc_byte(&mut self, byte: u8) {
        if self.str_term_armed {
            self.str_term_armed = false;
            if byte == b'\\' {
                // ST: terminate whichever string was open.
                self.parse = ParseState::Ground;
                match self.open_string.take() {
                    Some(OpenString::Osc) => {
                        let osc = std::mem::take(&mut self.osc);
                        self.osc_dispatch(&osc);
                    }
                    _ => {
                        self.osc.clear();
                        self.dcs_len = 0;
                    }
                }
                return;
            }
            // Aborted string: drop its accumulation, then dispatch
            // this byte as a fresh escape below.
            self.open_string = None;
            self.osc.clear();
            self.dcs_len = 0;
        }
        match byte {
            b'[' => {
                self.parse = ParseState::Csi;
                self.csi_params.clear();
                self.csi_current = 0;
                self.csi_private = false;
            }
            b']' => {
                self.parse = ParseState::Osc;
                self.osc.clear();
                self.open_string = Some(OpenString::Osc);
            }
            b'P' | b'X' | b'^' | b'_' => {
                self.parse = ParseState::Dcs;
                self.dcs_len = 0;
                self.open_string = Some(OpenString::Dcs);
            }
            b'(' => self.parse = ParseState::EscCharset(0),
            b')' => self.parse = ParseState::EscCharset(1),
            b'#' | b'%' => self.parse = ParseState::EscSkip,
            b'7' => {
                self.parse = ParseState::Ground;
                self.save_cursor();
            }
            b'8' => {
                self.parse = ParseState::Ground;
                self.restore_cursor();
            }
            b'M' => {
                self.parse = ParseState::Ground;
                self.reverse_index();
            }
            b'D' => {
                self.parse = ParseState::Ground;
                self.linefeed();
            }
            b'E' => {
                self.parse = ParseState::Ground;
                self.carriage_return();
                self.linefeed();
            }
            b'H' => {
                self.parse = ParseState::Ground;
                if self.cursor_col < self.cols {
                    self.tabs[self.cursor_col] = true;
                }
            }
            b'c' => {
                let dims = (self.cols, self.rows);
                let policy = self.policy;
                self.reset_state();
                debug_assert_eq!((self.cols, self.rows), dims);
                self.policy = policy;
            }
            // `=`/`>` keypad, `N`/`O` single shifts (next byte reads
            // as plain GL), c0-designate leftovers: stateless.
            _ => self.parse = ParseState::Ground,
        }
    }

    fn csi_byte(&mut self, byte: u8) {
        match byte {
            0x1B => self.parse = ParseState::Esc,
            b'0'..=b'9' => {
                self.csi_current = self
                    .csi_current
                    .saturating_mul(10)
                    .saturating_add((byte - b'0') as u32)
                    .min(9999);
            }
            b';' => self.push_csi_param(),
            b'?' if self.csi_params.is_empty() && self.csi_current == 0 => {
                self.csi_private = true;
            }
            // Other parameter bytes (`:`, `<`, `=`, `>`, stray
            // `?`): collected shape only, never printed.
            b':' | b'<' | b'=' | b'>' | b'?' => {}
            0x20..=0x2F => {
                // Intermediates (`!`, `"`, `$`, `'` ...): only `?`
                // changes dispatch; the rest mark sequences (like
                // DECRQM's `$p`) this emulator answers by ignoring.
            }
            0x40..=0x7E => {
                self.push_csi_param();
                self.parse = ParseState::Ground;
                let params = std::mem::take(&mut self.csi_params);
                let private = self.csi_private;
                self.csi_dispatch(byte, &params, private);
            }
            _ => {
                // C0 inside CSI executes without leaving the sequence.
                self.ground_byte(byte);
            }
        }
    }

    fn push_csi_param(&mut self) {
        if self.csi_params.len() < 64 {
            self.csi_params.push(self.csi_current.min(9999) as u16);
        }
        self.csi_current = 0;
    }

    /// Parameter defaulting to `def` when absent (a present but
    /// empty slot — `CSI ; x` — reads 0, per ECMA-48).
    fn csi_param(params: &[u16], index: usize, def: u16) -> u16 {
        params.get(index).copied().unwrap_or(def)
    }

    /// Repeat-count parameter: absent or 0 both mean 1.
    fn csi_count(params: &[u16], index: usize) -> u16 {
        Self::csi_param(params, index, 1).max(1)
    }

    fn csi_dispatch(&mut self, final_byte: u8, params: &[u16], private: bool) {
        match final_byte {
            b'A' => self.move_row(-(Self::csi_count(params, 0) as isize)),
            b'B' | b'e' => self.move_row(Self::csi_count(params, 0) as isize),
            b'C' | b'a' => self.move_col(Self::csi_count(params, 0) as isize),
            b'D' => self.move_col(-(Self::csi_count(params, 0) as isize)),
            b'E' => {
                self.carriage_return();
                self.move_row(Self::csi_count(params, 0) as isize);
            }
            b'F' => {
                self.carriage_return();
                self.move_row(-(Self::csi_count(params, 0) as isize));
            }
            b'G' | b'`' => self.set_col_absolute(Self::csi_param(params, 0, 1)),
            b'H' | b'f' => self
                .set_cursor_absolute(Self::csi_param(params, 0, 1), Self::csi_param(params, 1, 1)),
            b'd' => self.set_row_absolute(Self::csi_param(params, 0, 1)),
            b'J' => {
                if !private {
                    self.erase_display(Self::csi_param(params, 0, 0));
                }
            }
            b'K' => {
                if !private {
                    self.erase_line(Self::csi_param(params, 0, 0));
                }
            }
            b'@' => self.insert_chars(Self::csi_count(params, 0) as usize),
            b'L' => self.insert_lines(Self::csi_count(params, 0) as usize),
            b'M' => self.delete_lines(Self::csi_count(params, 0) as usize),
            b'P' => self.delete_chars(Self::csi_count(params, 0) as usize),
            b'X' => self.erase_chars(Self::csi_count(params, 0) as usize),
            b'S' => self.scroll_up(Self::csi_count(params, 0) as usize),
            b'T' => self.scroll_down(Self::csi_count(params, 0) as usize),
            b'Z' => self.tab_back(Self::csi_count(params, 0) as usize),
            b'g' => self.tab_clear(Self::csi_param(params, 0, 0)),
            b'm' => self.sgr(params),
            b'h' => self.set_modes(params, private),
            b'l' => self.clear_modes(params, private),
            b'r' => {
                if !private {
                    // Absent bottom means the last row; absent top
                    // means the first (bare `r` resets to full).
                    let rows = self.rows as u16;
                    self.set_region(
                        Self::csi_param(params, 0, 1),
                        Self::csi_param(params, 1, rows),
                    );
                }
            }
            b's' => self.save_cursor(),
            b'u' => self.restore_cursor(),
            b'c' => {
                if !private {
                    self.replies.push_back(VtQueryReply::DeviceAttributes);
                }
            }
            b'n' if !private => match Self::csi_param(params, 0, 0) {
                5 => self.replies.push_back(VtQueryReply::DeviceStatusOk),
                6 => self.push_cursor_report(),
                _ => {}
            },
            _ => {}
        }
    }

    fn move_row(&mut self, delta: isize) {
        self.wrap_pending = false;
        let row = self.cursor_row as isize + delta;
        let (lo, hi) = if self.origin {
            (self.region_top as isize, self.region_bottom as isize)
        } else {
            (0, self.rows as isize - 1)
        };
        self.cursor_row = row.clamp(lo, hi) as usize;
    }

    fn move_col(&mut self, delta: isize) {
        self.wrap_pending = false;
        let col = self.cursor_col as isize + delta;
        self.cursor_col = col.clamp(0, self.cols as isize - 1) as usize;
    }

    fn set_cursor_absolute(&mut self, row_1: u16, col_1: u16) {
        self.wrap_pending = false;
        let row = row_1.saturating_sub(1) as usize;
        let col = col_1.saturating_sub(1) as usize;
        if self.origin {
            self.cursor_row = (self.region_top + row).min(self.region_bottom);
            self.cursor_col = col.min(self.cols - 1);
        } else {
            self.cursor_row = row.min(self.rows - 1);
            self.cursor_col = col.min(self.cols - 1);
        }
    }

    fn set_row_absolute(&mut self, row_1: u16) {
        self.wrap_pending = false;
        let row = row_1.saturating_sub(1) as usize;
        self.cursor_row = if self.origin {
            (self.region_top + row).min(self.region_bottom)
        } else {
            row.min(self.rows - 1)
        };
    }

    fn set_col_absolute(&mut self, col_1: u16) {
        self.wrap_pending = false;
        let col = col_1.saturating_sub(1) as usize;
        self.cursor_col = col.min(self.cols - 1);
    }

    fn erase_display(&mut self, mode: u16) {
        self.wrap_pending = false;
        let (row, col) = (self.cursor_row, self.cursor_col);
        match mode {
            1 => {
                for r in 0..row {
                    self.erase_row(r);
                }
                for c in 0..=col {
                    self.erase_cell(row, c);
                }
            }
            2 | 3 => {
                for r in 0..self.rows {
                    self.erase_row(r);
                }
                if mode == 3 {
                    self.scrollback.clear();
                }
            }
            _ => {
                for c in col..self.cols {
                    self.erase_cell(row, c);
                }
                for r in row + 1..self.rows {
                    self.erase_row(r);
                }
            }
        }
    }

    fn erase_line(&mut self, mode: u16) {
        self.wrap_pending = false;
        let (row, col) = (self.cursor_row, self.cursor_col);
        match mode {
            1 => {
                for c in 0..=col {
                    self.erase_cell(row, c);
                }
            }
            2 => self.erase_row(row),
            _ => {
                for c in col..self.cols {
                    self.erase_cell(row, c);
                }
            }
        }
    }

    fn erase_row(&mut self, row: usize) {
        for col in 0..self.cols {
            self.erase_cell(row, col);
        }
    }

    fn insert_chars(&mut self, n: usize) {
        self.wrap_pending = false;
        self.shift_right(self.cursor_row, self.cursor_col, n);
    }

    fn delete_chars(&mut self, n: usize) {
        self.wrap_pending = false;
        let (row, col) = (self.cursor_row, self.cursor_col);
        if col >= self.cols {
            return;
        }
        let n = n.min(self.cols - col);
        let cols = self.cols;
        let pen = self.pen;
        let line = &mut self.grid_mut()[row];
        line.copy_within(col + n..cols, col);
        let len = line.len();
        for cell in line.iter_mut().skip(len - n) {
            *cell = VtCell::blank(pen);
        }
        if col < cols && line[col].wide == CellWidth::Tail {
            line[col] = VtCell::blank(pen);
            if col > 0 {
                line[col - 1] = VtCell::blank(pen);
            }
        }
    }

    fn erase_chars(&mut self, n: usize) {
        self.wrap_pending = false;
        let (row, col) = (self.cursor_row, self.cursor_col);
        for c in col..(col + n).min(self.cols) {
            self.erase_cell(row, c);
        }
    }

    /// Insert `n` blank lines at the cursor row (inside the region).
    fn insert_lines(&mut self, n: usize) {
        self.wrap_pending = false;
        let row = self.cursor_row;
        if row < self.region_top || row > self.region_bottom {
            return;
        }
        let n = n.min(self.region_bottom - row + 1);
        let pen = self.pen;
        let cols = self.cols;
        let bottom = self.region_bottom;
        for _ in 0..n {
            self.grid_mut().remove(bottom);
            self.grid_mut().insert(row, vec![VtCell::blank(pen); cols]);
        }
    }

    /// Delete `n` lines at the cursor row (inside the region).
    fn delete_lines(&mut self, n: usize) {
        self.wrap_pending = false;
        let row = self.cursor_row;
        if row < self.region_top || row > self.region_bottom {
            return;
        }
        let n = n.min(self.region_bottom - row + 1);
        let pen = self.pen;
        let cols = self.cols;
        let bottom = self.region_bottom;
        for _ in 0..n {
            self.grid_mut().remove(row);
            self.grid_mut()
                .insert(bottom, vec![VtCell::blank(pen); cols]);
        }
    }

    /// Set the scroll region from 1-based `top..=bottom` (bare `r`
    /// resets to full; invalid ranges are ignored).
    fn set_region(&mut self, top_1: u16, bottom_1: u16) {
        let top_1 = top_1.max(1);
        let bottom_1 = if bottom_1 == 0 {
            self.rows as u16
        } else {
            bottom_1
        };
        if top_1 == 1 && bottom_1 == 1 {
            // Bare `CSI r` (both defaults): full screen.
            self.region_top = 0;
            self.region_bottom = self.rows - 1;
            self.set_cursor_absolute(1, 1);
            return;
        }
        let top = top_1.saturating_sub(1) as usize;
        let bottom = bottom_1.saturating_sub(1) as usize;
        if top < bottom && bottom < self.rows {
            self.region_top = top;
            self.region_bottom = bottom;
            self.set_cursor_absolute(1, 1);
        }
    }

    fn save_cursor(&mut self) {
        self.saved = Some(SavedCursor {
            row: self.cursor_row,
            col: self.cursor_col,
            pen: self.pen,
            g0: self.g0,
            g1: self.g1,
            gl: self.gl,
        });
    }

    fn restore_cursor(&mut self) {
        if let Some(saved) = self.saved {
            self.cursor_row = saved.row.min(self.rows - 1);
            self.cursor_col = saved.col.min(self.cols - 1);
            self.pen = saved.pen;
            self.g0 = saved.g0;
            self.g1 = saved.g1;
            self.gl = saved.gl;
            self.wrap_pending = false;
        }
    }

    /// Enter the alternate screen: fresh grid, home, full region
    /// (1047/1049 both clear here; 1049 additionally saves the
    /// cursor, restored on exit).
    fn enter_alt(&mut self, save: bool) {
        if save {
            self.save_cursor();
        }
        self.alt = blank_grid(self.cols, self.rows);
        self.alt_active = true;
        self.region_top = 0;
        self.region_bottom = self.rows - 1;
        self.cursor_row = 0;
        self.cursor_col = 0;
        self.wrap_pending = false;
    }

    /// Leave the alternate screen (1049 restores the saved cursor).
    fn exit_alt(&mut self, restore: bool) {
        if !self.alt_active {
            return;
        }
        self.alt_active = false;
        self.region_top = 0;
        self.region_bottom = self.rows - 1;
        if restore {
            self.restore_cursor();
        } else {
            self.cursor_row = self.cursor_row.min(self.rows - 1);
            self.cursor_col = self.cursor_col.min(self.cols - 1);
        }
        self.wrap_pending = false;
    }

    fn tab_clear(&mut self, mode: u16) {
        match mode {
            3 => {
                for tab in self.tabs.iter_mut() {
                    *tab = false;
                }
            }
            _ => {
                if self.cursor_col < self.cols {
                    self.tabs[self.cursor_col] = false;
                }
            }
        }
    }

    /// Tracked DEC modes (behavior implemented, snapshot-restored).
    fn trackable_mode(mode: u16) -> bool {
        matches!(mode, 6 | 7 | 25 | 1000 | 1002 | 1003 | 1004 | 1006 | 2004)
    }

    fn track_mode(&mut self, mode: u16) {
        if Self::trackable_mode(mode) && !self.dec_modes.contains(&mode) {
            self.dec_modes.push(mode);
            self.dec_modes.sort_unstable();
        }
    }

    fn untrack_mode(&mut self, mode: u16) {
        if let Some(index) = self.dec_modes.iter().position(|known| *known == mode) {
            self.dec_modes.remove(index);
        }
    }

    fn set_modes(&mut self, params: &[u16], private: bool) {
        // `CSI h` with no parameters is a no-op (nothing to set).
        for &mode in params {
            if private {
                match mode {
                    6 => {
                        self.origin = true;
                        self.track_mode(mode);
                        self.set_cursor_absolute(1, 1);
                    }
                    7 => {
                        self.awm = true;
                        self.track_mode(mode);
                    }
                    25 => {
                        self.cursor_visible = true;
                        self.track_mode(mode);
                    }
                    47 | 1047 => self.enter_alt(false),
                    1048 => self.save_cursor(),
                    1049 => self.enter_alt(true),
                    1000 | 1002 | 1003 | 1004 | 1006 | 2004 => self.track_mode(mode),
                    _ => {}
                }
            } else if mode == 4 {
                self.irm = true;
            }
        }
    }

    fn clear_modes(&mut self, params: &[u16], private: bool) {
        for &mode in params {
            if private {
                match mode {
                    6 => {
                        self.origin = false;
                        self.untrack_mode(mode);
                        self.set_cursor_absolute(1, 1);
                    }
                    7 => {
                        self.awm = false;
                        self.untrack_mode(mode);
                    }
                    25 => {
                        self.cursor_visible = false;
                        self.untrack_mode(mode);
                    }
                    47 | 1047 => self.exit_alt(false),
                    1048 => self.restore_cursor(),
                    1049 => self.exit_alt(true),
                    1000 | 1002 | 1003 | 1004 | 1006 | 2004 => self.untrack_mode(mode),
                    _ => {}
                }
            } else if mode == 4 {
                self.irm = false;
            }
        }
    }

    /// Select Graphic Rendition: bare `m` resets; extended colors
    /// (`38;5;n`, `38;2;r;g;b`, `48;...`) consume their followers.
    fn sgr(&mut self, params: &[u16]) {
        if params.is_empty() {
            self.pen = CellAttrs::default();
            return;
        }
        let mut index = 0;
        while index < params.len() {
            let param = params[index];
            index += 1;
            match param {
                0 => self.pen = CellAttrs::default(),
                1 => self.pen.flags |= ATTR_BOLD,
                2 => self.pen.flags |= ATTR_FAINT,
                3 => self.pen.flags |= ATTR_ITALIC,
                4 => self.pen.flags |= ATTR_UNDERLINE,
                5 | 6 => self.pen.flags |= ATTR_BLINK,
                7 => self.pen.flags |= ATTR_REVERSE,
                8 => self.pen.flags |= ATTR_CONCEAL,
                9 => self.pen.flags |= ATTR_STRIKE,
                21 | 22 => self.pen.flags &= !(ATTR_BOLD | ATTR_FAINT),
                23 => self.pen.flags &= !ATTR_ITALIC,
                24 => self.pen.flags &= !ATTR_UNDERLINE,
                25 => self.pen.flags &= !ATTR_BLINK,
                27 => self.pen.flags &= !ATTR_REVERSE,
                28 => self.pen.flags &= !ATTR_CONCEAL,
                29 => self.pen.flags &= !ATTR_STRIKE,
                30..=37 => self.pen.fg = VtColor::Ansi((param - 30) as u8),
                38 => {
                    index = self.sgr_extended(params, index, true);
                }
                39 => self.pen.fg = VtColor::Default,
                40..=47 => self.pen.bg = VtColor::Ansi((param - 40) as u8),
                48 => {
                    index = self.sgr_extended(params, index, false);
                }
                49 => self.pen.bg = VtColor::Default,
                90..=97 => self.pen.fg = VtColor::Ansi((param - 90 + 8) as u8),
                100..=107 => self.pen.bg = VtColor::Ansi((param - 100 + 8) as u8),
                _ => {}
            }
        }
    }

    /// Consume an SGR extended-color run (`5;n` / `2;r;g;b`) at
    /// `index`, painting fg (`is_fg`) or bg. Returns the next
    /// unconsumed index (malformed runs consume one slot and paint
    /// nothing, so parsing never desyncs).
    fn sgr_extended(&mut self, params: &[u16], index: usize, is_fg: bool) -> usize {
        let paint = |vt: &mut HeadlessVt, color: VtColor| {
            if is_fg {
                vt.pen.fg = color;
            } else {
                vt.pen.bg = color;
            }
        };
        match params.get(index).copied() {
            Some(5) => match params.get(index + 1).copied() {
                Some(n) => {
                    paint(self, VtColor::Palette(n.min(255) as u8));
                    index + 2
                }
                None => index + 1,
            },
            Some(2) => {
                let rgb = [
                    params.get(index + 1).copied().unwrap_or(0),
                    params.get(index + 2).copied().unwrap_or(0),
                    params.get(index + 3).copied().unwrap_or(0),
                ];
                // Missing components read 0 (partial runs still
                // paint); present ones clamp to a byte.
                paint(
                    self,
                    VtColor::Rgb(
                        rgb[0].min(255) as u8,
                        rgb[1].min(255) as u8,
                        rgb[2].min(255) as u8,
                    ),
                );
                index + 4
            }
            _ => index + 1,
        }
    }

    fn osc_byte(&mut self, byte: u8) {
        match byte {
            0x07 => {
                self.parse = ParseState::Ground;
                self.open_string = None;
                let osc = std::mem::take(&mut self.osc);
                self.osc_dispatch(&osc);
            }
            0x1B => {
                // `ESC \` terminates; anything else aborts the string
                // and re-dispatches as a fresh escape.
                self.parse = ParseState::Esc;
                self.str_term_armed = true;
            }
            0x18 | 0x1A => {
                self.parse = ParseState::Ground;
                self.open_string = None;
                self.osc.clear();
            }
            _ => {
                if self.osc.len() >= OSC_DCS_MAX {
                    self.parse = ParseState::Ground;
                    self.open_string = None;
                    self.osc.clear();
                } else {
                    self.osc.push(byte);
                }
            }
        }
    }

    fn dcs_byte(&mut self, byte: u8) {
        match byte {
            0x1B => {
                self.parse = ParseState::Esc;
                self.str_term_armed = true;
            }
            0x18 | 0x1A => {
                self.parse = ParseState::Ground;
                self.open_string = None;
                self.dcs_len = 0;
            }
            _ => {
                self.dcs_len += 1;
                if self.dcs_len > OSC_DCS_MAX {
                    self.parse = ParseState::Ground;
                    self.open_string = None;
                    self.dcs_len = 0;
                }
            }
        }
    }

    /// Dispatch a complete OSC payload: `0`/`1`/`2` set the title,
    /// `52` sets the clipboard under policy, everything else drops.
    fn osc_dispatch(&mut self, osc: &[u8]) {
        let Some(semi) = osc.iter().position(|byte| *byte == b';') else {
            return;
        };
        let (command, body) = (&osc[..semi], &osc[semi + 1..]);
        match command {
            b"0" | b"1" | b"2" => {
                if self.policy.allow_title {
                    self.title = VtPolicy::sanitize_title(&String::from_utf8_lossy(body));
                }
            }
            b"52" => {
                if !self.policy.allow_osc52 || body.len() > VT_CLIPBOARD_MAX {
                    return;
                }
                // `52;<selection>;<base64>` — keep the payload after
                // the second semicolon (or the whole body when the
                // selection slot is absent).
                let payload = match body.iter().position(|byte| *byte == b';') {
                    Some(second) => &body[second + 1..],
                    None => body,
                };
                match std::str::from_utf8(payload) {
                    Ok(text) => self.clipboard = Some(text.to_string()),
                    Err(_) => self.clipboard = None,
                }
            }
            _ => {}
        }
    }

    /// Queue a cursor-position report for the current cursor.
    fn push_cursor_report(&mut self) {
        self.replies.push_back(VtQueryReply::CursorPosition {
            row: (self.cursor_row + 1).min(u16::MAX as usize) as u16,
            col: (self.cursor_col + 1).min(u16::MAX as usize) as u16,
        });
    }

    /// Current scroll region, 0-based inclusive.
    pub fn region(&self) -> (usize, usize) {
        (self.region_top, self.region_bottom)
    }

    /// Capture the visible state as a snapshot (generation/sequence
    /// cursors stay 0 here; [`VtStream`] stamps them). Settles a
    /// pending wrap first: the wrap is inevitable (any further byte
    /// commits it), and only a settled cursor replays identically —
    /// an unsettled snapshot would offset every subsequent byte by
    /// a row on the client.
    pub fn snapshot(&mut self) -> VtSnapshot {
        self.commit_wrap();
        VtSnapshot {
            cols: self.cols as u16,
            rows: self.rows as u16,
            lines: self.grid().clone(),
            cursor_row: self.cursor_row as u16,
            cursor_col: self.cursor_col as u16,
            cursor_visible: self.cursor_visible,
            alt_active: self.alt_active,
            title: self.title.clone(),
            active_modes: self.dec_modes.clone(),
            insert_mode: self.irm,
            region_top: self.region_top as u16,
            region_bottom: self.region_bottom as u16,
            pen: self.pen,
            g0: VtCharset::from(self.g0),
            g1: VtCharset::from(self.g1),
            gl: self.gl,
            gen: 0,
            seq: 0,
        }
    }
}

/// Blank grid of default cells.
fn blank_grid(cols: usize, rows: usize) -> Vec<Vec<VtCell>> {
    vec![vec![VtCell::default(); cols]; rows]
}

// ---------------------------------------------------------------------------
// Query replies, snapshots, replay
// ---------------------------------------------------------------------------

/// Synthetic answers to terminal queries, so TUIs awaiting DA/DSR
/// never deadlock in headless operation (the VT queues these
/// immediately; [`QUERY_FALLBACK`] bounds any outer fallback path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VtQueryReply {
    /// Primary Device Attributes (VT220-class).
    DeviceAttributes,
    /// DSR 5: device status OK.
    DeviceStatusOk,
    /// DSR 6 / CPR: cursor position, 1-based.
    CursorPosition {
        /// 1-based row.
        row: u16,
        /// 1-based column.
        col: u16,
    },
}

impl VtQueryReply {
    /// Encode the reply as terminal output bytes.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            VtQueryReply::DeviceAttributes => b"\x1b[?62;c".to_vec(),
            VtQueryReply::DeviceStatusOk => b"\x1b[0n".to_vec(),
            VtQueryReply::CursorPosition { row, col } => format!("\x1b[{row};{col}R").into_bytes(),
        }
    }
}

/// Atomic screen state for late joiners: full redraw content plus
/// the cursor, modes, and title a client needs to converge.
///
/// The serde encoding is a compact run-length wire form, not
/// per-cell JSON: typical screens encode to a few kilobytes and fit
/// one mux frame, where per-cell JSON would overflow it at common
/// sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtSnapshot {
    /// Grid width.
    pub cols: u16,
    /// Grid height.
    pub rows: u16,
    /// Visible grid rows (active screen).
    pub lines: Vec<Vec<VtCell>>,
    /// Cursor row, 0-based.
    pub cursor_row: u16,
    /// Cursor column, 0-based.
    pub cursor_col: u16,
    /// Cursor visibility.
    pub cursor_visible: bool,
    /// Whether the alternate screen was active.
    pub alt_active: bool,
    /// Sanitized window title.
    pub title: String,
    /// Active DEC modes to restore, sorted.
    pub active_modes: Vec<u16>,
    /// Insert mode to restore.
    pub insert_mode: bool,
    /// Scroll region top, 0-based inclusive.
    pub region_top: u16,
    /// Scroll region bottom, 0-based inclusive.
    pub region_bottom: u16,
    /// Live SGR pen (subsequent bytes print under it).
    pub pen: CellAttrs,
    /// G0 charset slot.
    pub g0: VtCharset,
    /// G1 charset slot.
    pub g1: VtCharset,
    /// Active GL slot (0 or 1).
    pub gl: u8,
    /// Ring generation at capture (client bookkeeping).
    pub gen: u64,
    /// Next sequence the client should expect (bookkeeping).
    pub seq: u64,
}

impl VtSnapshot {
    /// Render the snapshot as a self-contained byte program: an
    /// explicit mode reset (`1049l`, `2004l`, `1000..1006l`, `SGR0`),
    /// alternate-screen entry when active, the full redraw under a
    /// full scroll region, scroll-region restore, active-mode
    /// restore, origin-aware cursor placement and visibility, the
    /// sanitized title, and the live pen/charset restore. Feeding
    /// the program to any fresh emulator converges it to this
    /// state.
    pub fn render(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        // 1. Mode reset: leave alt/paste/mouse behind, clear attrs.
        out.extend_from_slice(b"\x1b[?1049l");
        out.extend_from_slice(b"\x1b[?2004l");
        for mode in [1000, 1002, 1003, 1004, 1006] {
            out.extend_from_slice(format!("\x1b[?{mode}l").as_bytes());
        }
        out.extend_from_slice(b"\x1b[0m");
        // 2. Alternate screen before the redraw (entering clears, so
        // the redraw must follow, not precede).
        if self.alt_active {
            out.extend_from_slice(b"\x1b[?1049h");
        }
        // 3. Full region for the redraw itself: drawing uses
        // `\r\n` flow, which must never scroll a partial region.
        out.extend_from_slice(b"\x1b[r");
        // 4. Full redraw from a cleared home. The draw runs under
        // plain ASCII (stale client charsets would garble it); the
        // snapshot's own charset restores at the end.
        out.extend_from_slice(b"\x1b[H\x1b[2J\x1b(B\x1b)B\x0f");
        let mut pen = CellAttrs::default();
        for (index, line) in self.lines.iter().enumerate() {
            if index > 0 {
                out.extend_from_slice(b"\r\n");
            }
            // Trim trailing blank cells (default pen, plain space).
            let mut end = line.len();
            while end > 0 {
                let cell = &line[end - 1];
                if cell.ch == ' '
                    && cell.n_marks == 0
                    && cell.wide == CellWidth::Narrow
                    && cell.attrs == CellAttrs::default()
                {
                    end -= 1;
                } else {
                    break;
                }
            }
            for cell in line.iter().take(end) {
                if cell.wide == CellWidth::Tail {
                    continue;
                }
                if cell.attrs != pen {
                    sgr_for(cell.attrs, &mut out);
                    pen = cell.attrs;
                }
                let mut text = String::new();
                cell.text_into(&mut text);
                out.extend_from_slice(text.as_bytes());
            }
        }
        if pen != CellAttrs::default() {
            out.extend_from_slice(b"\x1b[0m");
        }
        // 5. Scroll region restore (partial regions only; full was
        // already set in step 3). Setting the region homes the
        // cursor, so this precedes cursor placement.
        if !(self.region_top == 0 && self.region_bottom + 1 == self.rows) {
            out.extend_from_slice(
                format!("\x1b[{};{}r", self.region_top + 1, self.region_bottom + 1).as_bytes(),
            );
        }
        // 6. Active modes. Origin (6) and visibility (25) are placed
        // explicitly around the cursor instead: `?6h` homes the
        // cursor (so it must precede placement, with origin-relative
        // coordinates), and `?25h` would contradict an explicit
        // hide. Alt-screen membership was handled in step 2.
        let origin = self.active_modes.contains(&6);
        for mode in &self.active_modes {
            if matches!(*mode, 6 | 25 | 47 | 1047 | 1048 | 1049) {
                continue;
            }
            out.extend_from_slice(format!("\x1b[?{mode}h").as_bytes());
        }
        if self.insert_mode {
            out.extend_from_slice(b"\x1b[4h");
        }
        if origin {
            out.extend_from_slice(b"\x1b[?6h");
        }
        // 7. Cursor placement (origin-relative when origin is on)
        // and visibility.
        let place_row = if origin {
            self.cursor_row.saturating_sub(self.region_top) + 1
        } else {
            self.cursor_row + 1
        };
        out.extend_from_slice(format!("\x1b[{place_row};{}H", self.cursor_col + 1).as_bytes());
        out.extend_from_slice(if self.cursor_visible {
            b"\x1b[?25h"
        } else {
            b"\x1b[?25l"
        });
        // 8. Title (it never moves the cursor).
        if !self.title.is_empty() {
            out.extend_from_slice(b"\x1b]2;");
            out.extend_from_slice(self.title.as_bytes());
            out.extend_from_slice(b"\x07");
        }
        // 9. Live pen and charset restore (subsequent Delta bytes
        // print under them, exactly as on the source).
        if pen != self.pen {
            out.extend_from_slice(b"\x1b[0m");
            if self.pen != CellAttrs::default() {
                let mut restore = Vec::new();
                sgr_for(self.pen, &mut restore);
                out.extend_from_slice(&restore);
            }
        }
        match self.g0 {
            VtCharset::Ascii => {}
            VtCharset::DecGraphics => out.extend_from_slice(b"\x1b(0"),
        }
        match self.g1 {
            VtCharset::Ascii => {}
            VtCharset::DecGraphics => out.extend_from_slice(b"\x1b)0"),
        }
        if self.gl == 1 {
            out.push(0x0E);
        }
        out
    }
}

/// Reversible color code: `-1` default, `0..=15` ANSI,
/// `16..=271` palette, `272..` RGB.
fn color_code(color: VtColor) -> i32 {
    match color {
        VtColor::Default => -1,
        VtColor::Ansi(n) => n as i32,
        VtColor::Palette(n) => 16 + n as i32,
        VtColor::Rgb(r, g, b) => 272 + ((r as i32) << 16 | (g as i32) << 8 | b as i32),
    }
}

/// Decode a [`color_code`] (fail-closed on unknown codes).
fn decode_color(code: i32) -> Result<VtColor, String> {
    match code {
        -1 => Ok(VtColor::Default),
        0..=15 => Ok(VtColor::Ansi(code as u8)),
        16..=271 => Ok(VtColor::Palette((code - 16) as u8)),
        272..=16_777_487 => {
            let rgb = (code - 272) as u32;
            Ok(VtColor::Rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8))
        }
        _ => Err(format!("snapshot color code {code} out of range")),
    }
}

/// One pen-table entry: `(fg, bg, flags)` color codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct PenWire(i32, i32, u16);

/// One same-pen run: pen-table index, concatenated non-tail cell
/// texts, and per-cell roles (`n` narrow, `h` wide head, `t` tail).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RunWire {
    p: u32,
    t: String,
    w: String,
}

/// Compact snapshot encoding: pen table plus run-length lines
/// (trailing blank cells trimmed per line, trailing blank lines
/// omitted). Text segmentation is exact: each `n`/`h` cell takes
/// one base char plus its width-0 followers as marks; `t` cells
/// take no text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SnapshotWire {
    cols: u16,
    rows: u16,
    cur: (u16, u16),
    vis: bool,
    alt: bool,
    title: String,
    modes: Vec<u16>,
    irm: bool,
    region: (u16, u16),
    pen: PenWire,
    cs: (u8, u8, u8),
    gen: u64,
    seq: u64,
    pens: Vec<PenWire>,
    lines: Vec<Vec<RunWire>>,
}

impl From<&VtSnapshot> for SnapshotWire {
    fn from(snapshot: &VtSnapshot) -> Self {
        let mut pens: Vec<CellAttrs> = Vec::new();
        let pen_index = |attrs: CellAttrs, pens: &mut Vec<CellAttrs>| -> u32 {
            if let Some(index) = pens.iter().position(|known| *known == attrs) {
                return index as u32;
            }
            pens.push(attrs);
            (pens.len() - 1) as u32
        };
        let mut lines: Vec<Vec<RunWire>> = Vec::new();
        for line in &snapshot.lines {
            let mut end = line.len();
            while end > 0 {
                let cell = &line[end - 1];
                if cell.ch == ' '
                    && cell.n_marks == 0
                    && cell.wide == CellWidth::Narrow
                    && cell.attrs == CellAttrs::default()
                {
                    end -= 1;
                } else {
                    break;
                }
            }
            let mut runs: Vec<RunWire> = Vec::new();
            let mut index = 0;
            while index < end {
                let attrs = line[index].attrs;
                let p = pen_index(attrs, &mut pens);
                let mut t = String::new();
                let mut w = String::new();
                while index < end && line[index].attrs == attrs {
                    let cell = &line[index];
                    match cell.wide {
                        CellWidth::Narrow => w.push('n'),
                        CellWidth::WideHead => w.push('h'),
                        CellWidth::Tail => w.push('t'),
                    }
                    cell.text_into(&mut t);
                    index += 1;
                }
                runs.push(RunWire { p, t, w });
            }
            lines.push(runs);
        }
        while lines.last().is_some_and(Vec::is_empty) {
            lines.pop();
        }
        let wire_pen =
            |attrs: CellAttrs| PenWire(color_code(attrs.fg), color_code(attrs.bg), attrs.flags);
        SnapshotWire {
            cols: snapshot.cols,
            rows: snapshot.rows,
            cur: (snapshot.cursor_row, snapshot.cursor_col),
            vis: snapshot.cursor_visible,
            alt: snapshot.alt_active,
            title: snapshot.title.clone(),
            modes: snapshot.active_modes.clone(),
            irm: snapshot.insert_mode,
            region: (snapshot.region_top, snapshot.region_bottom),
            pen: wire_pen(snapshot.pen),
            cs: (snapshot.g0 as u8, snapshot.g1 as u8, snapshot.gl),
            gen: snapshot.gen,
            seq: snapshot.seq,
            pens: pens.iter().map(|attrs| wire_pen(*attrs)).collect(),
            lines,
        }
    }
}

impl TryFrom<SnapshotWire> for VtSnapshot {
    type Error = String;

    fn try_from(wire: SnapshotWire) -> Result<Self, Self::Error> {
        let cols = wire.cols.clamp(VT_MIN_DIM, VT_MAX_DIM) as usize;
        let rows = wire.rows.clamp(VT_MIN_DIM, VT_MAX_DIM) as usize;
        if wire.cols as usize != cols || wire.rows as usize != rows {
            return Err(format!(
                "snapshot dims {}x{} out of range",
                wire.cols, wire.rows
            ));
        }
        let mut pens = Vec::with_capacity(wire.pens.len());
        for pen in &wire.pens {
            pens.push(CellAttrs {
                fg: decode_color(pen.0)?,
                bg: decode_color(pen.1)?,
                flags: pen.2,
            });
        }
        let mut lines: Vec<Vec<VtCell>> = Vec::with_capacity(rows);
        for runs in wire.lines.iter().take(rows) {
            let mut line: Vec<VtCell> = Vec::with_capacity(cols);
            for run in runs {
                let attrs = pens.get(run.p as usize).copied().ok_or_else(|| {
                    format!("snapshot pen {} beyond table of {}", run.p, pens.len())
                })?;
                let mut text = run.t.chars().peekable();
                for role in run.w.chars() {
                    if line.len() >= cols {
                        return Err("snapshot line exceeds its width".to_string());
                    }
                    match role {
                        't' => {
                            let mut cell = VtCell::blank(attrs);
                            cell.wide = CellWidth::Tail;
                            line.push(cell);
                        }
                        'n' | 'h' => {
                            let base = text.next().ok_or_else(|| {
                                "snapshot run text shorter than its widths".to_string()
                            })?;
                            if char_display_width(base) == 0 {
                                return Err("snapshot run base must be width-positive".to_string());
                            }
                            let mut cell = VtCell::blank(attrs);
                            cell.ch = base;
                            cell.wide = if role == 'h' {
                                CellWidth::WideHead
                            } else {
                                CellWidth::Narrow
                            };
                            // Width-0 followers belong to this cell
                            // as marks (mirrors the encoder walk).
                            while (cell.n_marks as usize) < CELL_MARKS {
                                match text.peek() {
                                    Some(next) if char_display_width(*next) == 0 => {
                                        let mark = *next;
                                        text.next();
                                        cell.push_mark(mark);
                                    }
                                    _ => break,
                                }
                            }
                            line.push(cell);
                        }
                        _ => return Err(format!("snapshot width role {role:?} invalid")),
                    }
                }
                if text.next().is_some() {
                    return Err("snapshot run text longer than its widths".to_string());
                }
            }
            line.resize(cols, VtCell::default());
            lines.push(line);
        }
        lines.resize_with(rows, || vec![VtCell::default(); cols]);
        let region_top = wire.region.0.min(wire.rows.saturating_sub(1));
        let region_bottom = wire.region.1.min(wire.rows.saturating_sub(1));
        let (region_top, region_bottom) =
            (region_top.min(region_bottom), region_top.max(region_bottom));
        let g0 = match wire.cs.0 {
            0 => VtCharset::Ascii,
            1 => VtCharset::DecGraphics,
            _ => return Err(format!("snapshot charset {}", wire.cs.0)),
        };
        let g1 = match wire.cs.1 {
            0 => VtCharset::Ascii,
            1 => VtCharset::DecGraphics,
            _ => return Err(format!("snapshot charset {}", wire.cs.1)),
        };
        if wire.cs.2 > 1 {
            return Err(format!("snapshot GL slot {}", wire.cs.2));
        }
        Ok(VtSnapshot {
            cols: wire.cols,
            rows: wire.rows,
            lines,
            cursor_row: wire.cur.0.min(wire.rows.saturating_sub(1)),
            cursor_col: wire.cur.1.min(wire.cols.saturating_sub(1)),
            cursor_visible: wire.vis,
            alt_active: wire.alt,
            title: VtPolicy::sanitize_title(&wire.title),
            active_modes: wire.modes,
            insert_mode: wire.irm,
            region_top,
            region_bottom,
            pen: CellAttrs {
                fg: decode_color(wire.pen.0)?,
                bg: decode_color(wire.pen.1)?,
                flags: wire.pen.2,
            },
            g0,
            g1,
            gl: wire.cs.2,
            gen: wire.gen,
            seq: wire.seq,
        })
    }
}

impl Serialize for VtSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SnapshotWire::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for VtSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = SnapshotWire::deserialize(deserializer)?;
        VtSnapshot::try_from(wire).map_err(serde::de::Error::custom)
    }
}

/// Emit the SGR program selecting `attrs` from a default pen (the
/// renderer always resets before runs, so absolute selection is
/// correct and idempotent).
fn sgr_for(attrs: CellAttrs, out: &mut Vec<u8>) {
    if attrs == CellAttrs::default() {
        out.extend_from_slice(b"\x1b[0m");
        return;
    }
    let mut params: Vec<String> = Vec::new();
    if attrs.flags & ATTR_BOLD != 0 {
        params.push("1".to_string());
    }
    if attrs.flags & ATTR_FAINT != 0 {
        params.push("2".to_string());
    }
    if attrs.flags & ATTR_ITALIC != 0 {
        params.push("3".to_string());
    }
    if attrs.flags & ATTR_UNDERLINE != 0 {
        params.push("4".to_string());
    }
    if attrs.flags & ATTR_BLINK != 0 {
        params.push("5".to_string());
    }
    if attrs.flags & ATTR_REVERSE != 0 {
        params.push("7".to_string());
    }
    if attrs.flags & ATTR_CONCEAL != 0 {
        params.push("8".to_string());
    }
    if attrs.flags & ATTR_STRIKE != 0 {
        params.push("9".to_string());
    }
    push_color(&mut params, attrs.fg, true);
    push_color(&mut params, attrs.bg, false);
    out.extend_from_slice(b"\x1b[");
    out.extend_from_slice(params.join(";").as_bytes());
    out.extend_from_slice(b"m");
}

/// Append the SGR parameters selecting one side's color.
fn push_color(params: &mut Vec<String>, color: VtColor, is_fg: bool) {
    let base = if is_fg { 30 } else { 40 };
    match color {
        VtColor::Default => {}
        VtColor::Ansi(n) if n < 8 => params.push((base + n as u16).to_string()),
        VtColor::Ansi(n) => params.push((base + 60 + (n - 8) as u16).to_string()),
        VtColor::Palette(n) => {
            params.push((base + 8).to_string());
            params.push("5".to_string());
            params.push(n.to_string());
        }
        VtColor::Rgb(r, g, b) => {
            params.push((base + 8).to_string());
            params.push("2".to_string());
            params.push(r.to_string());
            params.push(g.to_string());
            params.push(b.to_string());
        }
    }
}

/// Owned catch-up payload: the records after the client's cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaReplay {
    /// Generation of the records.
    pub gen: u64,
    /// Sequence of the first record (client's `from_seq` when the
    /// delta is empty but in-window).
    pub base_seq: u64,
    /// One past the last record's sequence (client bookkeeping).
    pub end_seq: u64,
    /// Record payloads in sequence order.
    pub records: Vec<Vec<u8>>,
}

/// How a client converges: catch up with bytes, or redraw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayPlan {
    /// In-window and size-matched: append these bytes.
    Delta(DeltaReplay),
    /// Anything else (rotated generation, resized screen, evicted
    /// window): render this snapshot atomically.
    Snapshot(VtSnapshot),
}

/// One PTY stream: the replay ring plus the headless emulator fed in
/// lockstep, answering `replay_for` for (re)joining clients.
#[derive(Debug)]
pub struct VtStream {
    ring: ByteRing,
    vt: HeadlessVt,
    gen: u64,
}

impl VtStream {
    /// Fresh stream at `cols` x `rows` (generation 0).
    pub fn new(cols: u16, rows: u16) -> Self {
        VtStream {
            ring: ByteRing::new(),
            vt: HeadlessVt::new(cols, rows),
            gen: 0,
        }
    }

    /// Current generation.
    pub fn gen(&self) -> u64 {
        self.gen
    }

    /// Borrow the emulator (grid inspection, replies).
    pub fn vt(&self) -> &HeadlessVt {
        &self.vt
    }

    /// Borrow the ring (window inspection).
    pub fn ring(&self) -> &ByteRing {
        &self.ring
    }

    /// Feed PTY output bytes to both the ring and the emulator.
    pub fn ingest(&mut self, bytes: &[u8]) {
        self.ring.ingest(self.gen, bytes);
        self.vt.feed(bytes);
    }

    /// Finalize ring input resting in `Ground` (see
    /// [`ByteRing::flush`]).
    pub fn flush(&mut self) -> bool {
        self.ring.flush()
    }

    /// Resize the emulator, rotating the generation so every client
    /// redraws from a snapshot (no reflow: content keeps its
    /// top-left position).
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.vt.resize(cols, rows);
        self.gen = self.gen.wrapping_add(1);
    }

    /// Drain queued synthetic query replies.
    pub fn take_replies(&mut self) -> Vec<VtQueryReply> {
        self.vt.take_replies()
    }

    /// Current snapshot stamped with the ring cursor.
    pub fn snapshot(&mut self) -> VtSnapshot {
        let mut snapshot = self.vt.snapshot();
        snapshot.gen = self.gen;
        snapshot.seq = self
            .ring
            .latest_seq()
            .map(|seq| seq.saturating_add(1))
            .unwrap_or(0);
        snapshot
    }

    /// Converge a client at `(client_gen, from_seq)` with a `cols` x
    /// `rows` screen: a [`ReplayPlan::Delta`] when the client's
    /// window is intact and the size matches, else an atomic
    /// [`ReplayPlan::Snapshot`]. Takes `&mut` because snapshotting
    /// settles a pending wrap (see [`HeadlessVt::snapshot`]).
    pub fn replay_for(
        &mut self,
        client_gen: u64,
        from_seq: u64,
        cols: u16,
        rows: u16,
    ) -> ReplayPlan {
        if client_gen != self.gen {
            return ReplayPlan::Snapshot(self.snapshot());
        }
        if (cols, rows) != self.vt.dims() {
            return ReplayPlan::Snapshot(self.snapshot());
        }
        match self.ring.records_from(self.gen, from_seq) {
            Some(records) => {
                let base_seq = records.first().map(|record| record.seq).unwrap_or_else(|| {
                    // Empty but in-window: the client already holds
                    // everything before `from_seq`.
                    from_seq
                });
                let end_seq = records
                    .last()
                    .map(|record| record.seq.saturating_add(1))
                    .unwrap_or(base_seq);
                ReplayPlan::Delta(DeltaReplay {
                    gen: self.gen,
                    base_seq,
                    end_seq,
                    records: records.iter().map(|record| record.bytes.clone()).collect(),
                })
            }
            None => ReplayPlan::Snapshot(self.snapshot()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- display width ------------------------------------------------------

    fn assert_table_sound(ranges: &[(u32, u32)]) {
        assert!(!ranges.is_empty());
        let mut prev_hi = 0u32;
        let mut first = true;
        for &(lo, hi) in ranges {
            assert!(lo <= hi, "inverted range {lo:04X}..{hi:04X}");
            if !first {
                assert!(prev_hi < lo, "unsorted/overlapping at {lo:04X}");
            }
            first = false;
            prev_hi = hi;
        }
    }

    #[test]
    fn width_tables_are_sorted_and_disjoint() {
        // `in_ranges` binary-searches: soundness is load-bearing.
        assert_table_sound(COMBINING_RANGES);
        assert_table_sound(WIDE_RANGES);
    }

    #[test]
    fn width_spot_checks() {
        assert_eq!(char_display_width('a'), 1);
        assert_eq!(char_display_width('é'), 1);
        assert_eq!(char_display_width('·'), 1);
        assert_eq!(char_display_width('中'), 2);
        assert_eq!(char_display_width('한'), 2);
        assert_eq!(char_display_width('Ａ'), 2);
        assert_eq!(char_display_width('😀'), 2);
        assert_eq!(char_display_width('◆'), 1);
        assert_eq!(char_display_width('\u{0301}'), 0);
        assert_eq!(char_display_width('\u{200D}'), 1);
        assert_eq!(char_display_width('\n'), 0);
        assert_eq!(char_display_width('\x1b'), 0);
        assert_eq!(char_display_width('\x7f'), 0);
        assert_eq!(char_display_width('\u{9F}'), 0);
    }

    // -- boundary lexer -----------------------------------------------------

    fn feed_all(lexer: &mut BoundaryLexer, bytes: &[u8]) -> Vec<LexerState> {
        let mut states = Vec::with_capacity(bytes.len());
        for &byte in bytes {
            lexer.feed(byte);
            states.push(lexer.state());
        }
        states
    }

    #[test]
    fn lexer_ground_text_and_csi() {
        let mut lexer = BoundaryLexer::new();
        assert!(lexer.is_ground());
        for &byte in b"hello" {
            lexer.feed(byte);
            assert!(lexer.is_ground());
        }
        lexer.feed(0x1B);
        assert_eq!(lexer.state(), LexerState::Esc);
        lexer.feed(b'[');
        assert_eq!(lexer.state(), LexerState::Csi);
        for &byte in b"1;2" {
            lexer.feed(byte);
            assert_eq!(lexer.state(), LexerState::Csi);
        }
        lexer.feed(b'H');
        assert!(lexer.is_ground());
    }

    #[test]
    fn lexer_one_byte_splits_match_bulk() {
        let stream: Vec<u8> = [
            b"hi ".as_slice(),
            b"\x1b[1;31m",
            "中".as_bytes(),
            b"\x1b]0;title\x07",
            b"\x1bPq0;0\x1b\\",
            b"tail",
        ]
        .concat();
        let mut bulk = BoundaryLexer::new();
        bulk.feed_slice(&stream);
        let mut split = BoundaryLexer::new();
        let states = feed_all(&mut split, &stream);
        assert_eq!(bulk.state(), LexerState::Ground);
        assert_eq!(split.state(), LexerState::Ground);
        // Every prefix fed byte-by-byte agrees with a fresh bulk
        // lexer over the same prefix (split-insensitivity).
        for end in 0..stream.len() {
            let mut prefix = BoundaryLexer::new();
            prefix.feed_slice(&stream[..=end]);
            assert_eq!(prefix.state(), states[end], "prefix end {end}");
        }
    }

    #[test]
    fn lexer_osc_terminations() {
        for terminator in [b"\x07".as_slice(), b"\x1b\\".as_slice()] {
            let mut lexer = BoundaryLexer::new();
            lexer.feed_slice(b"\x1b]");
            assert!(matches!(lexer.state(), LexerState::Osc { len: 0 }));
            lexer.feed_slice(b"0;title");
            assert!(matches!(lexer.state(), LexerState::Osc { .. }));
            lexer.feed_slice(terminator);
            assert!(lexer.is_ground(), "terminator {terminator:?}");
        }
        // CAN aborts mid-string.
        let mut lexer = BoundaryLexer::new();
        lexer.feed_slice(b"\x1b]52;c;QUJD\x18after");
        assert!(lexer.is_ground());
        // ESC inside a string aborts when no ST follows.
        let mut lexer = BoundaryLexer::new();
        lexer.feed_slice(b"\x1b]0;ab\x1b[31m");
        assert!(lexer.is_ground());
    }

    #[test]
    fn lexer_dcs_terminates_on_st() {
        let mut lexer = BoundaryLexer::new();
        lexer.feed_slice(b"\x1bPq0;0");
        assert!(matches!(lexer.state(), LexerState::Dcs { .. }));
        lexer.feed_slice(b"\x1b\\");
        assert!(lexer.is_ground());
    }

    #[test]
    fn lexer_osc_clamp_aborts_runaway() {
        let mut lexer = BoundaryLexer::new();
        lexer.feed_slice(b"\x1b]");
        lexer.feed_slice(&vec![b'x'; OSC_DCS_MAX + 1]);
        assert!(lexer.is_ground());
        // Exactly at the cap still holds.
        let mut lexer = BoundaryLexer::new();
        lexer.feed_slice(b"\x1b]");
        lexer.feed_slice(&vec![b'x'; OSC_DCS_MAX]);
        assert!(!lexer.is_ground());
    }

    #[test]
    fn lexer_string_depth_aborts_nesting() {
        let mut lexer = BoundaryLexer::new();
        for _ in 0..MAX_STRING_DEPTH {
            lexer.feed_slice(b"\x1b]");
        }
        assert!(!lexer.is_ground());
        lexer.feed_slice(b"\x1b]");
        assert!(lexer.is_ground());
    }

    #[test]
    fn lexer_csi_runaway_aborts() {
        let mut lexer = BoundaryLexer::new();
        lexer.feed_slice(b"\x1b[");
        lexer.feed_slice(&vec![b'1'; CSI_ABORT_LEN + 1]);
        assert!(lexer.is_ground());
        // A final byte after the abort parses fresh.
        lexer.feed_slice(b"\x1b[2H");
        assert!(lexer.is_ground());
    }

    #[test]
    fn lexer_utf8_codepoints() {
        let mut lexer = BoundaryLexer::new();
        // 中 = E4 B8 AD.
        lexer.feed(0xE4);
        assert_eq!(lexer.state(), LexerState::Utf8Cont);
        lexer.feed(0xB8);
        assert_eq!(lexer.state(), LexerState::Utf8Cont);
        lexer.feed(0xAD);
        assert!(lexer.is_ground());
        // Invalid continuation resyncs (and an ESC there escapes).
        lexer.feed(0xE4);
        lexer.feed(0x1B);
        assert_eq!(lexer.state(), LexerState::Esc);
        // Overlong/invalid leads never leave Ground.
        for byte in [0x80, 0xC1, 0xF5, 0xFF] {
            let mut lexer = BoundaryLexer::new();
            lexer.feed(byte);
            assert!(lexer.is_ground(), "lead {byte:02X}");
        }
    }

    #[test]
    fn lexer_esc_esc_nests() {
        let mut lexer = BoundaryLexer::new();
        lexer.feed_slice(b"\x1b\x1b[H");
        assert!(lexer.is_ground());
    }

    // -- replay ring --------------------------------------------------------

    #[test]
    fn ring_cuts_records_at_ground_past_target() {
        let mut ring = ByteRing::new();
        assert_eq!(ring.current_gen(), None);
        ring.ingest(0, &vec![b'x'; 3000]);
        assert_eq!(ring.current_gen(), Some(0));
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.latest_seq(), Some(1));
        assert_eq!(ring.oldest_seq(), Some(0));
        assert_eq!(ring.pending_len(), 3000 - 2048);
        assert!(ring.flush());
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.latest_seq(), Some(2));
        assert!(!ring.is_empty());
    }

    #[test]
    fn ring_never_splits_mid_escape() {
        let mut ring = ByteRing::new();
        ring.ingest(0, &vec![b'x'; 2000]);
        assert_eq!(ring.len(), 1);
        // A partial CSI holds the tail: nothing finalizes, flush
        // reports held bytes.
        ring.ingest(0, b"\x1b[1;");
        assert_eq!(ring.len(), 1);
        assert!(!ring.flush());
        assert!(ring.pending_len() > 0);
        // Completing the sequence releases the whole tail intact.
        ring.ingest(0, b"H");
        assert!(ring.flush());
        assert_eq!(ring.len(), 2);
        let tail = ring.records_from(0, 1).unwrap();
        assert_eq!(tail.len(), 1);
        assert!(tail[0].bytes.ends_with(b"\x1b[1;H"));
    }

    #[test]
    fn ring_never_splits_mid_codepoint() {
        let mut ring = ByteRing::new();
        let mut data = vec![b'x'; 1023];
        data.push(0xE4);
        ring.ingest(0, &data);
        // 1024 pending but mid-codepoint: no record.
        assert_eq!(ring.len(), 0);
        assert!(!ring.flush());
        ring.ingest(0, &[0xB8, 0xAD]);
        assert_eq!(ring.len(), 1);
        let records = ring.records_from(0, u64::MAX).unwrap();
        assert!(records.is_empty());
        // A fresh cursor (from 0) receives record 0 — no off-by-one.
        let records = ring.records_from(0, 0).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].seq, 0);
        assert!(ring.records_from(0, 1).unwrap().is_empty());
        assert_eq!(ring.latest_seq(), Some(0));
    }

    #[test]
    fn ring_flush_reports_rest() {
        let mut ring = ByteRing::new();
        assert!(ring.flush());
        ring.ingest(7, b"abc");
        assert!(ring.flush());
        assert_eq!(ring.current_gen(), Some(7));
    }

    #[test]
    fn ring_generation_rotation_clears_and_restarts() {
        let mut ring = ByteRing::new();
        ring.ingest(0, &vec![b'x'; 1500]);
        assert!(ring.flush());
        assert_eq!(ring.len(), 2);
        ring.ingest(1, b"abc");
        assert!(ring.flush());
        assert_eq!(ring.current_gen(), Some(1));
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.oldest_seq(), Some(0));
        assert!(ring.records_from(0, 0).is_none());
        let records = ring.records_from(1, 0).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].seq, 0);
    }

    #[test]
    fn ring_rotation_carries_mid_sequence_fragment() {
        let mut ring = ByteRing::new();
        ring.ingest(0, b"0123456789\x1b]0;");
        assert_eq!(ring.len(), 0);
        assert!(!ring.flush());
        // Rotation drops rested records but carries the open string
        // (lexer position intact) under the new generation.
        ring.ingest(1, b"title\x07rest");
        assert!(ring.flush());
        assert_eq!(ring.len(), 1);
        let records = ring.records_from(1, u64::MAX).unwrap();
        assert!(records.is_empty());
        assert_eq!(ring.bytes_used(), b"0123456789\x1b]0;title\x07rest".len());
    }

    #[test]
    fn ring_byte_cap_evicts_oldest_first() {
        let mut ring = ByteRing::new();
        for _ in 0..600 {
            ring.ingest(0, &vec![b'x'; 1024]);
        }
        assert!(ring.flush());
        assert_eq!(ring.len(), 512);
        assert_eq!(ring.bytes_used(), BYTE_RING_BYTE_CAP);
        assert_eq!(ring.oldest_seq(), Some(88));
        assert_eq!(ring.latest_seq(), Some(599));
        // Evicted windows read as gaps.
        assert!(ring.records_from(0, 0).is_none());
        let live = ring.records_from(0, 88).unwrap();
        assert_eq!(live.first().map(|record| record.seq), Some(88));
    }

    #[test]
    fn ring_record_cap_evicts_oldest_first() {
        let mut ring = ByteRing::new();
        for _ in 0..5000 {
            ring.ingest(0, b"0123456789");
            assert!(ring.flush());
        }
        assert_eq!(ring.len(), BYTE_RING_RECORD_CAP);
        assert_eq!(ring.oldest_seq(), Some(904));
        assert_eq!(ring.latest_seq(), Some(4999));
        assert!(ring.bytes_used() <= BYTE_RING_BYTE_CAP);
    }

    #[test]
    fn ring_records_from_window() {
        let mut ring = ByteRing::new();
        for tag in 0..5 {
            ring.ingest(0, &[b'a' + tag]);
            assert!(ring.flush());
        }
        let from_two = ring.records_from(0, 2).unwrap();
        assert_eq!(from_two.len(), 3);
        assert_eq!(from_two[0].bytes, b"c");
        assert_eq!(from_two[2].bytes, b"e");
        assert!(ring.records_from(0, 5).unwrap().is_empty());
        assert!(ring.records_from(0, 99).unwrap().is_empty());
        assert!(ring.records_from(3, 0).is_none());
    }

    // -- headless VT --------------------------------------------------------

    fn vt(cols: u16, rows: u16) -> HeadlessVt {
        HeadlessVt::new(cols, rows)
    }

    fn trimmed(vt: &HeadlessVt, row: usize) -> String {
        vt.row_text(row).trim_end().to_string()
    }

    #[test]
    fn vt_dims_clamp() {
        assert_eq!(vt(0, 999).dims(), (1, 512));
        assert_eq!(vt(80, 24).dims(), (80, 24));
    }

    #[test]
    fn vt_prints_text_and_controls() {
        let mut vt = vt(10, 4);
        vt.feed(b"hi");
        assert_eq!(trimmed(&vt, 0), "hi");
        assert_eq!(vt.cursor(), (0, 2));
        vt.feed(b"\rcd");
        assert_eq!(trimmed(&vt, 0), "cd");
        vt.feed(b"x\x08y");
        assert_eq!(trimmed(&vt, 0), "cdy");
        vt.feed(b"\nZ");
        assert_eq!(trimmed(&vt, 1), "   Z");
        assert_eq!(vt.cell(5, 0), None);
    }

    #[test]
    fn vt_wraps_and_scrolls() {
        let mut vt = vt(5, 2);
        vt.feed(b"12345");
        assert_eq!(vt.cursor(), (0, 4));
        vt.feed(b"6");
        assert_eq!(vt.cursor(), (1, 1));
        assert_eq!(trimmed(&vt, 0), "12345");
        assert_eq!(trimmed(&vt, 1), "6");
        // Wrapping off the bottom scrolls into the scrollback.
        vt.feed(b"78901");
        assert_eq!(trimmed(&vt, 0), "67890");
        assert_eq!(trimmed(&vt, 1), "1");
        assert_eq!(vt.scrollback_len(), 1);
    }

    #[test]
    fn vt_scrollback_caps_at_2000() {
        let mut vt = vt(4, 2);
        for _ in 0..2100 {
            vt.feed(b"z\r\n");
        }
        assert_eq!(vt.scrollback_len(), VT_SCROLLBACK_LINES);
    }

    #[test]
    fn vt_cursor_moves() {
        let mut vt = vt(10, 10);
        vt.feed(b"\x1b[3;4H");
        assert_eq!(vt.cursor(), (2, 3));
        vt.feed(b"\x1b[A\x1b[C");
        assert_eq!(vt.cursor(), (1, 4));
        vt.feed(b"\x1b[2B\x1b[2D");
        assert_eq!(vt.cursor(), (3, 2));
        vt.feed(b"\x1b[E");
        assert_eq!(vt.cursor(), (4, 0));
        vt.feed(b"\x1b[F");
        assert_eq!(vt.cursor(), (3, 0));
        vt.feed(b"\x1b[7G");
        assert_eq!(vt.cursor(), (3, 6));
        vt.feed(b"\x1b[2d");
        assert_eq!(vt.cursor(), (1, 6));
        // Clamping, including explicit zeros.
        vt.feed(b"\x1b[99;99H");
        assert_eq!(vt.cursor(), (9, 9));
        vt.feed(b"\x1b[0;0H");
        assert_eq!(vt.cursor(), (0, 0));
        vt.feed(b"\x1b[0A\x1b[0C");
        assert_eq!(vt.cursor(), (0, 1));
    }

    #[test]
    fn vt_erase_display_and_line() {
        let mut vt = vt(6, 3);
        vt.feed(b"aaaa\r\nbbbb\r\ncccc");
        vt.feed(b"\x1b[2;3H\x1b[K");
        assert_eq!(trimmed(&vt, 1), "bb");
        vt.feed(b"\x1b[1K");
        assert_eq!(trimmed(&vt, 1), "");
        vt.feed(b"\x1b[2J");
        for row in 0..3 {
            assert_eq!(trimmed(&vt, row), "");
        }
        vt.feed(b"q\r\n");
        assert_eq!(vt.scrollback_len(), 0);
        vt.feed(b"\x1b[3J");
        assert_eq!(vt.scrollback_len(), 0);
    }

    #[test]
    fn vt_insert_delete_chars() {
        let mut vt = vt(10, 2);
        vt.feed(b"abcd\x1b[1;1H\x1b[2@");
        assert_eq!(trimmed(&vt, 0), "  abcd");
        vt.feed(b"\x1b[2P");
        assert_eq!(trimmed(&vt, 0), "abcd");
        vt.feed(b"\x1b[2X");
        assert_eq!(trimmed(&vt, 0), "  cd");
    }

    #[test]
    fn vt_insert_delete_lines() {
        let mut vt = vt(4, 4);
        vt.feed(b"1\r\n2\r\n3\r\n4");
        vt.feed(b"\x1b[2;1H\x1b[L");
        assert_eq!(trimmed(&vt, 0), "1");
        assert_eq!(trimmed(&vt, 1), "");
        assert_eq!(trimmed(&vt, 2), "2");
        vt.feed(b"\x1b[M");
        assert_eq!(trimmed(&vt, 1), "2");
        assert_eq!(trimmed(&vt, 2), "3");
    }

    #[test]
    fn vt_scroll_region() {
        let mut vt = vt(4, 4);
        vt.feed(b"a\r\nb\r\nc\r\nd");
        vt.feed(b"\x1b[2;3r");
        assert_eq!(vt.cursor(), (0, 0));
        // LF at the region bottom scrolls rows 2..3 only.
        vt.feed(b"\x1b[3;1H\n");
        assert_eq!(trimmed(&vt, 0), "a");
        assert_eq!(trimmed(&vt, 1), "c");
        assert_eq!(trimmed(&vt, 2), "");
        assert_eq!(trimmed(&vt, 3), "d");
        assert_eq!(vt.scrollback_len(), 0);
        // Invalid regions are ignored (full screen still scrolls).
        vt.feed(b"\x1b[r\x1b[3;2r\x1b[4;1H\n");
        assert_eq!(trimmed(&vt, 0), "c");
        assert_eq!(vt.scrollback_len(), 1);
    }

    #[test]
    fn vt_sgr_pen() {
        let mut vt = vt(10, 2);
        vt.feed(b"\x1b[1;31mx\x1b[0my");
        let bold_red = vt.cell(0, 0).unwrap();
        assert_eq!(bold_red.ch, 'x');
        assert_eq!(bold_red.attrs.flags & ATTR_BOLD, ATTR_BOLD);
        assert_eq!(bold_red.attrs.fg, VtColor::Ansi(1));
        assert_eq!(vt.cell(0, 1).unwrap().attrs, CellAttrs::default());
        vt.feed(b"\x1b[38;5;200mA");
        assert_eq!(vt.cell(0, 2).unwrap().attrs.fg, VtColor::Palette(200));
        vt.feed(b"\x1b[48;2;1;2;3mB");
        assert_eq!(vt.cell(0, 3).unwrap().attrs.bg, VtColor::Rgb(1, 2, 3));
        vt.feed(b"\x1b[91;102mC");
        let cell = vt.cell(0, 4).unwrap();
        assert_eq!(cell.attrs.fg, VtColor::Ansi(9));
        assert_eq!(cell.attrs.bg, VtColor::Ansi(10));
        // Bare SGR resets.
        vt.feed(b"\x1b[mD");
        assert_eq!(vt.cell(0, 5).unwrap().attrs, CellAttrs::default());
    }

    #[test]
    fn vt_dec_modes() {
        let mut vt = vt(10, 2);
        assert_eq!(vt.active_modes(), &[7, 25]);
        vt.feed(b"\x1b[?2004h\x1b[?1000h\x1b[?1006h");
        assert_eq!(vt.active_modes(), &[7, 25, 1000, 1006, 2004]);
        vt.feed(b"\x1b[?1000l");
        assert_eq!(vt.active_modes(), &[7, 25, 1006, 2004]);
        vt.feed(b"\x1b[?25l");
        assert!(!vt.cursor_visible());
        vt.feed(b"\x1b[4h");
        assert!(vt.insert_mode());
        vt.feed(b"\x1b[4l");
        assert!(!vt.insert_mode());
        // Unknown modes are stateless.
        vt.feed(b"\x1b[?66h");
        assert_eq!(vt.active_modes(), &[7, 1006, 2004]);
    }

    #[test]
    fn vt_awm_off_sticks_at_margin() {
        let mut vt = vt(3, 2);
        vt.feed(b"\x1b[?7lABCDE");
        assert_eq!(trimmed(&vt, 0), "ABE");
        assert_eq!(vt.cursor(), (0, 2));
        assert_eq!(trimmed(&vt, 1), "");
    }

    #[test]
    fn vt_origin_mode() {
        let mut vt = vt(6, 6);
        vt.feed(b"\x1b[2;4r\x1b[?6h\x1b[1;1H*");
        assert_eq!(vt.cursor(), (1, 1));
        assert_eq!(trimmed(&vt, 1), "*");
        vt.feed(b"\x1b[?6l\x1b[1;1H.");
        assert_eq!(trimmed(&vt, 0), ".");
    }

    #[test]
    fn vt_insert_mode() {
        let mut vt = vt(8, 1);
        vt.feed(b"ab\x1b[1;1H\x1b[4hX");
        assert_eq!(trimmed(&vt, 0), "Xab");
    }

    #[test]
    fn vt_alt_screen_1049() {
        let mut vt = vt(6, 3);
        vt.feed(b"P\x1b[2;3H");
        vt.feed(b"\x1b[?1049h");
        assert!(vt.alt_active());
        assert_eq!(vt.cursor(), (0, 0));
        assert_eq!(trimmed(&vt, 0), "");
        vt.feed(b"A");
        assert_eq!(trimmed(&vt, 0), "A");
        vt.feed(b"\x1b[?1049l");
        assert!(!vt.alt_active());
        assert_eq!(trimmed(&vt, 0), "P");
        assert_eq!(vt.cursor(), (1, 2));
    }

    #[test]
    fn vt_alt_screen_1047_keeps_cursor() {
        let mut vt = vt(6, 3);
        vt.feed(b"\x1b[2;2H\x1b[?1047hQ\x1b[?1047l");
        assert!(!vt.alt_active());
        // 1047 neither saves nor restores the cursor slot.
        assert_eq!(vt.cursor(), (0, 1));
    }

    #[test]
    fn vt_save_restore_cursor() {
        let mut vt = vt(8, 4);
        vt.feed(b"\x1b[2;5H\x1b[31m\x1b7");
        vt.feed(b"\x1b[4;1H\x1b[0m");
        vt.feed(b"\x1b8Z");
        assert_eq!(vt.cursor(), (1, 5));
        assert_eq!(vt.cell(1, 4).unwrap().attrs.fg, VtColor::Ansi(1));
        // 1048 shares the slot.
        vt.feed(b"\x1b[3;3H\x1b[?1048h\x1b[1;1H\x1b[?1048l");
        assert_eq!(vt.cursor(), (2, 2));
    }

    #[test]
    fn vt_utf8_wide_and_combining() {
        let mut vt = vt(10, 2);
        vt.feed("中".as_bytes());
        assert_eq!(vt.cell(0, 0).unwrap().ch, '中');
        assert_eq!(vt.cell(0, 0).unwrap().wide, CellWidth::WideHead);
        assert_eq!(vt.cell(0, 1).unwrap().wide, CellWidth::Tail);
        assert_eq!(vt.cursor(), (0, 2));
        assert_eq!(trimmed(&vt, 0), "中");
        vt.feed("e\u{0301}".as_bytes());
        assert_eq!(vt.cell(0, 2).unwrap().ch, 'e');
        assert_eq!(vt.cell(0, 2).unwrap().n_marks, 1);
        assert_eq!(vt.cursor(), (0, 3));
        assert_eq!(trimmed(&vt, 0), "中e\u{0301}");
        // Invalid bytes surface as replacements, never panic.
        vt.feed(b"\xFF\xFE");
        assert_eq!(vt.cell(0, 3).unwrap().ch, '\u{FFFD}');
        assert_eq!(vt.cursor(), (0, 5));
    }

    #[test]
    fn vt_wide_wraps_at_margin() {
        let mut wrapped = vt(3, 2);
        wrapped.feed(b"ab");
        wrapped.feed("中".as_bytes());
        // Only one column left: the glyph wraps whole.
        assert_eq!(trimmed(&wrapped, 0), "ab");
        assert_eq!(wrapped.cell(1, 0).unwrap().ch, '中');
        assert_eq!(wrapped.cell(1, 1).unwrap().wide, CellWidth::Tail);
        // Without AWM the glyph clips to its head cell.
        let mut stuck = vt(3, 2);
        stuck.feed(b"\x1b[?7lab");
        stuck.feed("中".as_bytes());
        assert_eq!(stuck.cell(0, 2).unwrap().ch, '中');
        assert_eq!(stuck.cell(0, 2).unwrap().wide, CellWidth::Narrow);
    }

    #[test]
    fn vt_overwrite_splits_wide_glyphs() {
        let mut vt = vt(6, 1);
        vt.feed("中X".as_bytes());
        vt.feed(b"\x1b[1;1Hx");
        // Overwriting the head blanks the orphaned tail.
        assert_eq!(vt.cell(0, 0).unwrap().ch, 'x');
        assert_eq!(vt.cell(0, 1).unwrap().ch, ' ');
        assert_eq!(vt.cell(0, 1).unwrap().wide, CellWidth::Narrow);
        assert_eq!(trimmed(&vt, 0), "x X");
    }

    #[test]
    fn vt_dec_graphics_and_shifts() {
        let mut vt = vt(6, 2);
        vt.feed(b"\x1b(0q\x1b(Bq");
        assert_eq!(vt.cell(0, 0).unwrap().ch, '─');
        assert_eq!(vt.cell(0, 1).unwrap().ch, 'q');
        vt.feed(b"\x1b)0\x0eq\x0fq");
        assert_eq!(vt.cell(0, 2).unwrap().ch, '─');
        assert_eq!(vt.cell(0, 3).unwrap().ch, 'q');
    }

    #[test]
    fn vt_tabs_custom_and_clear() {
        let mut vt = vt(20, 1);
        vt.feed(b"\t");
        assert_eq!(vt.cursor(), (0, 8));
        vt.feed(b"\r\x1b[3C\x1bH\r\t");
        assert_eq!(vt.cursor(), (0, 3));
        vt.feed(b"\x1b[0g\r\t");
        assert_eq!(vt.cursor(), (0, 8));
        vt.feed(b"\x1b[3g\r\t");
        assert_eq!(vt.cursor(), (0, 19));
        vt.feed(b"\x1b[1;1H\x1b[Z");
        assert_eq!(vt.cursor(), (0, 0));
    }

    #[test]
    fn vt_title_set_strip_truncate() {
        let mut vt = vt(10, 2);
        assert_eq!(vt.title(), "");
        vt.feed(b"\x1b]0;hello\x07");
        assert_eq!(vt.title(), "hello");
        vt.feed(b"\x1b]2;second\x1b\\");
        assert_eq!(vt.title(), "second");
        // Controls strip, length caps at 256 chars.
        let mut raw = String::from("a\tb\x01c");
        raw.push_str(&"x".repeat(300));
        let mut seq = b"\x1b]1;".to_vec();
        seq.extend_from_slice(raw.as_bytes());
        seq.push(0x07);
        vt.feed(&seq);
        assert_eq!(vt.title().len(), 256);
        assert!(vt.title().starts_with("abc"));
        assert!(!vt.title().chars().any(|ch| ch.is_control()));
    }

    #[test]
    fn vt_osc52_policy() {
        let mut vt = vt(10, 2);
        vt.feed(b"\x1b]52;c;QUJD\x07");
        assert_eq!(vt.clipboard(), None);
        vt.set_allow_osc52(true);
        vt.feed(b"\x1b]52;c;QUJD\x07");
        assert_eq!(vt.clipboard(), Some("QUJD"));
        // Oversized payloads drop even when allowed.
        let mut seq = b"\x1b]52;c;".to_vec();
        seq.extend(std::iter::repeat_n(b'A', VT_CLIPBOARD_MAX + 1));
        seq.push(0x07);
        vt.feed(&seq);
        assert_eq!(vt.clipboard(), Some("QUJD"));
        // Disabling clears the retained payload.
        vt.set_allow_osc52(false);
        assert_eq!(vt.clipboard(), None);
    }

    #[test]
    fn vt_policy_gates_title_and_clipboard() {
        assert_eq!(
            VtPolicy::default(),
            VtPolicy {
                allow_osc52: false,
                allow_title: true,
            }
        );
        assert_eq!(VtPolicy::sanitize_title("a\tb\x01c"), "abc");
        let mut vt = vt(10, 2);
        assert_eq!(vt.policy(), VtPolicy::default());
        // A title-blind policy drops OSC title updates.
        vt.set_policy(VtPolicy {
            allow_osc52: false,
            allow_title: false,
        });
        vt.feed(b"\x1b]0;secret\x07");
        assert_eq!(vt.title(), "");
        // Re-allowing retains sanitized titles again.
        vt.set_policy(VtPolicy {
            allow_osc52: true,
            allow_title: true,
        });
        vt.feed(b"\x1b]0;hi\x01there\x07");
        assert_eq!(vt.title(), "hithere");
        // Switching the title off clears the retained one.
        vt.set_policy(VtPolicy::default());
        assert_eq!(vt.title(), "hithere");
        vt.set_policy(VtPolicy {
            allow_osc52: false,
            allow_title: false,
        });
        assert_eq!(vt.title(), "");
    }

    #[test]
    fn vt_osc_dcs_clamps_recover() {
        let mut vt = vt(10, 2);
        // A runaway OSC aborts at the cap; the emulator keeps
        // parsing afterwards (overrun bytes print as text).
        let mut seq = b"\x1b]8;;".to_vec();
        seq.extend(std::iter::repeat_n(b'h', OSC_DCS_MAX + 1));
        vt.feed(&seq);
        vt.feed(b"\x1b[H\x1b[2JOK");
        assert_eq!(trimmed(&vt, 0), "OK");
        // Same for DCS (ST after the abort is a harmless stray).
        let mut seq = b"\x1bP".to_vec();
        seq.extend(std::iter::repeat_n(b'q', OSC_DCS_MAX + 1));
        vt.feed(&seq);
        vt.feed(b"\x1b\\");
        vt.feed(b"\x1b[H\x1b[2JOK");
        assert_eq!(trimmed(&vt, 0), "OK");
        // Well-formed DCS is ignored, not executed.
        vt.feed(b"\x1bP1$r0;0q\x1b\\");
        assert_eq!(vt.title(), "");
    }

    #[test]
    fn vt_queries_answer_immediately() {
        let mut vt = vt(10, 5);
        vt.feed(b"\x1b[c\x1b[5n\x1b[3;7H\x1b[6n");
        assert_eq!(
            vt.take_replies(),
            vec![
                VtQueryReply::DeviceAttributes,
                VtQueryReply::DeviceStatusOk,
                VtQueryReply::CursorPosition { row: 3, col: 7 },
            ]
        );
        assert!(vt.take_replies().is_empty());
        assert_eq!(VtQueryReply::DeviceAttributes.encode(), b"\x1b[?62;c");
        assert_eq!(VtQueryReply::DeviceStatusOk.encode(), b"\x1b[0n");
        assert_eq!(
            VtQueryReply::CursorPosition { row: 3, col: 7 }.encode(),
            b"\x1b[3;7R"
        );
        assert_eq!(QUERY_FALLBACK, Duration::from_millis(300));
        // Status queries the emulator cannot answer stay silent.
        vt.feed(b"\x1b[?25$p");
        assert!(vt.take_replies().is_empty());
    }

    #[test]
    fn vt_single_shifts_read_next_byte_plain() {
        let mut vt = vt(4, 1);
        vt.feed(b"\x1bOP");
        assert_eq!(trimmed(&vt, 0), "P");
    }

    #[test]
    fn vt_ris_resets_everything_but_dims() {
        let mut vt = vt(12, 6);
        vt.feed(b"text\x1b]0;t\x07\x1b[?1049h\x1b[?2004h\x1b[?25l\x1b[4h");
        vt.feed(b"\x1bc");
        assert_eq!(vt.dims(), (12, 6));
        assert_eq!(trimmed(&vt, 0), "");
        assert_eq!(vt.title(), "");
        assert!(!vt.alt_active());
        assert_eq!(vt.active_modes(), &[7, 25]);
        assert!(vt.cursor_visible());
        assert!(!vt.insert_mode());
        assert_eq!(vt.cursor(), (0, 0));
    }

    #[test]
    fn vt_resize_keeps_top_left() {
        let mut vt = vt(10, 5);
        vt.feed(b"hi\x1b[5;10H*");
        vt.resize(4, 3);
        assert_eq!(vt.dims(), (4, 3));
        assert_eq!(trimmed(&vt, 0), "hi");
        assert_eq!(vt.cursor(), (2, 3));
        vt.resize(0, 999);
        assert_eq!(vt.dims(), (1, 512));
    }

    // -- snapshots and replay -------------------------------------------------

    fn lived_vt() -> HeadlessVt {
        let mut vt = vt(24, 4);
        vt.feed(b"\x1b[?2004h\x1b[?1000h\x1b[?25l");
        vt.feed(b"\x1b]0;work\x07");
        vt.feed(b"plain \x1b[1;34mbold-blue\x1b[0m tail");
        vt.feed(b"\r\n\x1b[48;2;10;20;30mbg\r\n");
        vt.feed("中e\u{0301}".as_bytes());
        // Live pen differs from the last drawn cell (covers the
        // tail restore, not just the draw runs).
        vt.feed(b"\x1b[4h\x1b(0\x1b[4;5H\x1b[31m");
        vt
    }

    fn assert_same_screen(left: &mut HeadlessVt, right: &mut HeadlessVt) {
        assert_eq!(left.dims(), right.dims());
        // Snapshots settle wraps (idempotent) and expose pen/charset.
        let left_snap = left.snapshot();
        let right_snap = right.snapshot();
        assert_eq!(
            (left_snap.cursor_row, left_snap.cursor_col),
            (right_snap.cursor_row, right_snap.cursor_col)
        );
        assert_eq!(left.cursor_visible(), right.cursor_visible());
        assert_eq!(left.title(), right.title());
        assert_eq!(left.active_modes(), right.active_modes());
        assert_eq!(left.insert_mode(), right.insert_mode());
        assert_eq!(left.alt_active(), right.alt_active());
        assert_eq!(left.region(), right.region());
        assert_eq!(left_snap.pen, right_snap.pen);
        assert_eq!(
            (left_snap.g0, left_snap.g1, left_snap.gl),
            (right_snap.g0, right_snap.g1, right_snap.gl)
        );
        let (cols, rows) = (left.dims().0 as usize, left.dims().1 as usize);
        for row in 0..rows {
            assert_eq!(left.row_text(row), right.row_text(row), "row {row}");
            for col in 0..cols {
                assert_eq!(left.cell(row, col), right.cell(row, col), "{row},{col}");
            }
        }
    }

    #[test]
    fn snapshot_render_carries_reset_redraw_cursor_modes_title() {
        let mut lived = lived_vt();
        let snapshot = lived.snapshot();
        assert_eq!((snapshot.cols, snapshot.rows), (24, 4));
        assert_eq!((snapshot.cursor_row, snapshot.cursor_col), (3, 4));
        assert!(!snapshot.cursor_visible);
        assert_eq!(snapshot.title, "work");
        assert!(snapshot.active_modes.contains(&2004));
        assert!(snapshot.active_modes.contains(&1000));
        assert!(snapshot.insert_mode);
        // Headless captures leave the ring cursor unstamped.
        assert_eq!((snapshot.gen, snapshot.seq), (0, 0));
        let program = snapshot.render();
        let text = String::from_utf8_lossy(&program);
        for reset in [
            "\x1b[?1049l",
            "\x1b[?2004l",
            "\x1b[?1000l",
            "\x1b[?1002l",
            "\x1b[?1003l",
            "\x1b[?1004l",
            "\x1b[?1006l",
            "\x1b[0m",
        ] {
            assert!(text.contains(reset), "missing reset {reset:?}");
        }
        assert!(text.contains("bold-blue"));
        assert!(text.contains('中'));
        assert!(text.contains("\x1b[4;5H"));
        assert!(text.contains("\x1b[?25l"));
        assert!(text.contains("\x1b[?2004h"));
        assert!(text.contains("\x1b[?1000h"));
        assert!(text.contains("\x1b[4h"));
        assert!(text.contains("\x1b]2;work\x07"));
        // Live pen and charset restore at the tail.
        assert!(text.contains("31;48;2;10;20;30"));
        assert!(text.contains("\x1b(0"));
        // Modes reset before the redraw restores them.
        let reset_at = text.find("\x1b[?2004l").unwrap();
        let redraw_at = text.find("bold-blue").unwrap();
        let restore_at = text.find("\x1b[?2004h").unwrap();
        assert!(reset_at < redraw_at && redraw_at < restore_at);
    }

    #[test]
    fn snapshot_render_roundtrip_converges_fresh_vt() {
        let mut lived = lived_vt();
        let program = lived.snapshot().render();
        let mut fresh = vt(24, 4);
        // Poison the fresh emulator first: the program converges
        // from any state (stale alt screen, modes, title, cursor).
        fresh.feed(b"\x1b[?1049hJUNK\x1b[?1002h\x1b]0;stale\x07\x1b[1;1H");
        fresh.feed(b"\x1b(0\x1b)0\x0e\x1b[1;31m");
        fresh.feed(&program);
        assert_same_screen(&mut lived, &mut fresh);
    }

    #[test]
    fn snapshot_render_roundtrip_region_and_origin() {
        let mut orig = vt(10, 6);
        orig.feed(b"\x1b[2;5r\x1b[?6h\x1b[2;3H*");
        let program = orig.snapshot().render();
        assert!(String::from_utf8_lossy(&program).contains("\x1b[2;5r"));
        let mut fresh = vt(10, 6);
        fresh.feed(&program);
        assert_same_screen(&mut orig, &mut fresh);
    }

    #[test]
    fn snapshot_render_roundtrip_alt_screen() {
        let mut orig = vt(8, 3);
        orig.feed("primary\x1b[?1049hALT内容".as_bytes());
        let program = orig.snapshot().render();
        assert!(program.windows(8).any(|w| w == b"\x1b[?1049h"));
        let mut fresh = vt(8, 3);
        fresh.feed(&program);
        assert_same_screen(&mut orig, &mut fresh);
        assert!(fresh.alt_active());
    }

    #[test]
    fn replay_delta_in_window() {
        let mut stream = VtStream::new(80, 24);
        assert_eq!(stream.gen(), 0);
        stream.ingest(&vec![b'x'; 3000]);
        assert!(stream.flush());
        match stream.replay_for(0, 0, 80, 24) {
            ReplayPlan::Delta(delta) => {
                assert_eq!(delta.gen, 0);
                assert_eq!(delta.base_seq, 0);
                assert_eq!(delta.end_seq, 3);
                assert_eq!(delta.records.len(), 3);
                assert_eq!(delta.records.concat().len(), 3000);
            }
            ReplayPlan::Snapshot(_) => panic!("in-window client must catch up by delta"),
        }
        match stream.replay_for(0, 3, 80, 24) {
            ReplayPlan::Delta(delta) => {
                assert_eq!((delta.base_seq, delta.end_seq), (3, 3));
                assert!(delta.records.is_empty());
            }
            ReplayPlan::Snapshot(_) => panic!("caught-up client must not snapshot"),
        }
    }

    #[test]
    fn replay_snapshot_on_gen_size_or_gap() {
        let mut stream = VtStream::new(80, 24);
        stream.ingest(b"hello");
        assert!(stream.flush());
        // Fresh streams snapshot (the ring has no window yet for a
        // client that never saw bytes — the empty redraw is atomic).
        assert!(matches!(
            stream.replay_for(9, 0, 80, 24),
            ReplayPlan::Snapshot(_)
        ));
        assert!(matches!(
            stream.replay_for(0, 0, 100, 24),
            ReplayPlan::Snapshot(_)
        ));
        // Evict the window, then ask from behind it.
        for _ in 0..600 {
            stream.ingest(&vec![b'y'; 1024]);
        }
        assert!(stream.flush());
        match stream.replay_for(0, 0, 80, 24) {
            ReplayPlan::Snapshot(snapshot) => {
                assert_eq!(snapshot.gen, 0);
                assert_eq!((snapshot.cols, snapshot.rows), (80, 24));
            }
            ReplayPlan::Delta(_) => panic!("evicted window must snapshot"),
        }
    }

    #[test]
    fn replay_empty_stream_snapshots() {
        let mut stream = VtStream::new(80, 24);
        match stream.replay_for(0, 0, 80, 24) {
            ReplayPlan::Snapshot(snapshot) => {
                assert_eq!((snapshot.gen, snapshot.seq), (0, 0));
                assert_eq!(snapshot.lines.len(), 24);
            }
            ReplayPlan::Delta(_) => panic!("windowless stream must snapshot"),
        }
    }

    #[test]
    fn replay_resize_rotates_generation() {
        let mut stream = VtStream::new(80, 24);
        stream.ingest(b"hello");
        assert!(stream.flush());
        stream.resize(100, 30);
        assert_eq!(stream.gen(), 1);
        match stream.replay_for(0, 0, 100, 30) {
            ReplayPlan::Snapshot(snapshot) => {
                assert_eq!(snapshot.gen, 1);
                assert_eq!((snapshot.cols, snapshot.rows), (100, 30));
            }
            ReplayPlan::Delta(_) => panic!("rotated generation must snapshot"),
        }
        // The resized emulator kept its content top-left.
        assert_eq!(stream.vt().row_text(0).trim_end(), "hello");
        // New bytes journal under the new generation.
        stream.ingest(b"bye");
        assert!(stream.flush());
        assert_eq!(stream.ring().current_gen(), Some(1));
        assert!(matches!(
            stream.replay_for(1, 0, 100, 30),
            ReplayPlan::Delta(_)
        ));
    }

    #[test]
    fn stream_snapshot_stamps_ring_cursor() {
        let mut stream = VtStream::new(40, 10);
        stream.ingest(&vec![b'q'; 2500]);
        assert!(stream.flush());
        let snapshot = stream.snapshot();
        assert_eq!(snapshot.gen, 0);
        assert_eq!(snapshot.seq, 3);
        // Queries stream through the joint ingest path.
        stream.ingest(b"\x1b[c");
        assert_eq!(stream.take_replies(), vec![VtQueryReply::DeviceAttributes]);
    }

    #[test]
    fn snapshot_settles_pending_wrap() {
        let mut orig = vt(5, 2);
        orig.feed(b"12345");
        assert_eq!(orig.cursor(), (0, 4));
        let snapshot = orig.snapshot();
        // The wrap was inevitable: settle to the wrapped cursor so
        // subsequent bytes replay identically on both sides.
        assert_eq!((snapshot.cursor_row, snapshot.cursor_col), (1, 0));
        assert_eq!(orig.cursor(), (1, 0));
        // Convergence: render, then feed one more byte to both.
        let program = snapshot.render();
        let mut fresh = vt(5, 2);
        fresh.feed(&program);
        orig.feed(b"X");
        fresh.feed(b"X");
        assert_same_screen(&mut orig, &mut fresh);
    }

    #[test]
    fn snapshot_serde_exact_roundtrip() {
        let mut vt = lived_vt();
        let snapshot = vt.snapshot();
        let json = serde_json::to_string(&snapshot).unwrap();
        let back: VtSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(snapshot, back);
        // Alt screens round-trip too.
        let mut alt = HeadlessVt::new(8, 3);
        alt.feed("primary\x1b[?1049hALT内容e\u{0301}\x1b[1;31m".as_bytes());
        let snapshot = alt.snapshot();
        let json = serde_json::to_string(&snapshot).unwrap();
        assert_eq!(snapshot, serde_json::from_str::<VtSnapshot>(&json).unwrap());
    }

    #[test]
    fn snapshot_serde_is_compact() {
        let mut vt = vt(80, 24);
        for row in 0..24 {
            vt.feed(
                format!("\x1b[{};1Hline {row:02} \x1b[1;32mok\x1b[0m tail", row + 1).as_bytes(),
            );
        }
        let mut vt_snapshot = vt.snapshot();
        vt_snapshot.gen = 3;
        vt_snapshot.seq = 41;
        let json = serde_json::to_string(&vt_snapshot).unwrap();
        // A realistic screen fits one mux frame many times over
        // (per-cell JSON would already strain it here).
        assert!(json.len() < 16_384, "compact size {}", json.len());
        let back: VtSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(vt_snapshot, back);
    }

    #[test]
    fn snapshot_serde_documents_dense_maximum() {
        // A dense maximum-geometry screen cannot fit one frame no
        // matter the encoding (the text alone is 256 KiB): the
        // broker answers those with `snapshot-too-large` instead.
        let mut vt = vt(512, 512);
        let row = vec![b'x'; 512];
        for _ in 0..512 {
            vt.feed(&row);
            vt.feed(b"\r\n");
        }
        let json = serde_json::to_string(&vt.snapshot()).unwrap();
        assert!(json.len() > 256 * 1024, "dense size {}", json.len());
    }

    #[test]
    fn snapshot_serde_rejects_structural_garbage() {
        let mut vt = vt(4, 2);
        vt.feed(b"hi");
        let json = serde_json::to_string(&vt.snapshot()).unwrap();
        // Widths longer than the text.
        let bad = json.replace("\"w\":\"nn\"", "\"w\":\"nnn\"");
        assert_ne!(json, bad);
        assert!(serde_json::from_str::<VtSnapshot>(&bad).is_err());
        // Unknown width role.
        let bad = json.replace("\"w\":\"nn\"", "\"w\":\"nx\"");
        assert!(serde_json::from_str::<VtSnapshot>(&bad).is_err());
        // Pen index beyond the table.
        let bad = json.replace("\"p\":0", "\"p\":9");
        assert_ne!(json, bad);
        assert!(serde_json::from_str::<VtSnapshot>(&bad).is_err());
        // Bad color code.
        let bad = json.replace("[-1,-1,0]", "[-2,-1,0]");
        assert_ne!(json, bad);
        assert!(serde_json::from_str::<VtSnapshot>(&bad).is_err());
        // Bad geometry.
        let bad = json.replace("\"cols\":4", "\"cols\":0");
        assert_ne!(json, bad);
        assert!(serde_json::from_str::<VtSnapshot>(&bad).is_err());
    }

    #[test]
    fn snapshot_serde_sanitizes_untrusted_scalars() {
        let mut vt = vt(4, 2);
        vt.feed(b"hi");
        let json = serde_json::to_string(&vt.snapshot()).unwrap();
        // Hostile title (controls + overlong) sanitizes on decode.
        let hostile = "x".repeat(300);
        let bad = json.replace(
            "\"title\":\"\"",
            &format!("\"title\":\"a\\tb\\u0001c{hostile}\""),
        );
        assert_ne!(json, bad);
        let back: VtSnapshot = serde_json::from_str(&bad).unwrap();
        assert_eq!(back.title.len(), 256);
        assert!(back.title.starts_with("abc"));
        // Out-of-range cursor clamps into the grid.
        let bad = json.replace("\"cur\":[0,2]", "\"cur\":[9,9]");
        assert_ne!(json, bad);
        let back: VtSnapshot = serde_json::from_str(&bad).unwrap();
        assert_eq!((back.cursor_row, back.cursor_col), (1, 3));
    }
}
