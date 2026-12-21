//! The frame check sequence length a file states: `if_fcslen` (4.2) and the FCS length bits of `epb_flags` (4.3.1).

use super::{EnhancedPacket, InterfaceDescription, array};

/// `if_fcslen`, an Interface Description option (4.2).
pub const OPT_IF_FCSLEN: u16 = 13;
/// `epb_flags`, an Enhanced Packet option (4.3).
pub const OPT_EPB_FLAGS: u16 = 2;

/// Bits 5 to 8 of the `epb_flags` word, bit 0 being the least significant (4.3.1).
const FLAGS_FCS_SHIFT: u32 = 5;
const FLAGS_FCS_MASK: u32 = 0xF;

impl InterfaceDescription<'_> {
    /// The value of the first `if_fcslen` option as stored, or `None` when there is none or it is not one octet.
    #[must_use]
    pub fn if_fcslen(&self) -> Option<u8> {
        match self.options.get(OPT_IF_FCSLEN) {
            Some(&[value]) => Some(value),
            _ => None,
        }
    }

    /// The frame check sequence length in octets that `if_fcslen` states, or `None` when it states none that can be
    /// used; [`if_fcslen`](Self::if_fcslen) has the stored value.
    ///
    /// The draft contradicts itself: its text says the value is in bits, and its example is `4`, which is the octets
    /// of an Ethernet sequence. A multiple of eight is read as bits, as the text says, and exactly `4` as the four
    /// octets of the example. Any other value is `None`.
    #[must_use]
    pub fn fcs_len(&self) -> Option<usize> {
        match self.if_fcslen()? {
            4 => Some(4),
            bits if bits % 8 == 0 => Some(usize::from(bits / 8)),
            _ => None,
        }
    }
}

impl EnhancedPacket<'_> {
    /// The `epb_flags` word, or `None` when there is no such option or it is not four octets.
    pub(crate) fn flags_word(&self) -> Option<u32> {
        let value = self.options.get(OPT_EPB_FLAGS)?;
        let word = array::<4>(value, 0).filter(|_| value.len() == 4)?;
        Some(self.options.endian().u32(word))
    }

    /// Whether the `epb_flags` word says nothing but the frame check sequence length, so that a format with a place
    /// for the length and none for the other bits loses nothing else.
    pub(crate) fn flags_are_only_fcs(&self) -> bool {
        self.flags_word()
            .is_some_and(|flags| flags & !(FLAGS_FCS_MASK << FLAGS_FCS_SHIFT) == 0 && flags != 0)
    }

    /// The frame check sequence length in octets that this packet's `epb_flags` word states, or `None` when there is
    /// no such word or its field is zero ("not available"). It overrides the interface's `if_fcslen` (4.3.1).
    #[must_use]
    pub fn fcs_len(&self) -> Option<usize> {
        let octets = (self.flags_word()? >> FLAGS_FCS_SHIFT) & FLAGS_FCS_MASK;
        usize::try_from(octets).ok().filter(|&octets| octets != 0)
    }
}
