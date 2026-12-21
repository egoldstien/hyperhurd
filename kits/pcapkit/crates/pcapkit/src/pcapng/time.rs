use crate::Timestamp;

/// The unit of an interface's timestamps: the octet of `if_tsresol` (4.2). The most significant
/// bit clear means a negative power of 10, set a negative power of 2, in the other seven bits.
///
/// [`Resolution::default`] is 10^-6 seconds, what 4.2 assumes when the option is absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Resolution(pub u8);

impl Default for Resolution {
    fn default() -> Self {
        Self(6)
    }
}

const NANOS: u128 = 1_000_000_000;

impl Resolution {
    /// Units in one second, or `None` when a 64-bit count cannot hold them (10^20 or 2^64 and
    /// finer). Refusing those is a project decision: no 64-bit timestamp reaches one second.
    #[must_use]
    pub fn units_per_second(self) -> Option<u64> {
        let exponent = u32::from(self.0 & 0x7F);
        if self.0 & 0x80 == 0 {
            10u64.checked_pow(exponent)
        } else {
            1u64.checked_shl(exponent)
        }
    }

    /// Converts a count of units, plus `offset` seconds (`if_tsoffset`), to a [`Timestamp`].
    /// Units finer than a nanosecond are truncated. `None` when the resolution has no
    /// [`units_per_second`](Self::units_per_second) or the result is out of range.
    #[must_use]
    pub fn timestamp(self, ticks: u64, offset: i64) -> Option<Timestamp> {
        let per_second = self.units_per_second()?;
        let secs = (ticks / per_second).checked_add_signed(offset)?;
        let nanos = u128::from(ticks % per_second) * NANOS / u128::from(per_second);
        Timestamp::new(secs, u32::try_from(nanos).ok()?)
    }

    /// The count of units for `time` on an interface with `offset` seconds, truncated to the
    /// resolution when that is coarser than a nanosecond. `None` when the count does not fit 64 bits or would be negative, or `time.nanos` is a
    /// second or more.
    #[must_use]
    pub fn ticks(self, time: Timestamp, offset: i64) -> Option<u64> {
        if u128::from(time.nanos) >= NANOS {
            return None;
        }
        let per_second = self.units_per_second()?;
        let secs = i128::from(time.secs) - i128::from(offset);
        let whole = u64::try_from(secs).ok()?.checked_mul(per_second)?;
        let scaled = u128::from(time.nanos) * u128::from(per_second);
        // Units finer than a nanosecond round up, so that reading the count back gives `time`
        // again; coarser units round down.
        let fraction = if u128::from(per_second) >= NANOS {
            scaled.div_ceil(NANOS)
        } else {
            scaled / NANOS
        };
        whole.checked_add(u64::try_from(fraction).ok()?)
    }
}
