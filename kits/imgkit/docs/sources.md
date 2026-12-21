# Sources and verification status

What each piece of `src/vhd.rs` rests on. The legacy VHD specification (Microsoft/Connectix, "Virtual Hard Disk
Image Format Specification") is **not** in any local corpus and was not consulted. Nothing below is verified against
it.

Evidence available:

- **Fixture**: `tests/fixtures/hurd-4000mib-footer.bin`, the last 512 bytes of `D:\hurd\debian-hurd.vhd` (4194304512
  bytes; the raw disk is 4194304000).
- **Hyper-V**: `Get-VHD` accepted that file and a VM booted from it (reported by the owner, 2026-12-16).
- **Script**: `D:\hurd\make-vhd.ps1` (copy at `docs/seed/make-vhd.ps1`) produced the fixture; it is the source of
  every constant and of the geometry algorithm.

| Fact | Used in | Status |
| --- | --- | --- |
| Cookie `conectix` at 0..8 | `COOKIE` | Confirmed by fixture and Hyper-V acceptance |
| Field offsets and widths: features 8/4, version 12/4, data offset 16/8, timestamp 24/4, creator app 28/4, creator version 32/4, creator host 36/4, original size 40/8, current size 48/8, cylinders 56/2, heads 58/1, sectors 59/1, disk type 60/4, checksum 64/4, unique id 68/16, saved state 84/1 | `Footer` | Confirmed by fixture (every field decodes to a plausible value) plus Hyper-V acceptance. Saved state (84) is zero in the fixture, so its meaning is unverified; bytes 85..512 are zero in the fixture and written as zero |
| Big-endian integers | `to_bytes`, `parse` | Confirmed by fixture (size 0xFA000000, C 0x1FBE) |
| Checksum = one's complement of the byte sum of all 512 bytes with the checksum field zeroed (stored 0xFFFFE3C1) | `checksum` | Confirmed by fixture (recomputed in the tests) |
| Fixed disk: type 2, data offset all ones, features 2, version 0x00010000 | `Footer::fixed` | Confirmed by fixture and Hyper-V for this one footer |
| Creator app `hurd`, version 0x00010000, host `Wi2k` | `Footer::fixed` | Confirmed as what Hyper-V accepted; these are arbitrary tags and other values were not tried |
| Geometry for 4194304000 bytes = C 8126, H 16, S 63 | `Geometry::for_sectors` | Confirmed by fixture and Hyper-V |
| Geometry for any other size, including the 17 / 31 / 63 sectors-per-track branches below 65535*16*63 sectors, the 255 branch above it, and the clamp at 65535*16*255 sectors | `Geometry::for_sectors` | **Unverified.** Ported from `make-vhd.ps1`, which transcribes the spec's CHS pseudo-code from memory of its author; never checked against the spec or against Hyper-V for other sizes. Very small images (under 17 sectors) yield 0 cylinders, which Hyper-V may reject: untested |
| Original size and current size are both the raw size for a fixed disk | `Footer::fixed` | Confirmed by fixture; the spec's rule is unverified |
| Timestamp counts seconds since 2000-01-01 00:00:00 UTC | `Footer::timestamp` docs | **Unverified.** The script writes `UtcNow - 2000-01-01`; the fixture value 0x32B558F9 decodes to a date consistent with the day it was made, but the core never converts it (caller injects the value) |
| Unique id is 16 opaque bytes | `Footer::unique_id` | The fixture id was written by .NET `Guid.ToByteArray()` (mixed endian); the core treats it as opaque bytes and does no GUID formatting. Whether the spec requires a particular byte order is unverified |
| Fixed VHD = raw image immediately followed by the footer, no header copy | not in this module | Confirmed by fixture and Hyper-V (file is raw size + 512) |
| Disk types 3 (dynamic) and 4 (differencing) | `DISK_TYPE_*` constants | **Unverified**, from memory only; `parse` accepts any type without interpreting it |
| Dynamic disk header ("cxsparse"), BAT, and any footer fields they use (data offset, saved state, features other than 2) | not implemented | **Unverified**, out of scope for rung 1-2; needs the spec |
| `parse` requires exactly 512 bytes, rejects zero or non-multiple-of-512 sizes (original and current) | `Footer::parse` | Our policy, not a spec claim. It does not check geometry, disk type, version or the original/current relationship |

Equivalent mutant noted while testing: the clamp at 65535*16*255 sectors cannot be told apart from saturating the
cylinder count at 65535, so no test can distinguish them.
