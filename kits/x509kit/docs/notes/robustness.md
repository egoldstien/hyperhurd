# Robustness

`tests/robustness.rs` runs `exercise` on each input: read under both policies, then walk, decode and render everything
returned (names, attributes, typed values, time, key kind, every extension decode and every iterator), all under
`catch_unwind`.

| Sweep | Inputs |
|---|---|
| truncation | every prefix of seven certificates (all refused) |
| bit flips | every bit of the same seven (about 28,000 mutants) |
| random mutation | 40,000 mutants by xorshift (byte set, bit flip, delete, insert), fixed seed |
| depth bombs | nesting 10 to 5,000 (definite) and 50,000 (indefinite) in the issuer, key parameters, an extension value, the outermost element; on a 256 KiB stack |
| lengths | a 4 GiB and a 2^56 declared length with 16 octets present |
| width | 5,000 RDNs (render prints 256 and says so) and 5,000 extensions (over the cap) |

Bounds: the library allocates nothing. Stack use is berkit's explicit-stack reader (constant in the nesting) plus fixed
buffers (`display` keeps a 256-slot table of RDNs, 4 KiB). Time: the duplicate extension check is quadratic in the number
of extensions, capped by `max_extensions` (1024); the renderer is linear in the name (one count, one skip, at most 256
printed). Not measured: a 16 MiB certificate's wall-clock time.

`tests/ext_more_hostile.rs` applies the same sweeps (every prefix, every bit flip, 40,000 random mutations, nesting bombs to 5,000 and 50,000
levels on a 256 KiB stack, 5,000-element lists) to the M4 decoders and the two name and qualifier accessors, seeded with a valid value of each and with every
extension of `ec_full.der` and `ext_more.der`; the decoders allocate nothing, and a list is walked once per iteration.
