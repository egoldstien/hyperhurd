# vmlinuxkit-cli

A `file`-style command for Linux kernel images. It prints one JSON object per input file.

    vmlinuxkit [--json|--text] [--recover] [--symbols] [--exports] vmlinuz-6.6 Image vmlinux

    {"file":"vmlinuz-6.6","kind":"x86-boot","arch":"x86","bits":64,"endian":"little", ...}

`--recover` also searches an uncompressed image (a `vmlinux` or a raw `Image`) for `kallsyms` and the export tables,
and reports the `init_uts_ns` name, the embedded configuration's range and whether the version strings agree. It prints
a summary; `--symbols` and `--exports` (each implies `--recover`) list every entry. Every recovered table says its
`method`: `header` when section headers or symbols name it, `heuristic` when a search found it, with the checks that
passed. A search result is evidence, not a fact.

    vmlinuxkit --text --recover vmlinux
    vmlinuxkit --text --symbols vmlinux | grep ' T do_'

It reads files (up to 256 MiB each) and does nothing else: it never decompresses, boots or executes anything.
Exit status: 0 when every file was identified, 1 when some file is not a known kernel image, 2 when a file could not be read.
See the library crate's `ROADMAP.md` for what is and is not recognised yet.
