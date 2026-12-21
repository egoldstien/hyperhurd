# Where to get the real inputs

Survey of official sources for the real inputs R1 to R7 in `ROADMAP.md`. Retrieval date for every page below:
**2026-12-05**. Everything was read as an HTML directory listing or page through a summarising fetcher
("as extracted"), so sizes are the listing's rounded figures and version numbers are those the listing showed that day.
Nothing was downloaded; no kernel, ISO, initrd or package is in this repository, and none may be added
(`cargo package --list` must show text only).

Rules for using this file:

- Versions move. The patterns below are stable; the version numbers are a snapshot. Re-list the directory before fetching.
- A fingerprint is copied only where a first-party page states it; each is marked `unverified, from <page> on 2026-12-05`
  because it passed through a summarising fetcher. Re-read the page, then compare against `gpg --show-keys` of the key
  the signature names, before trusting it. Where no page was readable the cell says "unconfirmed".
- Compression format per distribution is **unconfirmed** throughout (section 1): every first-party place where a distribution
  publishes its `config` as plain text (Debian salsa, Fedora src, Arch gitlab, Ubuntu launchpad) refused the fetcher
  (404, 403, or an Anubis "Access Denied" page). The owner should read `/boot/config-*` (Debian), `build/.config`
  (Arch) or the shipped `config` of the actual package, which is also the evidence the ROADMAP asks for.
- Never extract anything into this repository. Put downloads in a fresh directory outside it.

## Signing keys: the pages

| Distribution | Page that states the key fingerprints | Fingerprints stated there (unverified, from that page on 2026-12-05) |
|---|---|---|
| Debian CD/ISO | <https://www.debian.org/CD/verify> (keys also at <https://keyring.debian.org>) | CD signing key rsa4096/988021A964E6EA7D: `1046 0DAD 7616 5AD8 1FBC  0CE9 9880 21A9 64E6 EA7D`; rsa4096/DA87E80D6294BE9B: `DF9B 9C49 EAA9 2984 3258  9D76 DA87 E80D 6294 BE9B`; Testing CDs key rsa4096/42468F4009EA8AC3: `F41D 3034 2F35 4669 5F65  C669 4246 8F40 09EA 8AC3` |
| Debian archive (`InRelease`, `installer-*/SHA256SUMS` are covered by the archive key) | <https://ftp-master.debian.org/keys.html> (page says "for information only") | trixie archive key `04B5 4C3C DCA7 9751 B16B  C6B5 2256 29DF 75B1 88BD`; trixie release key `4158 7F7D B8C7 74BC CF13  1416 762F 67A0 B2C3 9DE4`; bookworm archive key `B8B8 0B5B 623E AB6A D877  5C45 B7C5 D7D6 3509 47F8` |
| Ubuntu | <https://ubuntu.com/tutorials/how-to-verify-ubuntu> (keyserver `hkp://keyserver.ubuntu.com`) | `46181433FBB75451` = `C598 6B4F 1257 FFA8 6632  CBA7 4618 1433 FBB7 5451` (DSA 1024); `D94AA3F0EFE21092` = `8439 38DF 228D 22F7 B374  2BC0 D94A A3F0 EFE2 1092` |
| Fedora | <https://fedoraproject.org/security> (certificates `fedora.pgp`, `fedora.gpg` linked there) | Fedora 44 `36F6 12DC F27F 7D1A 48A8  35E4 DBFC F71C 6D9F 90A6`; Fedora 45 `4F50 A611 4CD5 C697 6A7F  1179 655A 4B02 F577 861E`; Rawhide `D924 B10D 3E81 0DAB DD8B  56B5 96E7 E914 9121 1FCE` |
| Arch (ISO) | <https://archlinux.org/download/> | `3E80 CA1A 8B89 F69C BA57  D98A 76A5 EF90 5444 9A5C` (pierre@archlinux.org) |
| Arch (master keys, signs packager keys) | <https://archlinux.org/master-keys/> | five master keys, e.g. `D8AF DDA0 7A5B 6EDF A7D8  CCDA D6D0 55F9 2784 3F1C`; the page does not name a release-signing key |
| Alpine | <https://alpinelinux.org/downloads/> (key file linked as `/keys/ncopa.asc`) | `0482 D840 22F5 2DF1 C4E7  CD43 293A CD09 07D9 495A` |
| openSUSE | none found. The Tumbleweed listing names `.sha256.asc` files but not the key | unconfirmed |
| OpenWrt | <https://openwrt.org/docs/guide-user/security/release-signatures> returned an Anubis block | unconfirmed |
| kernel.org (tarballs, not distro images) | <https://www.kernel.org/category/signatures.html> | Torvalds `ABAF 11C6 5A29 70B1 30AB  E3C4 79BE 3E43 0041 1886`; Kroah-Hartman `647F 2865 4894 E3BD 4571  99BE 38DB BDC8 6092 693E` |

Arch's `linux` package page names only the signer key lookup `0xB8AC08600F108CDF` (a key ID, no fingerprint), at
<https://archlinux.org/packages/core/x86_64/linux/>. Arch packages are verified by pacman against the master-key chain,
so a standalone `.pkg.tar.zst` plus its `.sig` is the thing to verify.

A natural home for these once verified is a `pkgtrust` data row (`D:\code\pkgtrust`, which owns "what signed this").
Its `data/upstreams.json` has no ISO entries today. Adding them is the owner's call; this crate does not edit pkgtrust.

## 1. x86 bzImage per payload compression (R1, R2)

| Distribution | Where | Pattern | Size order | Checksum / signature | Compression |
|---|---|---|---|---|---|
| Debian stable (trixie 13.8) | package page <https://packages.debian.org/trixie/amd64/linux-image-6.12.107+deb13-amd64-unsigned/filelist>; the pool of any mirror, e.g. <https://deb.debian.org/debian/> | `linux-image-<ver>+deb13-amd64-unsigned_<ver>_amd64.deb` holds `/boot/vmlinuz-<ver>`, `/boot/System.map-<ver>`, `/boot/config-<ver>` | tens of MB (not read from the page) | `<https://deb.debian.org/debian/dists/stable/InRelease>` (clear-signed, SHA256; Suite stable, Codename trixie, Version 13.8, Date Sat, 21 Nov 2026 09:15:44 UTC) lists the `Packages` hashes, which list each `.deb` hash | unconfirmed; read `/boot/config-*` |
| Debian installer | <https://deb.debian.org/debian/dists/stable/main/installer-amd64/current/images/> | `SHA256SUMS` (79K), `MD5SUMS`, `MANIFEST`; `netboot/` (`netboot.tar.gz` 53M, `mini.iso` 64M, `debian-installer/`). No `.sign` file in the listing: integrity comes from `InRelease` | 53M | SHA256SUMS only | the installer kernel, unconfirmed |
| Arch | <https://archlinux.org/packages/core/x86_64/linux/> (version 7.3.6.arch1-2, download 151.2 MB, installed 151.6 MB) | the package file list is `usr/lib/modules/<ver>/...`; the list was truncated at the first 6% so the `vmlinuz` path is unconfirmed here | 151 MB | package `.sig`; signer key lookup `0xB8AC08600F108CDF` | unconfirmed; Arch's page for the ISO says the live kernel is 7.3.6 |
| Fedora 44 | <https://ftp2.osuosl.org/pub/fedora/linux/releases/44/Everything/x86_64/os/Packages/k/> (redirect target of `download.fedoraproject.org`; `dl.fedoraproject.org` refused the fetcher) | `kernel-core-6.19.10-300.fc44.x86_64.rpm` (20M) | 20 MB | RPM signature against the key on <https://fedoraproject.org/security> | unconfirmed |
| Alpine 3.25.0 | <https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/netboot/> | `vmlinuz-lts` (15M), `vmlinuz-virt` (13M); `initramfs-*`, `modloop-*`. The listing has no per-file checksum; the parent directory has `alpine-netboot-3.25.0-x86_64.tar.gz` (398M) with `.sha256`, `.sha512`, `.asc` | 13 to 15 MB | key page above | unconfirmed (gzip expected, not checked) |
| Ubuntu 26.04.1 | <https://releases.ubuntu.com/26.04/> | `ubuntu-26.04.1-netboot-amd64.tar.gz` (112M) and `netboot/` directory; `SHA256SUMS`, `SHA256SUMS.gpg` | 112 MB | `gpg --verify SHA256SUMS.gpg SHA256SUMS`, keys on the Ubuntu page above | unconfirmed |
| openSUSE | <https://download.opensuse.org/tumbleweed/iso/> | `openSUSE-Tumbleweed-NET-x86_64-Current.iso` (404MiB) with `.sha256` (124 B) and `.sha256.asc` (827 B) | 404 MiB | key unconfirmed | unconfirmed |

Which distribution uses which payload compression is therefore **not established by this survey**. The honest plan for R2:
fetch one small netboot kernel per distribution above (Alpine 13 MB, Debian installer, Ubuntu netboot), run
`file`-equivalent identification and the crate's header parse (`x86.hdr.payload-offset`/`payload-length`), and let the payload's magic say
which compressor it uses; the `config` inside the matching package is the cross-check. Do not infer it from the
distribution's name. lzma, lzo and lz4 are unlikely to appear in a mainstream distribution kernel; the synthetic emitter
remains the only evidence for them unless the owner builds one (`CONFIG_KERNEL_LZ4=y`, etc.) from kernel.org source.
Rows validated: `x86.real`, `ident.real`, `x86.hdr.setup-sects` (R1), `payload.sniff-scan` (R2).

## 2. arm64 Image, Image.gz, zboot (R3)

| Distribution | Where | Pattern | Size order | Verification |
|---|---|---|---|---|
| Debian arm64 installer | <https://deb.debian.org/debian/dists/stable/main/installer-arm64/current/images/netboot/debian-installer/arm64/> | `linux` (36M), `initrd.gz` (40M), `grubaa64.efi`. Whether `linux` is `Image`, `Image.gz` or an EFI zboot wrapper was not read: unconfirmed, identify it with the crate | 36 MB | `SHA256SUMS` in the parent `images/` directory, covered by `InRelease` |
| Debian arm64 packages | search result lists `linux-image-6.12.107+deb13-arm64-unsigned`, `...-arm64-dbg` and `...-arm64-16k-*` (version 6.12.107-1, mirror lag against 6.12.118-1 on the `linux-image-amd64` page: re-list) via <https://packages.debian.org/search?keywords=linux-image-6.12&searchon=names&suite=stable&section=all> | `.deb` | tens of MB | `InRelease` |
| Fedora 44 aarch64 | <https://ftp2.osuosl.org/pub/fedora/linux/releases/44/Everything/aarch64/os/Packages/k/> | `kernel-core-6.19.10-300.fc44.aarch64.rpm` (22M) | 22 MB | Fedora key |
| OpenWrt armsr/armv8 | <https://downloads.openwrt.org/releases/25.12.6/targets/armsr/armv8/> | `openwrt-25.12.6-armsr-armv8-generic-kernel.bin` (19.7 MB, expected to be a plain `Image`, unconfirmed), `...-initramfs-kernel.bin` (34.9 MB), `kernel-debug.tar.zst` (122 MB, contains the debug vmlinux, unconfirmed), `sha256sums` (180 KB), `sha256sums.asc`, `sha256sums.sig` | 20 MB | the two signature files (GnuPG and usign); key page unreadable |
| Alpine aarch64 | listing not read | unconfirmed | | |

Which carries an EFI zboot (`ident.zboot`) wrapper is unconfirmed for every row above; Fedora aarch64 is the candidate
to check first. Rows: `ident.real`, `vmlinux.base`, `ident.zboot`.

## 3. Unified kernel image (R4)

| Source | Where | Pattern | Size order |
|---|---|---|---|
| Fedora 44 | <https://ftp2.osuosl.org/pub/fedora/linux/releases/44/Everything/x86_64/os/Packages/k/> | `kernel-uki-virt-6.19.10-300.fc44.x86_64.rpm` (78M) and `kernel-uki-virt-addons-...rpm` (452K); aarch64 equivalent 71M | 70 to 80 MB, one `.efi` inside the rpm (path inside unconfirmed) |
| Fedora 44 aarch64 | as above | `kernel-uki-virt-6.19.10-300.fc44.aarch64.rpm` (71M) | |
| Arch, Debian, Ubuntu | no prebuilt UKI package was found. Arch builds one locally with `mkinitcpio` or `ukify` | to be built by the owner from an installed kernel, which yields a file never published | |

Checksums: RPM signature against <https://fedoraproject.org/security>. Fedora publishes `Fedora-Server-44-1.7-x86_64-CHECKSUM` for ISOs
(<https://ftp2.osuosl.org/pub/fedora/linux/releases/44/Server/x86_64/iso/>), not for individual rpms.
The `ukify inspect` output is the ground truth for `uki.real`: install `systemd-ukify` on the checking machine, never in this repository.

## 4. Kernel with System.map and Module.symvers (R1, R7)

| Distribution | Kernel image | vmlinux | System.map | Module.symvers | .config |
|---|---|---|---|---|---|
| Debian trixie | `linux-image-<ver>-amd64-unsigned`: `/boot/vmlinuz-6.12.107+deb13-amd64` | `linux-image-6.12.107+deb13-amd64-dbg`: `/usr/lib/debug/boot/vmlinux-6.12.107+deb13-amd64` | in the dbg package `/usr/lib/debug/boot/System.map-6.12.107+deb13-amd64` and in the image package `/boot/System.map-6.12.107+deb13-amd64` | `linux-headers-6.12.107+deb13-amd64`: `/usr/src/linux-headers-6.12.107+deb13-amd64/Module.symvers` | `/boot/config-6.12.107+deb13-amd64` |
| Arch | `linux` 7.3.6.arch1-2: `usr/lib/modules/7.3.6-arch1-2/vmlinuz` (unconfirmed) | `build/vmlinux` in `linux-headers` unconfirmed (truncated listing) | `usr/lib/modules/7.3.6-arch1-2/build/System.map` in `linux-headers` | `usr/lib/modules/7.3.6-arch1-2/build/Module.symvers` | `usr/lib/modules/7.3.6-arch1-2/build/.config` |
| Fedora 44 | `kernel-core` 20M | `kernel-debuginfo-6.19.10-300.fc44.x86_64.rpm` (1.1G) under `.../Everything/x86_64/debug/tree/Packages/k/`, plus `kernel-debuginfo-common` (104M) | `kernel-core`, path unconfirmed | `kernel-devel` (24M), path unconfirmed | unconfirmed |
| OpenWrt | `...-kernel.bin` | `kernel-debug.tar.zst` | unconfirmed | unconfirmed | unconfirmed |

Debian's debug package is small to read but large to fetch; fetch it on a machine outside the repository and
reduce it to the kernel's text files. Fedora's debuginfo rpm (1.1 GB) is the largest object in this survey, and the cheapest route to a
stripped/unstripped pair is Debian (vmlinux, System.map and Module.symvers from three packages of one version) or Arch (two packages).

The ROADMAP's layout generations (R7: pre-4.6, 4.6 to 6.3, 6.4 to 6.14, 6.15 to 6.19, 7.0 and later) need one kernel per band.
From this survey: 6.12 (Debian 13), 6.19 (Fedora 44, in the 6.15 to 6.19 band) and 7.3 (Arch) are available now. Pre-4.6 and 4.6 to 6.3
need an older release: Debian's older stable directories, or <https://deb.debian.org/debian/> snapshots of
oldstable (listing not read), or <https://archive.ubuntu.com> / `old-releases.ubuntu.com` (not fetched). Mark as unresolved.
Big-endian, 32-bit and non-prel32 kernels: OpenWrt `malta`, `ath79`, `mpc85xx` targets are plausible (<https://downloads.openwrt.org/releases/25.12.6/targets/>
lists them; contents not read). Debian also offers `ppc64el`, `s390x` and `armhf` kernels. Mark as unresolved.

## 5. Small bootable ISOs for isokit

| Distribution | Path | Size | Checksum and signature | Notes |
|---|---|---|---|---|
| Alpine 3.25.0 virt | <https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/> `alpine-virt-3.25.0-x86_64.iso` | 68M | `.sha256` (96 B), `.sha512`, `.asc` (870 B) | smallest in this survey; key page above |
| Alpine 3.25.0 standard | `alpine-standard-3.25.0-x86_64.iso` | 378M | `.sha256`, `.sha512`, `.asc` | |
| Debian 13.8 netinst | <https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/> `debian-13.8.0-amd64-netinst.iso` | 758M | `SHA256SUMS` (302 B), `SHA256SUMS.sign` (833 B), `SHA512SUMS` | hybrid ISO 9660; key page above |
| Debian installer mini.iso | <https://deb.debian.org/debian/dists/stable/main/installer-amd64/current/images/netboot/> `mini.iso` | 64M | `SHA256SUMS` in `images/`, covered by `InRelease` | the arm64 and armhf mini.iso sizes are in the note below |
| Arch 2026.12.01 | <https://archlinux.org/download/> `archlinux-2026.12.01-x86_64.iso`, `<mirror>/iso/2026.12.01/` | 1.2 GB | `sha256sums.txt`, `b2sums.txt`, `.sig`; page states SHA256 `f8afaefe7db7f33017f6b510526f565867b4482977c68e8b2d3b6471f274f468` | too large to be the first choice |
| openSUSE Tumbleweed NET | <https://download.opensuse.org/tumbleweed/iso/> | 404 MiB | `.sha256` + `.sha256.asc`, key unconfirmed | |
| Ubuntu 26.04.1 | <https://releases.ubuntu.com/26.04/> | 2.7 GB (live-server) | `SHA256SUMS`, `SHA256SUMS.gpg` | too large |
| Fedora 44 Server netinst | <https://ftp2.osuosl.org/pub/fedora/linux/releases/44/Server/x86_64/iso/> | 1.1 GB | `Fedora-Server-44-1.7-x86_64-CHECKSUM` | too large |
| Tiny Core | not fetched (not on the allowed host list) | | | |

(The mini.iso sizes above come from three different listings: amd64 64M, arm64 197M, armhf 112M.)
Alpine virt (68M) and the Debian amd64 mini.iso (64M) are the practical first choices: both are hybrid images with an ISO 9660 volume
containing the kernel. Which contains a Rock Ridge or El Torito catalog was not read. Rows: `ident.real` for kernels pulled
out of an ISO by isokit, and isokit's own ISO 9660 validation (that project owns its rows).

## 6. uImage and FIT (R6)

| Source | Where | What | Notes |
|---|---|---|---|
| OpenWrt mediatek/filogic | <https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/> | `openwrt-25.12.6-mediatek-filogic-openwrt_one-initramfs.itb` (9.1 MB), `...mediatek_mt7981-rfb-initramfs.itb` (9.5 MB), `...-initramfs-recovery.itb`, `...-squashfs-sysupgrade.itb` | `.itb` is the usual suffix for a FIT; its content type is unconfirmed until the crate reads it |
| OpenWrt ath79 | <https://downloads.openwrt.org/releases/25.12.6/targets/ath79/generic/> | `...-initramfs-kernel.bin` (6.5 MB) and `...-squashfs-kernel.bin` (2.7 MB), expected to be legacy uImage (unconfirmed; no uImage-named files were visible) | MIPS big-endian: also a candidate for R7 |
| Debian armhf | <https://deb.debian.org/debian/dists/stable/main/installer-armhf/current/images/netboot/> | `vmlinuz` (5.8M), `boot.scr`, `tftpboot.scr` (796 bytes), `SD-card-images/` (many small `firmware.*.img.gz`, `partition.img.gz` 38M) | no `uImage` listed; `boot.scr` is likely a U-Boot script (the page does not say). Also the R5 candidate: armhf `vmlinuz` is a 32-bit ARM zImage (unconfirmed) |

Verification: `sha256sums` with `.asc` and `.sig` in the target directories (OpenWrt, key page unreadable); Debian via `InRelease`.
Rows: `uimage.*`, `fit.*`, `ident.arm-zimage`, `arm.zimage.*`.

## 7. Verification procedure (all)

1. Fetch the checksum file and its signature from the same first-party directory as the file.
2. Get the signing certificate from the first-party page in "Signing keys", check its fingerprint against the page, never against the file.
3. Verify the signature, then the hash, then record the hash and fingerprint in the pkgtrust row or in this file with the date.
4. Record version, file name, size and sha256 in `docs/sources.md` before the file is used by an `#[ignore]` real-input test.

## 8. Unresolved

- Payload compression of each distribution (config files unreachable on four first-party hosts).
- Whether Arch's `vmlinuz` and `vmlinux` are in the `linux` and `linux-headers` file lists (listings truncated).
- Which arm64 kernel is Image, Image.gz or EFI zboot.
- Any prebuilt UKI other than Fedora's `kernel-uki-virt`.
- OpenWrt and openSUSE key fingerprints; Alpine's single fingerprint is from one page only.
- Older kernels (R7 pre-6.4 bands), big-endian and 32-bit samples; R5 zImage with DTB.
- Fedora 44 `kernel-core` internal paths; Fedora `dl.fedoraproject.org` refused the fetcher (Anubis).
