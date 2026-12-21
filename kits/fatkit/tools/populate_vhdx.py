"""Make partitioned disk images and VHDX files for fatkit-cli's env-gated partition test.

Runs inside the throwaway container of tools/make_vhdx_fixture.ps1. The partition tables are written by sfdisk, the
volumes by mkfs.fat, the files by mtools and the VHDX containers by qemu-img, so none of it shares code with the
readers under test. The content must match `image_open_partitions_of_qemu_made_images` in fatkit-cli/tests/cli.rs.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

MIB = 1024 * 1024

# (sfdisk script, the FAT12 and FAT16 partitions as (start sector, sectors))
GPT = (
    'label: gpt\nstart=2048, size=8192, type=uefi, name="EFI system"\nstart=10240, size=40960, type=linux\n',
    [(2048, 8192), (10240, 40960)],
)
# partition 5 is the logical partition inside the extended partition 2
MBR = (
    "label: dos\nstart=2048, size=8192, type=1\nstart=10240, size=43008, type=5\nstart=12288, size=40960, type=6\n",
    [(2048, 8192), (12288, 40960)],
)


def run(*args: str, text: str | None = None) -> None:
    subprocess.run(args, input=text, text=True, check=True)


def disk(path: Path, script: str, volumes: list[tuple[int, int]], work: Path) -> None:
    with path.open("wb") as f:
        f.truncate(64 * MIB)
    run("sfdisk", "-q", str(path), text=script)
    big = work / "big.bin"
    big.write_bytes(bytes((i * 7 + i // 251) % 256 for i in range(300_000)))
    for bits, (start, sectors) in zip((12, 16), volumes, strict=True):
        run("mkfs.fat", "-F", str(bits), "--offset", str(start), str(path), str(sectors // 2))
        hello = work / "hello.txt"
        hello.write_bytes(f"hello from the Fat{bits} partition\n".encode())
        volume = f"{path}@@{start * 512}"
        run("mcopy", "-i", volume, str(hello), "::/HELLO.TXT")
        run("mmd", "-i", volume, "::/sub")
        run("mcopy", "-i", volume, str(big), "::/sub/a long file name.bin")


def main() -> None:
    out = Path(sys.argv[1])
    work = Path("/tmp/work")
    work.mkdir(exist_ok=True)
    for name, (script, volumes) in (("gpt", GPT), ("mbr", MBR)):
        raw = work / f"{name}.img"
        disk(raw, script, volumes, work)
        run("qemu-img", "convert", "-f", "raw", "-O", "vhdx", str(raw), str(out / f"{name}.vhdx"))
    gpt = work / "gpt.img"
    run("qemu-img", "convert", "-f", "raw", "-O", "vhdx", "-o", "subformat=fixed", str(gpt), str(out / "fixed.vhdx"))
    run("cp", str(gpt), str(out / "gpt.img"))


if __name__ == "__main__":
    main()
