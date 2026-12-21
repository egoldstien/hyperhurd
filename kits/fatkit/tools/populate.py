"""Runs INSIDE a Linux container (see make_fixtures.ps1): builds FAT12, FAT16 and FAT32 test volumes with
dosfstools' mkfs.vfat and fills them with mtools. The volumes are made by software independent of fatkit,
which is the point: they check fatkit against another implementation's idea of the format.

Content is synthetic and deterministic: file `seed` and `size` give byte i = (i * 7 + seed + i // 251) mod 256.
Writes <out>/<name>.img and <out>/<name>.manifest (one line per object, tab separated):
    D <path> <mtime>                  a directory
    F <path> <size> <seed> <mtime>    a file
mtime is "YYYY-MM-DD HH:MM:SS" (even seconds: FAT keeps two-second units).
"""

import os
import subprocess
import sys
import time

OUT = sys.argv[1]
ENV = dict(os.environ, MTOOLS_SKIP_CHECK="1")


def pattern(size, seed):
    return bytes((i * 7 + seed + i // 251) & 0xFF for i in range(size))


def run(*args):
    subprocess.run(args, check=True, env=ENV)


def build(name, mkfs_args, size_kib, serial, label, big_first):
    img = os.path.join(OUT, name + ".img")
    with open(img, "wb") as f:
        f.truncate(size_kib * 1024)
    run("mkfs.vfat", *mkfs_args, "-i", serial, "-n", label, img)
    manifest = []
    seeds = iter(range(1, 1000))

    def mtime_of(n):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(1577934246 + 86400 * 37 * n))

    counter = [0]

    def mkdir(path):
        counter[0] += 1
        run("mmd", "-i", img, "::" + path)
        manifest.append(("D", path, mtime_of(counter[0])))

    def put(path, size, when=None):
        counter[0] += 1
        seed = next(seeds)
        tmp = "/tmp/content.bin"
        with open(tmp, "wb") as f:
            f.write(pattern(size, seed))
        when = when or mtime_of(counter[0])
        stamp = time.mktime(time.strptime(when, "%Y-%m-%d %H:%M:%S"))
        os.utime(tmp, (stamp, stamp))
        run("mcopy", "-i", img, "-m", tmp, "::" + path)
        manifest.append(("F", path, size, seed, when))
        return path

    def delete(path):
        run("mdel", "-i", img, "::" + path)
        manifest[:] = [m for m in manifest if m[1] != path]

    os.environ["TZ"] = "UTC"
    time.tzset()
    if big_first:
        # pushes everything after it to high cluster numbers and makes its chain cross the FAT sector
        # boundaries that straddle FAT12 entries (cluster 341) and the 16-bit limit (cluster 65536)
        put("bigfirst.bin", big_first)
    put("README.TXT", 100)
    put("leap day.txt", 10, "2020-02-29 12:34:56")
    put("century.txt", 10, "2100-03-01 23:59:58")
    # a root directory with more than 256 entries
    for i in range(100):
        put("root file %03d with a long name.txt" % i, i % 40)
    put("a file with a long name.txt", 700)
    put("Mixed Case.Dat", 1)
    put("empty.bin", 0)
    mkdir("dir one")
    mkdir("dir one/inner")
    put("dir one/inner/deep file name that goes past thirteen units.bin", 3000)
    put("dir one/x.y.z", 513)
    # fragmentation: write three files, delete the middle one, write a bigger one into the gap
    put("frag/skip", 0) if False else None
    mkdir("frag")
    put("frag/first.bin", 1500)
    put("frag/middle.bin", 1500)
    put("frag/third.bin", 1500)
    delete("frag/middle.bin")
    put("frag/big fragmented file.bin", 6000)
    # a directory larger than one cluster
    mkdir("many")
    for i in range(60):
        put("many/file number %03d with a long name.txt" % i, i * 13 % 900)
    with open(os.path.join(OUT, name + ".manifest"), "w") as f:
        for m in manifest:
            f.write("\t".join(str(x) for x in m) + "\n")
    run("fsck.vfat", "-n", img)


os.makedirs(OUT, exist_ok=True)
# a floppy: FAT12, 512-byte clusters
build("fat12", ["-F", "12", "-s", "1", "-r", "512"], 1440, "DEADBE12", "FIX12", 200000)
# FAT16, 2 sectors per cluster
build("fat16", ["-F", "16", "-s", "2", "-r", "512"], 32 * 1024, "DEADBE16", "FIX16", 0)
# FAT32, 1 sector per cluster so the volume is small but has enough clusters
build("fat32", ["-F", "32", "-s", "1", "-R", "32"], 40 * 1024, "DEADBE32", "FIX32", 33792000)
