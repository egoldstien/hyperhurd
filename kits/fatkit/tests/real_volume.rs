//! Runs the real-volume checks on a raw FAT volume file named by `FATKIT_REAL_VOLUME` (for example an EFI
//! system partition extracted from a disk image). Skipped when the variable is unset: no volume is kept in the
//! repository, and the file is only ever opened read-only through positioned reads.

mod common;

use std::path::Path;

use common::filesrc::FileSource;

#[test]
fn real_volume_reads_and_agrees_with_itself() {
    let Some(path) = std::env::var_os("FATKIT_REAL_VOLUME") else {
        return;
    };
    let findings = common::real::run(FileSource::open(Path::new(&path)));
    eprintln!("{findings:#?}");
    if std::env::var_os("FATKIT_REAL_EXPECT_ESP").is_some() {
        common::real::assert_esp(&findings);
    }
}
