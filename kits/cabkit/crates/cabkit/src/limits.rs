//! Hard limits. Every default is finite; a caller raises one on purpose.

/// Bounds on what a cabinet may make the reader allocate or produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest accepted input, in bytes.
    pub max_input: usize,
    /// Most folders in one cabinet.
    pub max_folders: usize,
    /// Most files in one cabinet.
    pub max_files: usize,
    /// Most CFDATA blocks in one folder.
    pub max_blocks_per_folder: usize,
    /// Longest member name, in bytes.
    pub max_name: usize,
    /// Largest single member, in bytes.
    pub max_member: usize,
    /// Largest total output of one folder, in bytes.
    pub max_output: usize,
    /// Most output bytes per input byte consumed, checked per block.
    pub max_ratio: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input: 256 << 20,
            max_folders: 4096,
            max_files: 65_535,
            max_blocks_per_folder: 1 << 20,
            max_name: 256,
            max_member: 256 << 20,
            max_output: 1 << 30,
            max_ratio: 4096,
        }
    }
}
