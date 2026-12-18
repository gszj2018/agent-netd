use std::io;

#[cfg(test)]
#[path = "../unit_tests/benchmark/pattern_tests.rs"]
mod tests;

const PERIOD: usize = 64 * 1024;

pub(super) fn cycle() -> Vec<u8> {
    (0..(PERIOD / 4) as u32).flat_map(u32::to_le_bytes).collect()
}

pub(super) struct Pattern(Vec<u8>);

impl Pattern {
    pub(super) fn new(max_block: usize) -> Self {
        // One extra period lets even an unaligned block borrow a single contiguous slice.
        Self(cycle().repeat(max_block.div_ceil(PERIOD) + 1))
    }

    pub(super) fn block(&self, offset: u64, length: usize) -> &[u8] {
        let start = (offset % PERIOD as u64) as usize;
        &self.0[start..start + length]
    }

    pub(super) fn verify(&self, offset: u64, received: &[u8]) -> io::Result<()> {
        let expected = self.block(offset, received.len());
        if expected == received {
            return Ok(());
        }
        let index = expected.iter().zip(received).position(|(a, b)| a != b).unwrap();
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "data mismatch at offset {}: expected {:#04x}, received {:#04x}",
                offset + index as u64,
                expected[index],
                received[index]
            ),
        ))
    }
}
