//! XOR-based single-shard forward error correction.

use crate::error::{Error, Result};

/// A forward error correction scheme for data shards.
pub trait FecScheme {
    /// Produces a parity shard from the supplied data shards.
    fn encode_parity(&self, data_shards: &[&[u8]]) -> Result<Vec<u8>>;

    /// Reconstructs one missing data shard using the supplied parity shard.
    fn recover_missing(&self, shards: &[Option<&[u8]>], parity: &[u8]) -> Result<Vec<u8>>;
}

/// XOR parity for recovering a single missing data shard.
#[derive(Clone, Copy, Debug, Default)]
pub struct XorFec;

impl FecScheme for XorFec {
    fn encode_parity(&self, data_shards: &[&[u8]]) -> Result<Vec<u8>> {
        if data_shards.is_empty() {
            return Err(Error::InvalidPacket(
                "cannot encode parity for an empty shard set".into(),
            ));
        }

        let parity_len = data_shards
            .iter()
            .map(|shard| shard.len())
            .max()
            .unwrap_or(0);
        let mut parity = vec![0; parity_len];
        for shard in data_shards {
            for (index, byte) in shard.iter().enumerate() {
                parity[index] ^= byte;
            }
        }
        Ok(parity)
    }

    fn recover_missing(&self, shards: &[Option<&[u8]>], parity: &[u8]) -> Result<Vec<u8>> {
        let missing: Vec<usize> = shards
            .iter()
            .enumerate()
            .filter_map(|(index, shard)| shard.is_none().then_some(index))
            .collect();
        if missing.len() != 1 {
            return Err(Error::FecRecoveryFailed(format!(
                "expected exactly one missing shard, found {}",
                missing.len()
            )));
        }

        let missing_index = missing[0];
        let mut recovered = parity.to_vec();
        for shard in shards.iter().flatten() {
            if shard.len() > parity.len() {
                return Err(Error::InvalidPacket(
                    "data shard is longer than parity shard".into(),
                ));
            }
            for (index, byte) in shard.iter().enumerate() {
                recovered[index] ^= byte;
            }
        }

        // The conventional final shard may be shorter because parity is
        // zero-padded. Its original length is not encoded in XOR parity, so
        // trailing zero padding is removed when that final shard is recovered.
        if missing_index == shards.len().saturating_sub(1) {
            while recovered.last() == Some(&0) {
                recovered.pop();
            }
        }
        Ok(recovered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_zero_padded_xor_parity() {
        let parity = XorFec
            .encode_parity(&[&[0x01, 0x02, 0x03], &[0x10, 0x20], &[0x80]])
            .unwrap();
        assert_eq!(parity, vec![0x91, 0x22, 0x03]);
    }

    #[test]
    fn recovers_each_missing_shard_including_short_final_shard() {
        let data: [&[u8]; 3] = [&[0x01, 0x02], &[0x10, 0x20], &[0x80]];
        let parity = XorFec.encode_parity(&data).unwrap();

        for missing in 0..data.len() {
            let shards: Vec<Option<&[u8]>> = data
                .iter()
                .enumerate()
                .map(|(index, shard)| (index != missing).then_some(*shard))
                .collect();
            assert_eq!(
                XorFec.recover_missing(&shards, &parity).unwrap(),
                data[missing]
            );
        }
    }

    #[test]
    fn rejects_more_than_one_missing_shard() {
        let shards = [None, Some(&[1, 2][..]), None];
        assert!(matches!(
            XorFec.recover_missing(&shards, &[1, 2]),
            Err(Error::FecRecoveryFailed(_))
        ));
    }

    #[test]
    fn rejects_empty_data_set_for_parity() {
        assert!(matches!(
            XorFec.encode_parity(&[]),
            Err(Error::InvalidPacket(_))
        ));
    }
}
