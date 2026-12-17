//! Forward error correction schemes for media shards.

use crate::error::{Error, Result};
use reed_solomon_erasure::galois_8::ReedSolomon;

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

/// Reed-Solomon FEC for recovering multiple missing shards.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReedSolomonFec;

impl ReedSolomonFec {
    /// Produces Reed-Solomon parity shards from data shards, zero-padding each
    /// shard to the length of the longest data shard.
    pub fn encode_parity_shards(
        data_shards: &[&[u8]],
        parity_count: usize,
    ) -> Result<Vec<Vec<u8>>> {
        if data_shards.is_empty() {
            return Err(Error::InvalidPacket(
                "cannot encode parity for an empty shard set".into(),
            ));
        }
        if parity_count == 0 {
            return Err(Error::InvalidPacket(
                "parity shard count must be at least one".into(),
            ));
        }

        let rs = ReedSolomon::new(data_shards.len(), parity_count)
            .map_err(|error| Error::FecRecoveryFailed(error.to_string()))?;
        let shard_len = data_shards
            .iter()
            .map(|shard| shard.len())
            .max()
            .unwrap_or(0);
        let mut shards: Vec<Vec<u8>> = data_shards
            .iter()
            .map(|shard| {
                let mut padded = shard.to_vec();
                padded.resize(shard_len, 0);
                padded
            })
            .collect();
        shards.extend((0..parity_count).map(|_| vec![0; shard_len]));

        rs.encode(&mut shards)
            .map_err(|error| Error::FecRecoveryFailed(error.to_string()))?;
        Ok(shards.split_off(data_shards.len()))
    }

    /// Reconstructs missing data and parity shards in place.
    pub fn recover_shards(
        shards: &mut [Option<Vec<u8>>],
        data_count: usize,
        parity_count: usize,
    ) -> Result<()> {
        if data_count == 0 || parity_count == 0 || shards.len() != data_count + parity_count {
            return Err(Error::FecRecoveryFailed(
                "shard count does not match data and parity counts".into(),
            ));
        }
        let rs = ReedSolomon::new(data_count, parity_count)
            .map_err(|error| Error::FecRecoveryFailed(error.to_string()))?;
        let shard_len = shards
            .iter()
            .flatten()
            .map(Vec::len)
            .max()
            .ok_or_else(|| Error::FecRecoveryFailed("no shards are available".into()))?;
        for shard in shards.iter_mut().flatten() {
            shard.resize(shard_len, 0);
        }

        rs.reconstruct(shards)
            .map_err(|error| Error::FecRecoveryFailed(error.to_string()))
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

    #[test]
    fn reed_solomon_recovers_two_missing_data_shards() {
        assert_recover_data_shards(&[b"first shard", b"second", b"third shard", b"fourth"], 2);
    }

    #[test]
    fn reed_solomon_recovers_three_missing_data_shards() {
        assert_recover_data_shards(
            &[
                b"first shard",
                b"second",
                b"third shard",
                b"fourth",
                b"fifth",
            ],
            3,
        );
    }

    fn assert_recover_data_shards(data: &[&[u8]], parity_count: usize) {
        let parity = ReedSolomonFec::encode_parity_shards(data, parity_count).unwrap();
        let missing_count = parity_count.min(data.len());
        let mut shards: Vec<Option<Vec<u8>>> = data
            .iter()
            .enumerate()
            .map(|(index, shard)| (index >= missing_count).then(|| shard.to_vec()))
            .collect();
        shards.extend(parity.into_iter().map(Some));

        ReedSolomonFec::recover_shards(&mut shards, data.len(), parity_count).unwrap();
        for (recovered, original) in shards.iter().zip(data) {
            assert_eq!(recovered.as_deref().unwrap()[..original.len()], **original);
        }
    }

    #[test]
    fn reed_solomon_fails_when_too_many_shards_are_missing() {
        let data = [&b"one"[..], &b"two"[..], &b"three"[..]];
        let parity = ReedSolomonFec::encode_parity_shards(&data, 2).unwrap();
        let mut shards = vec![None, None, None];
        shards.extend(parity.into_iter().map(Some));
        assert!(matches!(
            ReedSolomonFec::recover_shards(&mut shards, data.len(), 2),
            Err(Error::FecRecoveryFailed(_))
        ));
    }
}
