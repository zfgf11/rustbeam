use proptest::prelude::*;
use vectorbeam_media::{AudioDecoder, AudioEncoder, CompressedAudioCodec};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn compressed_audio_decode_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let mut decoder = CompressedAudioCodec::new();
        let _ = decoder.decode(&bytes);
    }

    #[test]
    fn compressed_audio_round_trips_sample_counts_for_valid_stereo_frames(
        frames in 1usize..512,
        samples_seed in prop::collection::vec(-1.0f32..=1.0f32, 2..1024),
    ) {
        let mut pcm = Vec::with_capacity(frames * 2);
        for i in 0..(frames * 2) {
            pcm.push(samples_seed[i % samples_seed.len()]);
        }
        let mut encoder = CompressedAudioCodec::new();
        let mut decoder = CompressedAudioCodec::new();
        let encoded = encoder.encode(&pcm).unwrap();
        prop_assert!(encoded.len() < pcm.len() * 4);
        let decoded = decoder.decode(&encoded).unwrap();
        prop_assert_eq!(decoded.len(), pcm.len());
    }
}
