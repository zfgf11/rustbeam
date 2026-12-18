#![no_main]

use libfuzzer_sys::fuzz_target;
use rustbeam_media::{AudioDecoder, CompressedAudioCodec};

fuzz_target!(|data: &[u8]| {
    let mut codec = CompressedAudioCodec::new();
    let _ = codec.decode(data);
});
