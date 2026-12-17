#![no_main]

use libfuzzer_sys::fuzz_target;
use vectorbeam::ControlFrame;

fuzz_target!(|data: &[u8]| {
    let _ = ControlFrame::decode(data);
});
