pub mod error;
pub mod events;
pub mod injector;
pub mod packet;
pub mod permissions;

pub use error::{CtrlError, Result};
pub use events::{
    InputEvent, KeyModifiers, MouseButtonKind, TouchPhase, MAX_CLIPBOARD_BYTES, MAX_MIME_BYTES,
};
pub use injector::{InputInjector, RecordingInjector};
pub use packet::{
    CtrlPacket, ReplayWindow, CTRL_CRYPTO_DOMAIN, CTRL_HEADER_LEN, CTRL_MAGIC, CTRL_VERSION,
    FLAG_ENCRYPTED, MAX_CTRL_PACKET_LEN,
};
pub use permissions::{ControlGate, ControlPermissions};
