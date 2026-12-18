use crate::error::{CtrlError, Result};

/// Maximum clipboard payload size (64 KiB).
pub const MAX_CLIPBOARD_BYTES: usize = 64 * 1024;

/// Maximum MIME type string length for clipboard sync.
pub const MAX_MIME_BYTES: usize = 128;

/// Mouse button identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum MouseButtonKind {
    Left = 0,
    Right = 1,
    Middle = 2,
    X1 = 3,
    X2 = 4,
}

impl TryFrom<u8> for MouseButtonKind {
    type Error = CtrlError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Left),
            1 => Ok(Self::Right),
            2 => Ok(Self::Middle),
            3 => Ok(Self::X1),
            4 => Ok(Self::X2),
            _ => Err(CtrlError::InvalidValue("mouse button")),
        }
    }
}

/// Multi-touch pointer lifecycle phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum TouchPhase {
    Down = 0,
    Move = 1,
    Up = 2,
    Cancel = 3,
}

impl TryFrom<u8> for TouchPhase {
    type Error = CtrlError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Down),
            1 => Ok(Self::Move),
            2 => Ok(Self::Up),
            3 => Ok(Self::Cancel),
            _ => Err(CtrlError::InvalidValue("touch phase")),
        }
    }
}

/// Modifier key bitmask carried with [`InputEvent::KeyEvent`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct KeyModifiers(u8);

impl KeyModifiers {
    pub const NONE: Self = Self(0);
    pub const SHIFT: u8 = 1 << 0;
    pub const CTRL: u8 = 1 << 1;
    pub const ALT: u8 = 1 << 2;
    pub const META: u8 = 1 << 3;
    pub const CAPS_LOCK: u8 = 1 << 4;
    pub const NUM_LOCK: u8 = 1 << 5;

    const VALID_MASK: u8 =
        Self::SHIFT | Self::CTRL | Self::ALT | Self::META | Self::CAPS_LOCK | Self::NUM_LOCK;

    /// Construct from raw bits, masking out unknown bits.
    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & Self::VALID_MASK)
    }

    /// Construct from raw bits, returning an error if unknown bits are set.
    pub const fn from_bits(bits: u8) -> Result<Self> {
        if bits & !Self::VALID_MASK != 0 {
            Err(CtrlError::InvalidValue("key modifiers"))
        } else {
            Ok(Self(bits))
        }
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn contains(self, flag: u8) -> bool {
        (self.0 & flag) == flag
    }
}

/// Compact, OS-agnostic remote input events.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum InputEvent {
    /// Relative mouse delta (ideal for 3D/FPS games and pointer lock).
    MouseMoveRel { dx: i16, dy: i16 },
    /// Normalized absolute pointer position (`0..=65535` across target display).
    MouseMoveAbs { x: u16, y: u16, display_id: u8 },
    /// Mouse button press/release.
    MouseButton {
        button: MouseButtonKind,
        pressed: bool,
    },
    /// Scroll wheel delta (`high_res` indicates sub-detent smooth scrolling).
    MouseScroll { dx: i16, dy: i16, high_res: bool },
    /// Keyboard event using USB HID Usage Page `0x07` scancodes.
    KeyEvent {
        hid_scancode: u16,
        pressed: bool,
        repeat: bool,
        modifiers: KeyModifiers,
    },
    /// Multi-touch pointer event (`x`/`y` normalized `0..=65535`).
    TouchEvent {
        pointer_id: u16,
        phase: TouchPhase,
        x: u16,
        y: u16,
        pressure: u16,
    },
    /// Full controller state snapshot.
    GamepadState {
        controller_id: u8,
        buttons: u32,
        left_trigger: u8,
        right_trigger: u8,
        lx: i16,
        ly: i16,
        rx: i16,
        ry: i16,
    },
    /// Bounded clipboard synchronization payload.
    ClipboardSync { mime_type: String, data: Vec<u8> },
    /// Control-channel keepalive / RTT measurement.
    Heartbeat { client_time_us: u64 },
}

const TAG_MOUSE_MOVE_REL: u8 = 0x01;
const TAG_MOUSE_MOVE_ABS: u8 = 0x02;
const TAG_MOUSE_BUTTON: u8 = 0x03;
const TAG_MOUSE_SCROLL: u8 = 0x04;
const TAG_KEY_EVENT: u8 = 0x05;
const TAG_TOUCH_EVENT: u8 = 0x06;
const TAG_GAMEPAD_STATE: u8 = 0x07;
const TAG_CLIPBOARD_SYNC: u8 = 0x08;
const TAG_HEARTBEAT: u8 = 0x09;

impl InputEvent {
    /// Encode this event into compact big-endian wire bytes.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::MouseMoveRel { dx, dy } => {
                out.push(TAG_MOUSE_MOVE_REL);
                out.extend_from_slice(&dx.to_be_bytes());
                out.extend_from_slice(&dy.to_be_bytes());
            }
            Self::MouseMoveAbs { x, y, display_id } => {
                out.push(TAG_MOUSE_MOVE_ABS);
                out.extend_from_slice(&x.to_be_bytes());
                out.extend_from_slice(&y.to_be_bytes());
                out.push(*display_id);
            }
            Self::MouseButton { button, pressed } => {
                out.push(TAG_MOUSE_BUTTON);
                out.push(*button as u8);
                out.push(u8::from(*pressed));
            }
            Self::MouseScroll { dx, dy, high_res } => {
                out.push(TAG_MOUSE_SCROLL);
                out.extend_from_slice(&dx.to_be_bytes());
                out.extend_from_slice(&dy.to_be_bytes());
                out.push(u8::from(*high_res));
            }
            Self::KeyEvent {
                hid_scancode,
                pressed,
                repeat,
                modifiers,
            } => {
                out.push(TAG_KEY_EVENT);
                out.extend_from_slice(&hid_scancode.to_be_bytes());
                let flags = u8::from(*pressed) | (u8::from(*repeat) << 1);
                out.push(flags);
                out.push(modifiers.bits());
            }
            Self::TouchEvent {
                pointer_id,
                phase,
                x,
                y,
                pressure,
            } => {
                out.push(TAG_TOUCH_EVENT);
                out.extend_from_slice(&pointer_id.to_be_bytes());
                out.push(*phase as u8);
                out.extend_from_slice(&x.to_be_bytes());
                out.extend_from_slice(&y.to_be_bytes());
                out.extend_from_slice(&pressure.to_be_bytes());
            }
            Self::GamepadState {
                controller_id,
                buttons,
                left_trigger,
                right_trigger,
                lx,
                ly,
                rx,
                ry,
            } => {
                out.push(TAG_GAMEPAD_STATE);
                out.push(*controller_id);
                out.extend_from_slice(&buttons.to_be_bytes());
                out.push(*left_trigger);
                out.push(*right_trigger);
                out.extend_from_slice(&lx.to_be_bytes());
                out.extend_from_slice(&ly.to_be_bytes());
                out.extend_from_slice(&rx.to_be_bytes());
                out.extend_from_slice(&ry.to_be_bytes());
            }
            Self::ClipboardSync { mime_type, data } => {
                let mime_bytes = mime_type.as_bytes();
                if mime_bytes.len() > MAX_MIME_BYTES {
                    return Err(CtrlError::Oversized {
                        len: mime_bytes.len(),
                        max: MAX_MIME_BYTES,
                    });
                }
                if data.len() > MAX_CLIPBOARD_BYTES {
                    return Err(CtrlError::Oversized {
                        len: data.len(),
                        max: MAX_CLIPBOARD_BYTES,
                    });
                }
                out.push(TAG_CLIPBOARD_SYNC);
                out.push(mime_bytes.len() as u8);
                out.extend_from_slice(mime_bytes);
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(data);
            }
            Self::Heartbeat { client_time_us } => {
                out.push(TAG_HEARTBEAT);
                out.extend_from_slice(&client_time_us.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Decode a single `InputEvent` from a complete event payload slice.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(buf);
        let tag = cursor.read_u8()?;
        let event = match tag {
            TAG_MOUSE_MOVE_REL => Self::MouseMoveRel {
                dx: cursor.read_i16()?,
                dy: cursor.read_i16()?,
            },
            TAG_MOUSE_MOVE_ABS => Self::MouseMoveAbs {
                x: cursor.read_u16()?,
                y: cursor.read_u16()?,
                display_id: cursor.read_u8()?,
            },
            TAG_MOUSE_BUTTON => Self::MouseButton {
                button: MouseButtonKind::try_from(cursor.read_u8()?)?,
                pressed: read_bool(cursor.read_u8()?, "mouse button pressed")?,
            },
            TAG_MOUSE_SCROLL => Self::MouseScroll {
                dx: cursor.read_i16()?,
                dy: cursor.read_i16()?,
                high_res: read_bool(cursor.read_u8()?, "scroll high_res")?,
            },
            TAG_KEY_EVENT => {
                let hid_scancode = cursor.read_u16()?;
                let flags = cursor.read_u8()?;
                if flags & !0b11 != 0 {
                    return Err(CtrlError::InvalidValue("key event flags"));
                }
                let modifiers = KeyModifiers::from_bits(cursor.read_u8()?)?;
                Self::KeyEvent {
                    hid_scancode,
                    pressed: (flags & 0b01) != 0,
                    repeat: (flags & 0b10) != 0,
                    modifiers,
                }
            }
            TAG_TOUCH_EVENT => Self::TouchEvent {
                pointer_id: cursor.read_u16()?,
                phase: TouchPhase::try_from(cursor.read_u8()?)?,
                x: cursor.read_u16()?,
                y: cursor.read_u16()?,
                pressure: cursor.read_u16()?,
            },
            TAG_GAMEPAD_STATE => Self::GamepadState {
                controller_id: cursor.read_u8()?,
                buttons: cursor.read_u32()?,
                left_trigger: cursor.read_u8()?,
                right_trigger: cursor.read_u8()?,
                lx: cursor.read_i16()?,
                ly: cursor.read_i16()?,
                rx: cursor.read_i16()?,
                ry: cursor.read_i16()?,
            },
            TAG_CLIPBOARD_SYNC => {
                let mime_len = usize::from(cursor.read_u8()?);
                if mime_len > MAX_MIME_BYTES {
                    return Err(CtrlError::Oversized {
                        len: mime_len,
                        max: MAX_MIME_BYTES,
                    });
                }
                let mime_bytes = cursor.read_bytes(mime_len)?;
                let mime_type = std::str::from_utf8(mime_bytes)
                    .map_err(|_| CtrlError::InvalidValue("clipboard mime_type utf8"))?
                    .to_owned();
                let data_len = cursor.read_u32()? as usize;
                if data_len > MAX_CLIPBOARD_BYTES {
                    return Err(CtrlError::Oversized {
                        len: data_len,
                        max: MAX_CLIPBOARD_BYTES,
                    });
                }
                let data = cursor.read_bytes(data_len)?.to_vec();
                Self::ClipboardSync { mime_type, data }
            }
            TAG_HEARTBEAT => Self::Heartbeat {
                client_time_us: cursor.read_u64()?,
            },
            other => return Err(CtrlError::InvalidEventTag(other)),
        };

        if !cursor.is_empty() {
            return Err(CtrlError::InvalidValue("trailing event bytes"));
        }
        Ok(event)
    }
}

fn read_bool(byte: u8, field: &'static str) -> Result<bool> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(CtrlError::InvalidValue(field)),
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or(CtrlError::Truncated)?;
        if end > self.buf.len() {
            return Err(CtrlError::Truncated);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16> {
        let bytes: [u8; 2] = self.read_bytes(2)?.try_into().expect("2 bytes");
        Ok(u16::from_be_bytes(bytes))
    }

    fn read_i16(&mut self) -> Result<i16> {
        let bytes: [u8; 2] = self.read_bytes(2)?.try_into().expect("2 bytes");
        Ok(i16::from_be_bytes(bytes))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let bytes: [u8; 4] = self.read_bytes(4)?.try_into().expect("4 bytes");
        Ok(u32::from_be_bytes(bytes))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let bytes: [u8; 8] = self.read_bytes(8)?.try_into().expect("8 bytes");
        Ok(u64::from_be_bytes(bytes))
    }
}
