use vectorbeam::crypto::PacketCipher;

use crate::error::{CtrlError, Result};
use crate::events::InputEvent;
use crate::packet::{CtrlPacket, ReplayWindow};

/// Explicit per-session remote control permissions.
///
/// [`Default`] denies all input categories until the receiver explicitly opts in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ControlPermissions {
    pub mouse: bool,
    pub keyboard: bool,
    pub touch: bool,
    pub gamepad: bool,
    pub clipboard: bool,
}

impl ControlPermissions {
    /// Grant all remote input categories.
    pub const fn all() -> Self {
        Self {
            mouse: true,
            keyboard: true,
            touch: true,
            gamepad: true,
            clipboard: true,
        }
    }

    /// Grant standard desktop remote control (mouse, keyboard, clipboard).
    pub const fn desktop() -> Self {
        Self {
            mouse: true,
            keyboard: true,
            touch: false,
            gamepad: false,
            clipboard: true,
        }
    }
}

/// Receiver-side gate combining replay protection and explicit permission checks.
#[derive(Clone, Debug, Default)]
pub struct ControlGate {
    permissions: ControlPermissions,
    replay: ReplayWindow,
}

impl ControlGate {
    pub fn new(permissions: ControlPermissions) -> Self {
        Self {
            permissions,
            replay: ReplayWindow::new(),
        }
    }

    pub fn permissions(&self) -> ControlPermissions {
        self.permissions
    }

    pub fn set_permissions(&mut self, permissions: ControlPermissions) {
        self.permissions = permissions;
    }

    /// Check whether `event` is permitted under the active [`ControlPermissions`].
    pub fn allow_event(&self, event: &InputEvent) -> Result<()> {
        let (allowed, category) = match event {
            InputEvent::MouseMoveRel { .. }
            | InputEvent::MouseMoveAbs { .. }
            | InputEvent::MouseButton { .. }
            | InputEvent::MouseScroll { .. } => (self.permissions.mouse, "mouse"),
            InputEvent::KeyEvent { .. } => (self.permissions.keyboard, "keyboard"),
            InputEvent::TouchEvent { .. } => (self.permissions.touch, "touch"),
            InputEvent::GamepadState { .. } => (self.permissions.gamepad, "gamepad"),
            InputEvent::ClipboardSync { .. } => (self.permissions.clipboard, "clipboard"),
            InputEvent::Heartbeat { .. } => (true, "heartbeat"),
        };

        if allowed {
            Ok(())
        } else {
            Err(CtrlError::PermissionDenied(category))
        }
    }

    /// Decode, authenticate, replay-check, and permission-check an incoming packet.
    pub fn accept_packet(
        &mut self,
        bytes: &[u8],
        cipher: Option<&PacketCipher>,
    ) -> Result<CtrlPacket> {
        let packet = CtrlPacket::decode(bytes, cipher)?;
        self.replay.check_and_accept(packet.seq)?;
        self.allow_event(&packet.event)?;
        Ok(packet)
    }
}
