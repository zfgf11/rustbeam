use crate::error::Result;
use crate::events::InputEvent;

/// Platform backend trait for injecting accepted remote input events into the OS.
pub trait InputInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<()>;
}

/// In-memory [`InputInjector`] that records injected events for tests and diagnostics.
#[derive(Clone, Debug, Default)]
pub struct RecordingInjector {
    events: Vec<InputEvent>,
}

impl RecordingInjector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> &[InputEvent] {
        &self.events
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }
}

impl InputInjector for RecordingInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<()> {
        self.events.push(event.clone());
        Ok(())
    }
}
