use std::sync::Mutex;

pub struct UniqueId(Mutex<usize>);

impl UniqueId {
    pub const fn new() -> UniqueId {
        UniqueId(Mutex::new(0))
    }
    pub fn get(&self) -> usize {
        let mut data = self.0.lock().unwrap();
        *data += 1;
        *data
    }
}

impl Default for UniqueId {
    fn default() -> Self {
        Self::new()
    }
}
