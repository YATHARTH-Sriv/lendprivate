use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ProfileInfo {
    pub total_gates: usize,
    pub network_depth: usize,
}
