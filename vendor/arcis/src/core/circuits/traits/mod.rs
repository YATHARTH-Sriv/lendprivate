pub mod arithmetic_circuit;
pub mod boolean_circuit;
pub mod curve_circuit;
pub mod f64_circuit;
pub mod general_circuit;

#[cfg(test)]
pub const SAVE_CIRC_TEST_FOLDER_ENV_VAR: &str = "SAVE_CIRCUIT_TEST_FOLDER";
