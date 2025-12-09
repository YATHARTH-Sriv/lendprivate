use crate::core::{compile::*, instruction::ArcisInstruction, ir::IntermediateRepresentation};
use std::io::Write;

#[derive(Debug)]
pub struct ArcisCOptions {
    /// The output directory for the compiled circuit binaries.
    pub out_dir: Option<String>,
}

/// Compile a program with the given outputs.
pub fn compile(ir: IntermediateRepresentation) -> IntermediateRepresentation {
    Compiler::optimize_into_circuitable(ir)
}

pub fn write_ir(
    ir: IntermediateRepresentation,
    circuit_name: &str,
    arcisc_options: &ArcisCOptions,
) -> Option<String> {
    match ir.write_bytes(circuit_name, arcisc_options.out_dir.clone()) {
        Err(e) => {
            arcis_diagnostics::log_error!("Failed to write IR for '{}': {}", circuit_name, e);
            None
        }
        Ok(s) => Some(s),
    }
}

pub fn compile_and_write(path: &str) -> Result<(), std::io::Error> {
    let ir_path = format!("{}.arcis.ir", path);
    let ir = read_ir(&ir_path)?;
    let compiled_ir = compile(ir);
    let (temp_circuit, metadata, profile) = Compiler::ir_to_async_mpc_circuit(&compiled_ir);
    let compiled_circuit = Compiler::improve_async_mpc_circuit(temp_circuit);
    let circuit = ArcisInstruction {
        circuit: compiled_circuit,
        metadata,
    };
    {
        let profile_path = format!("{}.profile.json", path);
        let mut file = std::fs::File::create(profile_path)?;
        file.write_all(
            serde_json::to_string(&profile)
                .expect("Serialization failed.")
                .as_bytes(),
        )?;
    }

    {
        let circuit_path = format!("{}.arcis", path);
        let mut file = std::fs::File::create(&circuit_path)?;
        let vec = bincode::serialize(&circuit).unwrap();
        file.write_all(&vec)?;
    }
    println!("Built encrypted instruction from {}", ir_path);
    Ok(())
}

pub fn read_ir(path: &str) -> Result<IntermediateRepresentation, std::io::Error> {
    let circ = std::fs::read(path)?;
    IntermediateRepresentation::from_bytes(&circ)
}
