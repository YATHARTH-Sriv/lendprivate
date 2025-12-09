use crate::{profile_info::ProfileInfo, AsyncMPCCircuit};
use core_utils::{
    circuit::{
        BitShareBinaryOp,
        BitShareUnaryOp,
        FieldShareBinaryOp,
        FieldShareUnaryOp,
        Input,
        PointShareBinaryOp,
        PointShareUnaryOp,
        ShareOrPlaintext,
    },
    types::Label,
};
use indexmap::IndexMap;
use primitives::algebra::elliptic_curve::Curve25519Ristretto;

type Gate = core_utils::circuit::Gate<Curve25519Ristretto>;
fn gate_online_network_rounds(gate: &Gate) -> usize {
    match gate {
        Gate::Input { input_type } => match input_type {
            Input::SecretPlaintext { .. } => 1,
            _ => 0,
        },
        Gate::FieldShareUnaryOp { op, .. } => match op {
            FieldShareUnaryOp::Neg => 0,
            FieldShareUnaryOp::MulInverse => 1,
            FieldShareUnaryOp::Open => 1,
            FieldShareUnaryOp::IsZero => 1,
        },
        Gate::FieldShareBinaryOp { y_form, op, .. } => match op {
            FieldShareBinaryOp::Add => 0,
            FieldShareBinaryOp::Mul => match y_form {
                ShareOrPlaintext::Share => 1,
                ShareOrPlaintext::Plaintext => 0,
            },
        },
        Gate::BatchSummation { .. } => 0,
        Gate::BitShareUnaryOp { op, .. } => match op {
            BitShareUnaryOp::Not => 0,
            BitShareUnaryOp::Open => 1,
        },
        Gate::BitShareBinaryOp { y_form, op, .. } => match op {
            BitShareBinaryOp::Xor => 0,
            BitShareBinaryOp::Or | BitShareBinaryOp::And => match y_form {
                ShareOrPlaintext::Share => 1,
                ShareOrPlaintext::Plaintext => 0,
            },
        },
        Gate::PointShareUnaryOp { op, .. } => match op {
            PointShareUnaryOp::Neg => 0,
            PointShareUnaryOp::Open => 1,
            PointShareUnaryOp::IsZero => 1,
        },
        Gate::PointShareBinaryOp { y_form, op, .. } => match op {
            PointShareBinaryOp::Add => 0,
            PointShareBinaryOp::ScalarMul => match y_form {
                ShareOrPlaintext::Share => 1,
                ShareOrPlaintext::Plaintext => 0,
            },
        },
        Gate::FieldPlaintextUnaryOp { .. } => 0,
        Gate::FieldPlaintextBinaryOp { .. } => 0,
        Gate::BitPlaintextUnaryOp { .. } => 0,
        Gate::BitPlaintextBinaryOp { .. } => 0,
        Gate::DaBit { .. } => 0,
        Gate::GetDaBitFieldShare { .. } => 0,
        Gate::GetDaBitSharedBit { .. } => 0,
        Gate::BaseFieldPow { .. } => 1,
        Gate::BitPlaintextToField { .. } => 0,
        Gate::FieldPlaintextToBit { .. } => 0,
        Gate::BatchGetIndex { .. } => 0,
        Gate::CollectToBatch { .. } => 0,
        Gate::PointPlaintextUnaryOp { .. } => 0,
        Gate::PointPlaintextBinaryOp { .. } => 0,
        Gate::PointFromPlaintextExtendedEdwards { .. } => 0,
        Gate::PlaintextPointToExtendedEdwards { .. } => 0,
        Gate::PlaintextKeccakF1600 { .. } => 0,
        Gate::CompressPlaintextPoint { .. } => 0,
        Gate::KeyRecoveryPlaintextComputeErrors { .. } => 0,
    }
}

fn communication_depth_per_gate(circuit: &AsyncMPCCircuit) -> IndexMap<Label, usize> {
    let mut depth_per_gate = IndexMap::default();
    for (label, gate) in circuit.iter() {
        let inputs = gate.get_labels();
        let input_depth = inputs.iter().map(|x| depth_per_gate[x]).max().unwrap_or(0);
        let gate_depth = input_depth + gate_online_network_rounds(gate);
        depth_per_gate.insert(*label, gate_depth);
    }
    depth_per_gate
}

pub fn profile_circuit(circuit: &AsyncMPCCircuit, tracking: &[usize]) -> Vec<ProfileInfo> {
    let depth_per_gate = communication_depth_per_gate(circuit);
    let n_ops = circuit.len();
    let mut max_depth = 0;
    let mut res = Vec::with_capacity(tracking.len());
    for idx in 0..=n_ops {
        while res.len() < tracking.len() && idx >= tracking[res.len()] {
            res.push(ProfileInfo {
                total_gates: idx,
                network_depth: max_depth,
            });
        }
        if res.len() >= tracking.len() {
            break;
        }
        if idx >= n_ops {
            panic!(
                "problem here: {}, {}, {:?}",
                tracking.len(),
                res.len(),
                tracking
            );
        }
        max_depth = max_depth.max(depth_per_gate[idx]);
    }
    res
}
