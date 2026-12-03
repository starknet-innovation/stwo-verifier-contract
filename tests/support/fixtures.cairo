use snforge_std::fs::{FileTrait, read_txt};
use stwo_cairo_air::CairoProof;

pub fn load_proof(path: ByteArray) -> CairoProof {
    let data = read_txt(@FileTrait::new(path));
    let mut span = data.span();
    let proof = Serde::<CairoProof>::deserialize(ref span).expect('bad proof fixture');
    assert!(span.is_empty(), "trailing data in proof fixture");
    proof
}

/// Component programs indexed by component id (empty when unsupported).
pub fn load_air(path: ByteArray) -> Array<Span<felt252>> {
    let data = read_txt(@FileTrait::new(path));
    let mut span = data.span();
    let n: u32 = (*span.pop_front().unwrap()).try_into().unwrap();
    let mut programs = array![];
    for _ in 0..n {
        let len: u32 = (*span.pop_front().unwrap()).try_into().unwrap();
        programs.append(span.slice(0, len));
        span = span.slice(len, span.len() - len);
    }
    assert!(span.is_empty(), "trailing data in AIR fixture");
    programs
}

/// Moves the claim's program and output sections into packed (id, felt) lists, as `start` takes
/// them.
pub fn pack_claim(
    claim: stwo_cairo_air::claims::CairoClaim,
) -> (stwo_cairo_air::claims::CairoClaim, Span<(u32, felt252)>, Span<(u32, felt252)>) {
    let mut claim = claim;
    let program = pack(claim.public_data.public_memory.program);
    let output = pack(claim.public_data.public_memory.output);
    claim.public_data.public_memory.program = [].span();
    claim.public_data.public_memory.output = [].span();
    (claim, program, output)
}

fn pack(section: Span<(u32, [u32; 8])>) -> Span<(u32, felt252)> {
    let mut out = array![];
    for entry in section {
        let (id, value) = *entry;
        out.append((id, stwo_verifier_utils::construct_f252(BoxTrait::new(value))));
    }
    out.span()
}
