//! The AIR interpreter must give exactly the composition value of upstream's compiled Cairo AIR,
//! on the sampled values of real proofs, for arbitrary lookup elements, coefficient and point.
use stwo_cairo_air::CairoProof;
use stwo_cairo_air::cairo_air::CairoAirNewImpl;
use stwo_constraint_framework::LookupElementsImpl;
use stwo_verifier_contract::air::composition::eval_composition;
use stwo_verifier_contract::air::interpreter::AirContext;
use stwo_verifier_contract::cairo_air::layout::{claim_params, instances, seq_index};
use stwo_verifier_core::channel::{Channel, ChannelTrait};
use stwo_verifier_core::circle::ChannelGetRandomCirclePointImpl;
use stwo_verifier_core::verifier::Air;
use crate::support::fixtures::{load_air, load_proof};

fn check(proof_path: ByteArray, seed: u64) {
    let programs = load_air("tests/fixtures/cairo_air.program.txt");
    let CairoProof {
        claim, interaction_pow: _, interaction_claim, stark_proof, channel_salt: _,
    } = load_proof(proof_path);
    let mut channel: Channel = Default::default();
    channel.mix_u64(seed);
    let lookup = LookupElementsImpl::draw(ref channel);
    let random_coeff = channel.draw_secure_felt();
    let point = channel.get_random_point();
    let mask = stark_proof.commitment_scheme_proof.sampled_values;

    let air = CairoAirNewImpl::new(@claim, @lookup, @interaction_claim);
    let expected = air.eval_composition_polynomial_at_point(point, mask, random_coeff);

    let ctx = AirContext {
        alpha_powers: lookup.alpha_powers.span(),
        z: lookup.z,
        claim_params: claim_params(@claim.public_data),
        seq_index: seq_index(),
        preprocessed_map: [].span(),
    };
    let instances = instances(@claim, interaction_claim.claimed_sums.span());
    let got = eval_composition(programs.span(), @ctx, instances.span(), mask, random_coeff);
    assert!(got == expected, "interpreter differs from upstream");
}

#[test]
fn ret_opcode_matches_upstream() {
    check("tests/fixtures/ret_opcode.proof.txt", 1);
}

#[test]
fn all_opcode_components_matches_upstream() {
    check("tests/fixtures/all_opcode_components.proof.txt", 2);
}
