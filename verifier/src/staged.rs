//! The verification of a proof, in steps: its opening argument and its AIR constraints.
//!
//! A single verification costs several times the compute budget of a transaction, so it is
//! cut into steps that run in different transactions:
//!
//! | unit | what it does |
//! |------|--------------|
//! | first `3` | check the shape of the proof and replay the Fiat-Shamir transcript, which saves its challenges |
//! | next `PERIODIC_STEPS` | evaluate the periodic columns of the AIR at `zeta`: the weights, then two points of the base-point table in each |
//! | next `AIR_STEPS` | fold a group of sections of the AIR constraints into the accumulator; the last compares it with the quotient |
//! | next `QUERY_STEPS` | for two queries each: reduce the opened rows, fold, and compare with the final polynomial |
//! | next `3` | verify the Merkle multi-proof of one input commitment |
//! | next `ROUNDS` | verify the Merkle multi-proof of one round of folding |
//!
//! The units up to the AIR constraints read the head and the tail of the proof, which are its
//! first bytes, and nothing else, so a client can run them while it uploads the openings.
//! Units are packed into steps, one transaction each, by `UNITS_PER_STEP`.
//!
//! The openings follow the order of `p3_fri::verifier::verify_fri`, which they split.  The first
//! unit is the only one that touches the transcript: the later units take its challenges from
//! the scratch area, where only the program writes.  Every unit but the first decodes the proof
//! again, which is the same bytes, because a byte of the proof never changes once written.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use p3_commit::{CommitmentOpening, MatrixOpening, Mmcs};
use p3_field::{HornerIter, PrimeCharacteristicRing, TwoAdicField};
use p3_fri::verifier::{fold_query, open_inputs};
use p3_fri::{
    BatchMultiOpening, FriFoldingStrategy, FriParameters, FriShape, PcsShape,
    PcsVerifierTranscript, TwoAdicFriFolding, TwoAdicFriFoldingForMmcs, VerifierTranscript,
    fold_schedule,
};
use p3_matrix::Dimensions;
use p3_merkle_tree::PrunedMerklePaths;
use p3_uni_stark::{StarkGenericConfig, StarkVerifierTranscript};
use p3_util::{log2_strict_usize, reverse_bits_len};

use crate::air;
use crate::config::{
    Challenge, ChallengeMmcs, Challenger, SeedChainStarkConfig, Val, ValMmcs, fri_parameters,
    initial_challenger, settings, setup_config, val_mmcs,
};
use crate::gate::Gate;
use crate::opening::{Claims, Geometry, claims, geometry, stark_shape};
use crate::periodic;
pub use crate::proof::{INPUT_BATCHES, ROUNDS};
use crate::proof::{Need, SeedChainStarkProof, decode_parts};
use crate::scratch::{
    self, Plan, Slot, Snapshot, read_challenge, read_snapshot, write_challenge, write_folding,
    write_snapshot,
};

/// The queries of the proof.
pub const NUM_QUERIES: usize = settings::NUM_QUERIES;
/// The steps that replay the transcript: of the STARK, of the commitment scheme and of FRI.
pub const PLAN_STEPS: usize = 3;
/// The queries that one step takes: its fixed cost is shared, and two fit in the budget.
const QUERIES_PER_STEP: usize = 2;
/// The steps that check the queries' arithmetic.
pub const QUERY_STEPS: usize = NUM_QUERIES.div_ceil(QUERIES_PER_STEP);
/// The points of the table that one unit evaluates.
const TABLE_ENTRIES_PER_STEP: usize = 2;
/// The units that evaluate the periodic columns: the weights and the columns before the
/// table, then the points of the table by pairs.
pub const PERIODIC_STEPS: usize = 1 + periodic::table_entries() / TABLE_ENTRIES_PER_STEP;
const _: () = assert!(
    periodic::table_entries().is_multiple_of(TABLE_ENTRIES_PER_STEP),
    "a point of the table is left out"
);
/// The sections of the AIR that each step folds, in order: the first section of a step, and
/// the one after its last.
///
/// A section is cheap or costly, and a step has the budget of a transaction, so the cheap
/// sections share a step and the costly ones have a step to themselves.  The groups follow
/// the measured cost of each section; the tests of the program run every step under the
/// limit.
const AIR_PLAN: [(usize, usize); 4] = [(0, 12), (12, 16), (16, 20), (20, 24)];
const _: () = assert!(AIR_PLAN[AIR_PLAN.len() - 1].1 == solana_ed25519_pokos_air::EVAL_SECTIONS);

/// The steps of the AIR constraints: one for each group of sections.  The last also compares
/// the folded constraints with the quotient.
pub const AIR_STEPS: usize = AIR_PLAN.len();
/// The units of work, in the order they run: the steps that replay the transcript, the
/// periodic columns, the AIR constraints, and then the openings.  The first three kinds read
/// the claims of the proof alone, which are its first bytes, so they can run while the
/// openings are still being uploaded.
const UNITS: usize = PLAN_STEPS + PERIODIC_STEPS + AIR_STEPS + QUERY_STEPS + INPUT_BATCHES + ROUNDS;
const PERIODIC_FIRST: usize = PLAN_STEPS;
const AIR_FIRST: usize = PERIODIC_FIRST + PERIODIC_STEPS;
/// The first unit that reads the openings.
const OPENING_FIRST: usize = AIR_FIRST + AIR_STEPS;

/// How many units each step runs, one after the other.  A unit costs what its own decoding
/// and work cost, so the cheap neighbours share a step and the others have one to
/// themselves.  No step mixes units that read the claims alone with units that read the
/// openings.  The tests of the program run every step under the limit.
const UNITS_PER_STEP: [usize; 17] = [
    // The transcript, then the weights of the periodic columns together with the last of it.
    1, 1, 2, //
    2, 2, // the points of the table
    1, 1, 1, 1, // the AIR constraints
    // The openings: the queries, the Merkle checks of the input commitments and of the rounds.
    1, 1, 1, 1, 2, 1, 2, 1,
];

const fn total(sizes: &[usize]) -> usize {
    let mut sum = 0;
    let mut i = 0;
    while i < sizes.len() {
        sum += sizes[i];
        i += 1;
    }
    sum
}
const _: () = assert!(total(&UNITS_PER_STEP) == UNITS);

/// The step that runs `unit`.
const fn step_of(unit: usize) -> usize {
    let (mut step, mut end) = (0, UNITS_PER_STEP[0]);
    while unit >= end {
        step += 1;
        end += UNITS_PER_STEP[step];
    }
    step
}

/// The leading steps that read the claims of the proof alone, which are the first
/// `proof::claims_len` bytes of the proof.  The steps from here on need the whole proof.
pub const CLAIMS_STEPS: usize = step_of(OPENING_FIRST);
const _: () = assert!(
    step_of(OPENING_FIRST - 1) < CLAIMS_STEPS,
    "a step mixes both kinds"
);
/// The step that compares the folded AIR constraints with the quotient.
pub const AIR_FINAL_STEP: usize = step_of(OPENING_FIRST - 1);

/// All the steps this module runs.
pub const STEPS: usize = UNITS_PER_STEP.len();

const _: () = assert!(ROUNDS <= scratch::MAX_ROUNDS);

/// Why a step failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The proof does not decode, or is not the shape of a proof of the program.
    Malformed,
    /// The proof does not verify.
    Rejected,
    /// The scratch area is too small, or holds what no step writes.
    Scratch,
    /// The step is not a step of the verification.
    NoSuchStep,
}

type Folding = TwoAdicFriFoldingForMmcs<Val, ValMmcs>;
fn extra_query_index_bits(folding: &Folding) -> usize {
    <Folding as FriFoldingStrategy<Val, Challenge>>::extra_query_index_bits(folding)
}

type Fri = p3_fri::FriProof<Challenge, ChallengeMmcs, Val, Vec<BatchMultiOpening<Val, ValMmcs>>>;

/// A proof, decoded and checked for shape, with what the steps derive from it.
struct Prepared {
    config: SeedChainStarkConfig,
    proof: SeedChainStarkProof,
    public_values: [Val; solana_ed25519_pokos_air::PUBLIC_VALUE_COUNT],
    geometry: Geometry,
}

impl Prepared {
    #[inline(never)]
    fn new(
        commit_of_seed: &[u8; 64],
        public_key: &[u8; 32],
        context: &[u8; 32],
        proof: &[u8],
        need: Need,
    ) -> Result<Box<Self>, Error> {
        let proof = decode_parts(proof, need).ok_or(Error::Malformed)?;
        let config = setup_config(context);
        let public_values =
            solana_ed25519_pokos_air::public_values_from_statement(commit_of_seed, public_key);
        let geometry = geometry(&config, &proof, &public_values).map_err(|_| Error::Malformed)?;
        Ok(Box::new(Self {
            config,
            proof,
            public_values,
            geometry,
        }))
    }

    fn fri(&self) -> &Fri {
        &self.proof.opening_proof.1
    }

    /// The claims at `zeta`, with the random codewords' values joined to each opening.
    fn claims(&self, zeta: Challenge, num_queries: usize) -> Result<Claims, Error> {
        let mut claims = claims(&self.proof, &self.geometry, zeta).map_err(|_| Error::Rejected)?;
        join_random_codewords(&mut claims, &self.proof.opening_proof.0, num_queries)?;
        Ok(claims)
    }
}

/// Joins to each opening the values of the random codewords that hide it.
///
/// This is what `HidingFriPcs::verify_with_preprocessing` does before it hands the claims
/// to the opening argument, with the same shape checks.
fn join_random_codewords(
    claims: &mut Claims,
    random: &[Vec<Vec<Vec<Challenge>>>],
    num_queries: usize,
) -> Result<(), Error> {
    if random.len() != claims.len() {
        return Err(Error::Malformed);
    }
    for (claim, random_round) in claims.iter_mut().zip(random) {
        if random_round.len() != claim.matrices.len() {
            return Err(Error::Malformed);
        }
        for (matrix, random_matrix) in claim.matrices.iter_mut().zip(random_round) {
            // The mask must outnumber what the queries and the openings reveal.
            let budget = (4 * matrix.points.len().max(1) + num_queries) * 2;
            if matrix.domain.size() / 2 < budget || random_matrix.len() != matrix.points.len() {
                return Err(Error::Malformed);
            }
            for (point, random_point) in matrix.points.iter_mut().zip(random_matrix) {
                if random_point.len() != crate::config::NUM_RANDOM_CODEWORDS {
                    return Err(Error::Malformed);
                }
                point.values.extend(random_point);
            }
        }
    }
    Ok(())
}

/// The folding schedule and heights that the claims fix.
struct Schedule {
    log_arities: Vec<usize>,
    log_global_max_height: usize,
    log_final_height: usize,
}

fn schedule(claims: &Claims, params: &FriParameters<ChallengeMmcs>) -> Result<Schedule, Error> {
    let mut heights: Vec<usize> = claims
        .iter()
        .flat_map(|CommitmentOpening { matrices, .. }| {
            matrices.iter().map(|MatrixOpening { domain, .. }| {
                log2_strict_usize(domain.size()) + params.log_blowup
            })
        })
        .collect();
    heights.sort_unstable_by(|a, b| b.cmp(a));
    heights.dedup();
    let log_global_max_height = *heights.first().ok_or(Error::Malformed)?;
    if log_global_max_height > Val::TWO_ADICITY {
        return Err(Error::Malformed);
    }
    let log_final_height = params.log_blowup + params.log_final_poly_len;
    let log_arities = fold_schedule(&heights, log_final_height, params.max_log_arity);
    if log_arities.len() != ROUNDS {
        return Err(Error::Malformed);
    }
    Ok(Schedule {
        log_arities,
        log_global_max_height,
        log_final_height,
    })
}

/// Checks the counts of the proof's FRI part.  The lengths inside the openings are checked by
/// the steps that read them.
fn check_fri_shape(fri: &Fri, params: &FriParameters<ChallengeMmcs>) -> Result<(), Error> {
    if fri.commit_phase_openings.len() != ROUNDS
        || fri.commit_phase_commits.len() != ROUNDS
        || fri.input_openings.len() != INPUT_BATCHES
        || fri.final_poly.len() != params.final_poly_len()
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// Runs step `step` of the verification of the proof `proof` of the statement.
///
/// `scratch` is the area the steps share, of at least [`scratch::LEN`] bytes.
///
/// The proof verifies only if every step from `0` to `STEPS - 1` returned `Ok` in that order.
/// A step relies on what the earlier ones checked and left in `scratch` without checking it
/// again, so the caller must make sure that:
///
/// - the steps run in order, each once, and a step runs only after the one before it
///   succeeded;
/// - every step is given the same statement and context;
/// - a byte of `proof` never changes once a step has read it, and a step from
///   [`CLAIMS_STEPS`] on is given the whole proof;
/// - nothing but this function writes `scratch` between the steps.
///
/// A caller that breaks any of these can accept a proof that does not verify.
pub fn run(
    commit_of_seed: &[u8; 64],
    public_key: &[u8; 32],
    context: &[u8; 32],
    proof: &[u8],
    scratch: &mut [u8],
    step: usize,
) -> Result<(), Error> {
    let size = *UNITS_PER_STEP.get(step).ok_or(Error::NoSuchStep)?;
    let first: usize = UNITS_PER_STEP[..step].iter().sum();
    for unit in first..first + size {
        run_unit(commit_of_seed, public_key, context, proof, scratch, unit)?;
    }
    Ok(())
}

/// Runs one unit of work.
fn run_unit(
    commit_of_seed: &[u8; 64],
    public_key: &[u8; 32],
    context: &[u8; 32],
    proof: &[u8],
    scratch: &mut [u8],
    unit: usize,
) -> Result<(), Error> {
    if (PERIODIC_FIRST..AIR_FIRST).contains(&unit) {
        return periodic_step(context, scratch, unit - PERIODIC_FIRST);
    }
    if unit < OPENING_FIRST {
        let prepared = Prepared::new(commit_of_seed, public_key, context, proof, Need::Claims)?;
        return match unit {
            0 => plan_stark(&prepared, context, scratch),
            1 => plan_pcs(&prepared, scratch),
            2 => plan_fri(&prepared, scratch),
            _ => air_step(&prepared, scratch, unit - AIR_FIRST),
        };
    }

    let opening = Opening::of(unit - OPENING_FIRST).ok_or(Error::NoSuchStep)?;
    let prepared = Prepared::new(commit_of_seed, public_key, context, proof, opening.need())?;
    match opening {
        Opening::Queries(queries_of_unit) => queries(&prepared, scratch, queries_of_unit),
        Opening::InputBatch(batch) => input_merkle(&prepared, scratch, batch),
        Opening::Round(round) => round_merkle(&prepared, scratch, round),
    }
}

/// A unit that reads the openings, and what of them it reads.
enum Opening {
    /// The arithmetic of these queries.
    Queries(core::ops::Range<usize>),
    /// The Merkle check of this input commitment.
    InputBatch(usize),
    /// The Merkle check of this folding round.
    Round(usize),
}

impl Opening {
    /// The `index`-th unit that reads the openings.
    fn of(index: usize) -> Option<Self> {
        const INPUTS: usize = QUERY_STEPS + INPUT_BATCHES;
        match index {
            i if i < QUERY_STEPS => {
                let first = i * QUERIES_PER_STEP;
                Some(Self::Queries(
                    first..(first + QUERIES_PER_STEP).min(NUM_QUERIES),
                ))
            }
            i if i < INPUTS => Some(Self::InputBatch(i - QUERY_STEPS)),
            i if i < INPUTS + ROUNDS => Some(Self::Round(i - INPUTS)),
            _ => None,
        }
    }

    /// The parts of the proof the unit decodes.
    fn need(&self) -> Need {
        match self {
            Self::Queries(range) => Need::Queries {
                first: range.start,
                end: range.end,
            },
            Self::InputBatch(batch) => Need::InputBatch(*batch),
            Self::Round(round) => Need::Round(*round),
        }
    }
}

/// Unit `0`: replays the transcript of the STARK, as `p3_uni_stark::verify` does, up to the
/// hand-over to the polynomial commitment scheme.  It saves the two challenges of the STARK
/// and the state of the challenger at the hand-over.
#[inline(never)]
fn plan_stark(prepared: &Prepared, context: &[u8; 32], scratch: &mut [u8]) -> Result<(), Error> {
    let Prepared {
        proof,
        public_values,
        config,
        ..
    } = prepared;
    let (mut challenger, handle) = initial_challenger(context);
    let mut transcript = StarkVerifierTranscript::<_, Val, Challenge>::new(
        &mut challenger,
        stark_shape(config, proof),
    );
    let alpha_stark = transcript
        .constraint_phase(proof.commitments.trace.clone(), None, public_values)
        .map_err(|_| Error::Rejected)?;
    let zeta = transcript
        .ood_phase(
            proof.commitments.quotient_chunks.clone(),
            proof.commitments.random.clone(),
            proof.ood_pow_witness,
        )
        .map_err(|_| Error::Rejected)?;
    // The claims check that zeta is a point the opening can be made at.
    prepared.claims(zeta, settings::NUM_QUERIES)?;
    let saved = transcript.delegate(|_| write_snapshot(scratch, Snapshot::Stark, &handle));
    transcript.finish();
    saved?;
    write_challenge(scratch, Slot::Zeta, &zeta)?;
    write_challenge(scratch, Slot::AlphaStark, &alpha_stark)
}

/// Unit `1`: the transcript of the polynomial commitment scheme, which replays the claimed
/// values and draws the challenge that batches them.
#[inline(never)]
fn plan_pcs(prepared: &Prepared, scratch: &mut [u8]) -> Result<(), Error> {
    let mmcs = val_mmcs(Gate::none());
    let params = fri_parameters(&mmcs);
    let zeta = read_challenge(scratch, Slot::Zeta)?;
    let claims = prepared.claims(zeta, params.num_queries)?;
    let fri = prepared.fri();
    check_fri_shape(fri, &params)?;

    let handle = read_snapshot(scratch, Snapshot::Stark)?;
    let mut challenger = Challenger::new(handle.shared());
    let mut transcript = PcsVerifierTranscript::<Challenger, Val, Challenge>::new(
        &mut challenger,
        PcsShape::from_claims(&params, &claims),
    );
    transcript
        .claimed_openings(&claims)
        .map_err(|_| Error::Rejected)?;
    let alpha = transcript
        .batch_phase(Some(fri.batch_pow_witness))
        .map_err(|_| Error::Rejected)?;
    let saved = transcript.delegate(|_| write_snapshot(scratch, Snapshot::Pcs, &handle));
    transcript.finish();
    saved?;
    write_challenge(scratch, Slot::Alpha, &alpha)
}

/// Unit `2`: the transcript of FRI, which draws the folding challenges and the indices of
/// the queries.
#[inline(never)]
fn plan_fri(prepared: &Prepared, scratch: &mut [u8]) -> Result<(), Error> {
    let mmcs = val_mmcs(Gate::none());
    let params = fri_parameters(&mmcs);
    let zeta = read_challenge(scratch, Slot::Zeta)?;
    let claims = prepared.claims(zeta, params.num_queries)?;
    let schedule = schedule(&claims, &params)?;
    let fri = prepared.fri();
    check_fri_shape(fri, &params)?;

    let handle = read_snapshot(scratch, Snapshot::Pcs)?;
    let mut challenger = Challenger::new(handle);
    let folding: Folding = TwoAdicFriFolding(core::marker::PhantomData);
    let mut transcript = VerifierTranscript::<Challenger, Val, Challenge>::new(
        &mut challenger,
        FriShape::with_schedule(
            &params,
            schedule.log_arities.clone(),
            schedule.log_global_max_height + extra_query_index_bits(&folding),
        ),
    );
    let betas = transcript
        .commit_rounds(&fri.commit_phase_commits, &fri.commit_pow_witnesses)
        .map_err(|_| Error::Rejected)?;
    let indices = transcript
        .query_phase(&fri.final_poly, Some(fri.query_pow_witness))
        .map_err(|_| Error::Rejected)?;
    transcript.finish();
    write_folding(scratch, &betas, &indices)
}

/// The setup every opening unit shares: the claims and the schedule, and the plan.
#[inline(never)]
fn resume(
    prepared: &Prepared,
    scratch: &[u8],
    params: &FriParameters<ChallengeMmcs>,
) -> Result<(Plan, Claims, Schedule), Error> {
    let plan = Plan::read(scratch, ROUNDS)?;
    let claims = prepared.claims(plan.zeta, params.num_queries)?;
    let schedule = schedule(&claims, params)?;
    Ok((plan, claims, schedule))
}

/// The arithmetic of the queries `queries`.
///
/// It reduces the rows that each query opened to one value for each height, folds them down
/// the rounds, and compares the result with the final polynomial.  The rows it reconstructs
/// on the way are saved, for the Merkle checks of the rounds to authenticate.
#[inline(never)]
fn queries(
    prepared: &Prepared,
    scratch: &mut [u8],
    queries: core::ops::Range<usize>,
) -> Result<(), Error> {
    // The Merkle checks are other steps' work.
    let mmcs = val_mmcs(Gate::none());
    let params = fri_parameters(&mmcs);
    let (plan, claims, schedule) = resume(prepared, scratch, &params)?;
    let fri = prepared.fri();
    if fri
        .input_openings
        .iter()
        .any(|batch| batch.opened_values.len() != NUM_QUERIES)
        || fri
            .commit_phase_openings
            .iter()
            .any(|step| step.sibling_values.len() != NUM_QUERIES)
    {
        return Err(Error::Malformed);
    }

    for query in queries {
        // The openings of this query alone.  Their proofs are not read, as no check runs.
        let own_openings: Vec<BatchMultiOpening<Val, ValMmcs>> = fri
            .input_openings
            .iter()
            .map(|batch| BatchMultiOpening {
                opened_values: vec![batch.opened_values[query].clone()],
                opening_proof: (
                    Vec::new(),
                    PrunedMerklePaths {
                        sibling_hashes: Vec::new(),
                    },
                ),
            })
            .collect();
        let index = plan.indices[query];
        let reduced = open_inputs(
            &params,
            schedule.log_global_max_height,
            &[index],
            &own_openings,
            plan.alpha,
            &mmcs,
            &claims,
        )
        .map_err(|_| Error::Rejected)?
        .pop()
        .ok_or(Error::Rejected)?;

        let folding: Folding = TwoAdicFriFolding(core::marker::PhantomData);
        let mut domain_index = index >> extra_query_index_bits(&folding);
        let mut group_indices = vec![Vec::new(); ROUNDS];
        let mut rows = vec![Vec::new(); ROUNDS];
        let folded = fold_query::<Folding, Val, Challenge, ChallengeMmcs>(
            &folding,
            query,
            &mut domain_index,
            &plan.betas,
            &schedule.log_arities,
            &fri.commit_phase_openings,
            reduced,
            schedule.log_global_max_height,
            schedule.log_final_height,
            &mut group_indices,
            &mut rows,
        )
        .map_err(|_| Error::Rejected)?;

        // The folded value must be the final polynomial's value at the query's point.
        let x = Val::two_adic_generator(schedule.log_global_max_height)
            .exp_u64(reverse_bits_len(domain_index, schedule.log_global_max_height) as u64);
        let expected: Challenge = fri.final_poly.iter().copied().horner(x);
        if expected != folded {
            return Err(Error::Rejected);
        }

        for round in 0..ROUNDS {
            let group_index = *group_indices[round].first().ok_or(Error::Rejected)?;
            let row = rows[round]
                .first()
                .and_then(|matrices: &Vec<Vec<Challenge>>| matrices.first())
                .ok_or(Error::Rejected)?;
            scratch::write_row(scratch, query, round, group_index, row)?;
        }
    }
    Ok(())
}

/// The Merkle multi-proof of the input commitment `batch`.
#[inline(never)]
fn input_merkle(prepared: &Prepared, scratch: &[u8], batch: usize) -> Result<(), Error> {
    let mmcs = val_mmcs(Gate::all());
    let params = fri_parameters(&mmcs);
    let (plan, claims, schedule) = resume(prepared, scratch, &params)?;
    let opening = &prepared.fri().input_openings[batch];
    let claim = &claims[batch];

    let heights: Vec<usize> = claim
        .matrices
        .iter()
        .map(|matrix| matrix.domain.size() << params.log_blowup)
        .collect();
    let dimensions: Vec<Dimensions> = heights
        .iter()
        .zip(&claim.matrices)
        .map(|(&height, matrix)| {
            let first = matrix.points.first().ok_or(Error::Malformed)?;
            Ok(Dimensions {
                width: first.values.len(),
                height,
            })
        })
        .collect::<Result<_, Error>>()?;
    if opening
        .opened_values
        .iter()
        .any(|row| row.len() != claim.matrices.len())
    {
        return Err(Error::Malformed);
    }
    let tallest = *heights.iter().max().ok_or(Error::Malformed)?;
    let bits_reduced = schedule.log_global_max_height - log2_strict_usize(tallest);
    let indices: Vec<usize> = plan
        .indices
        .iter()
        .map(|&index| index >> bits_reduced)
        .collect();
    mmcs.verify_multi_batch(
        &claim.commitment,
        &dimensions,
        &indices,
        &opening.opened_values,
        &opening.opening_proof,
    )
    .map_err(|_| Error::Rejected)
}

/// The Merkle multi-proof of the commitment of folding round `round`.
#[inline(never)]
fn round_merkle(prepared: &Prepared, scratch: &[u8], round: usize) -> Result<(), Error> {
    let mmcs = val_mmcs(Gate::all());
    let params = fri_parameters(&mmcs);
    let (_, _, schedule) = resume(prepared, scratch, &params)?;
    let fri = prepared.fri();

    let log_before: usize =
        schedule.log_global_max_height - schedule.log_arities[..round].iter().sum::<usize>();
    let log_arity = schedule.log_arities[round];
    let dimensions = [Dimensions {
        width: 1 << log_arity,
        height: 1 << (log_before - log_arity),
    }];
    let mut group_indices = Vec::with_capacity(NUM_QUERIES);
    let mut rows = Vec::with_capacity(NUM_QUERIES);
    for query in 0..NUM_QUERIES {
        let (group_index, row) = scratch::read_row(scratch, query, round, 1 << log_arity)?;
        group_indices.push(group_index);
        rows.push(vec![row]);
    }
    params
        .mmcs
        .verify_multi_batch(
            &fri.commit_phase_commits[round],
            &dimensions,
            &group_indices,
            &rows,
            &fri.commit_phase_openings[round].opening_proof,
        )
        .map_err(|_| Error::Rejected)
}

/// Evaluates the periodic columns at `zeta`: the weights first, then the points of the table.
#[inline(never)]
fn periodic_step(context: &[u8; 32], scratch: &mut [u8], step: usize) -> Result<(), Error> {
    if step == 0 {
        // The weights, and with them the columns before the table.
        let zeta = read_challenge(scratch, Slot::Zeta)?;
        let config = setup_config(context);
        let domain = <crate::config::Pcs as p3_commit::Pcs<Challenge, Challenger>>::
            natural_domain_for_degree(config.pcs(), solana_ed25519_pokos_air::TRACE_ROWS);
        let weights = periodic::weights(domain.shift(), zeta).ok_or(Error::Rejected)?;
        scratch::write_weights(scratch, &weights)?;
        for (column, value) in periodic::sparse_values(scratch::weight_bytes(scratch)?)
            .iter()
            .enumerate()
        {
            scratch::write_periodic(scratch, column, value)?;
        }
        return Ok(());
    }
    let first = (step - 1) * TABLE_ENTRIES_PER_STEP;
    let values = periodic::table_values(
        scratch::weight_bytes(scratch)?,
        first..first + TABLE_ENTRIES_PER_STEP,
    );
    for (column, value) in values {
        scratch::write_periodic(scratch, column, &value)?;
    }
    Ok(())
}

/// Folds the constraints of a group of sections of the AIR into the
/// accumulator, and in the last step compares the accumulator with the quotient.
#[inline(never)]
fn air_step(prepared: &Prepared, scratch: &mut [u8], step: usize) -> Result<(), Error> {
    let periodic = scratch::read_periodics(scratch)?;
    let inputs = air::Inputs {
        proof: &prepared.proof,
        geometry: &prepared.geometry,
        public_values: &prepared.public_values,
        periodic: &periodic,
        zeta: read_challenge(scratch, Slot::Zeta)?,
        alpha: read_challenge(scratch, Slot::AlphaStark)?,
    };
    let accumulator = if step == 0 {
        air::start()
    } else {
        read_challenge(scratch, Slot::Accumulator)?
    };
    let &(first, end) = AIR_PLAN.get(step).ok_or(Error::NoSuchStep)?;
    let accumulator =
        air::eval_sections(&inputs, accumulator, first..end).map_err(|_| Error::Malformed)?;
    if step + 1 == AIR_PLAN.len() {
        return air::finish(&inputs, accumulator).map_err(|_| Error::Rejected);
    }
    write_challenge(scratch, Slot::Accumulator, &accumulator)
}
