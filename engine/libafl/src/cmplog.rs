use crate::topology::ResolvedWorker;
use libafl::corpus::{Corpus, CorpusId};
use libafl::executors::forkserver::ForkserverExecutor;
use libafl::executors::{Executor, ExitKind, HasObservers, StdChildArgs};
use libafl::inputs::{BytesInput, HasTargetBytes};
use libafl::mutators::token_mutations::{I2SRandReplace, Tokens};
use libafl::mutators::{MutationResult, Mutator};
use libafl::observers::{CmpValues, CmpValuesMetadata, CmplogBytes, MapObserver, ObserversTuple};
use libafl::stages::{Restartable, Stage};
use libafl::state::{HasCorpus, HasCurrentTestcase, HasExecutions, HasMaxSize, HasRand};
use libafl::{Error, Evaluator, HasMetadata};
use libafl_bolts::fs::InputFile;
use libafl_bolts::rands::Rand;
use libafl_bolts::shmem::{ShMem, ShMemProvider, UnixShMem, UnixShMemProvider};
use libafl_bolts::tuples::{tuple_list, Handle, MatchNameRef};
use libafl_bolts::{AsSlice, AsSliceMut, InputLocation, Named, StdTargetArgs};
use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

// Exact AFL++ (2026) `struct cmp_map` ABI from `/AFLplusplus/include/cmplog.h`:
//   sizeof(struct cmp_header)     = 2
//   sizeof(struct cmp_operands)   = 72
//   sizeof(struct cmpfn_operands) = 72
//   sizeof(struct cmp_map)        = 151_519_232
//   off(headers)                  = 0           (65536 * 2)
//   off(log)                      = 131_072     (65536 * 32 * 72)
//   off(site_ids)                 = 151_126_016 (65536 * 4)
//   off(attributes)               = 151_388_160 (65536 * 2)
const CMP_MAP_W: usize = 65_536;
const CMP_MAP_H: usize = 32;
const CMP_MAP_RTN_H: usize = CMP_MAP_H / 2;
const CMP_OPERANDS_SIZE: usize = 72;
const OFF_HEADERS: usize = 0;
const OFF_LOG: usize = CMP_MAP_W * 2;
const OFF_SITE_IDS: usize = OFF_LOG + CMP_MAP_W * CMP_MAP_H * CMP_OPERANDS_SIZE;
const OFF_ATTRIBUTES: usize = OFF_SITE_IDS + CMP_MAP_W * 4;
const CMP_MAP_TOTAL_SIZE: usize = OFF_ATTRIBUTES + CMP_MAP_W * 2;

const MAX_CMP_VALUES_PER_INPUT: usize = 512;
const MAX_I2S_ITERS_PER_INPUT: usize = 64;
const MAX_HARVESTED_TOKENS: usize = 256;
const MAX_COLORIZE_PROBES: usize = 32;
const MAX_COLORIZE_INPUT_LEN: usize = 4096;

#[inline]
fn hash_cov_map<O: MapObserver<Entry = u8> + ?Sized>(map: &O) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let len = map.len();
    for i in 0..len {
        let v = map.get(i);
        if v != 0 {
            h ^= ((i as u64) << 8) | (v as u64);
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    h
}

/// Bounded binary-search Redqueen colorization: randomizes byte ranges that do
/// not alter the coverage bitmap hash so CmpLog / I2SRandReplace gets unique
/// operands instead of colliding on common bytes (`"`, `{`, spaces, zeroes).
fn colorize_input<C, E, EM, O, S, Z>(
    fuzzer: &mut Z,
    executor: &mut E,
    state: &mut S,
    manager: &mut EM,
    obs_handle: &Handle<C>,
    orig: &BytesInput,
) -> Result<BytesInput, Error>
where
    C: AsRef<O>,
    E: Executor<EM, BytesInput, S, Z> + HasObservers,
    E::Observers: ObserversTuple<BytesInput, S> + MatchNameRef,
    O: MapObserver<Entry = u8>,
    S: HasExecutions + HasRand,
{
    let orig_bytes = orig.target_bytes();
    let orig_slice = orig_bytes.as_slice();
    if orig_slice.len() < 2 || orig_slice.len() > MAX_COLORIZE_INPUT_LEN {
        return Ok(orig.clone());
    }

    // Measure baseline coverage hash.
    executor.observers_mut().pre_exec_all(state, orig)?;
    let ek = executor.run_target(fuzzer, state, manager, orig)?;
    executor.observers_mut().post_exec_all(state, orig, &ek)?;
    *state.executions_mut() += 1;
    if !matches!(ek, ExitKind::Ok) {
        return Ok(orig.clone());
    }
    let Some(base_hash) = executor.observers().get(obs_handle).map(|o| hash_cov_map(o.as_ref())) else {
        return Ok(orig.clone());
    };

    let mut work = orig_slice.to_vec();
    let mut ranges: Vec<(usize, usize)> = vec![(0, work.len())];
    let mut probes = 0usize;

    while let Some((start, end)) = ranges.pop() {
        if probes >= MAX_COLORIZE_PROBES || start >= end {
            break;
        }
        let saved = work[start..end].to_vec();
        for b in &mut work[start..end] {
            let mut r = (state.rand_mut().next() & 0xff) as u8;
            if r == *b {
                r = r.wrapping_add(1);
            }
            *b = r;
        }

        let cand = BytesInput::new(work.clone());
        executor.observers_mut().pre_exec_all(state, &cand)?;
        let ek = executor.run_target(fuzzer, state, manager, &cand)?;
        executor.observers_mut().post_exec_all(state, &cand, &ek)?;
        *state.executions_mut() += 1;
        probes += 1;

        let same = matches!(ek, ExitKind::Ok)
            && executor
                .observers()
                .get(obs_handle)
                .map(|o| hash_cov_map(o.as_ref()))
                == Some(base_hash);

        if !same {
            work[start..end].copy_from_slice(&saved);
            if end - start > 1 {
                let mid = start + (end - start) / 2;
                ranges.push((mid, end));
                ranges.push((start, mid));
            }
        }
    }

    Ok(BytesInput::new(work))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DecodedHeader {
    hits: usize,
    shape_bytes: usize,
    is_rtn: bool,
}

#[inline]
fn decode_header(raw: u16) -> DecodedHeader {
    let hits = (raw & 0x3f) as usize;
    let shape = ((raw >> 6) & 0x1f) as usize;
    let is_rtn = ((raw >> 11) & 1) != 0;
    DecodedHeader {
        hits,
        shape_bytes: shape + 1,
        is_rtn,
    }
}

fn parse_cmp_map(
    buf: &[u8],
    out_cmps: &mut Vec<CmpValues>,
    out_tokens: &mut Vec<Vec<u8>>,
    max_cmps: usize,
) {
    if buf.len() < CMP_MAP_TOTAL_SIZE {
        return;
    }

    for key in 0..CMP_MAP_W {
        let h_off = OFF_HEADERS + key * 2;
        let raw_h = u16::from_ne_bytes([buf[h_off], buf[h_off + 1]]);
        if raw_h == 0 {
            continue;
        }
        let hdr = decode_header(raw_h);
        if hdr.hits == 0 {
            continue;
        }

        let row_base = OFF_LOG + key * CMP_MAP_H * CMP_OPERANDS_SIZE;
        if hdr.is_rtn {
            let count = hdr.hits.min(CMP_MAP_RTN_H);
            for slot in 0..count {
                if out_cmps.len() >= max_cmps {
                    return;
                }
                let off = row_base + slot * CMP_OPERANDS_SIZE;
                let mut v0 = [0u8; 32];
                let mut v1 = [0u8; 32];
                v0.copy_from_slice(&buf[off..off + 32]);
                v1.copy_from_slice(&buf[off + 32..off + 64]);
                let v0_len = buf[off + 64].min(32);
                let v1_len = buf[off + 65].min(32);
                if v0_len == 0 || v1_len == 0 {
                    continue;
                }
                let s0 = &v0[..v0_len as usize];
                let s1 = &v1[..v1_len as usize];
                if s0 == s1 {
                    continue;
                }
                // Harvest short printable/structured RTN operands as dictionary tokens.
                if out_tokens.len() < 32 {
                    for s in [s0, s1] {
                        if s.len() >= 2 && s.len() <= 24 {
                            out_tokens.push(s.to_vec());
                        }
                    }
                }
                out_cmps.push(CmpValues::Bytes((
                    CmplogBytes::from_buf_and_len(v0, v0_len),
                    CmplogBytes::from_buf_and_len(v1, v1_len),
                )));
            }
        } else {
            let count = hdr.hits.min(CMP_MAP_H);
            for slot in 0..count {
                if out_cmps.len() >= max_cmps {
                    return;
                }
                let off = row_base + slot * CMP_OPERANDS_SIZE;
                let v0 = u64::from_ne_bytes(buf[off..off + 8].try_into().unwrap());
                let v1 = u64::from_ne_bytes(buf[off + 32..off + 40].try_into().unwrap());
                if v0 == v1 {
                    continue;
                }
                let val = match hdr.shape_bytes {
                    1 => CmpValues::U8((v0 as u8, v1 as u8, false)),
                    2 => CmpValues::U16((v0 as u16, v1 as u16, false)),
                    3..=4 => CmpValues::U32((v0 as u32, v1 as u32, false)),
                    _ => CmpValues::U64((v0, v1, false)),
                };
                out_cmps.push(val);
            }
        }
    }
}

struct CmpLogRunner<S> {
    executor: ForkserverExecutor<BytesInput, (), S, UnixShMem>,
    _cov_shmem: UnixShMem,
    cmplog_shmem: UnixShMem,
}

/// Optional AFL++ CmpLog tracing + Redqueen colorization + I2SRandReplace stage.
///
/// Active only on workers whose launch plan specifies `-c <cmplog_bin>`
/// (e.g., `oj-main` -> `fuzz.oj.cmplog`). No-op on all other workers.
pub struct CmpLogStage<C, O, S> {
    runner: Option<CmpLogRunner<S>>,
    observer_handle: Handle<C>,
    traced: HashSet<CorpusId>,
    harvested_tokens: HashSet<Vec<u8>>,
    mutator: I2SRandReplace,
    max_input_size: usize,
    total_traced: u64,
    total_cmps_found: u64,
    _phantom: std::marker::PhantomData<O>,
}

impl<C, O, S> CmpLogStage<C, O, S> {
    pub fn disabled(observer_handle: Handle<C>) -> Self {
        Self {
            runner: None,
            observer_handle,
            traced: HashSet::new(),
            harvested_tokens: HashSet::new(),
            mutator: I2SRandReplace::new(),
            max_input_size: usize::MAX,
            total_traced: 0,
            total_cmps_found: 0,
            _phantom: std::marker::PhantomData,
        }
    }

    pub fn try_new(w: &ResolvedWorker, observer_handle: Handle<C>) -> Self {
        let Some(ref cmplog_bin) = w.cmplog_bin else {
            return Self::disabled(observer_handle);
        };
        if !cmplog_bin.exists() {
            eprintln!(
                "[fuzzkit-libafl] cmplog binary missing for {}: {}",
                w.id,
                cmplog_bin.display()
            );
            return Self::disabled(observer_handle);
        }

        match Self::spawn_runner(w, cmplog_bin) {
            Ok(runner) => {
                eprintln!(
                    "[fuzzkit-libafl] worker={} cmplog+colorization enabled ({})",
                    w.id,
                    cmplog_bin.display()
                );
                Self {
                    runner: Some(runner),
                    observer_handle,
                    traced: HashSet::new(),
                    harvested_tokens: HashSet::new(),
                    mutator: I2SRandReplace::new(),
                    max_input_size: w.max_input_size,
                    total_traced: 0,
                    total_cmps_found: 0,
                    _phantom: std::marker::PhantomData,
                }
            }
            Err(e) => {
                eprintln!(
                    "[fuzzkit-libafl] worker={} cmplog init failed (continuing without cmplog): {}",
                    w.id, e
                );
                Self::disabled(observer_handle)
            }
        }
    }

    fn spawn_runner(w: &ResolvedWorker, cmplog_bin: &Path) -> Result<CmpLogRunner<S>, Error> {
        let mut shmem_prov = UnixShMemProvider::new()?;
        let cov_shmem = shmem_prov.new_shmem(w.map_size)?;
        let mut cmplog_shmem = shmem_prov.new_shmem(CMP_MAP_TOTAL_SIZE)?;
        // Zero headers + site_ids upfront.
        {
            let buf = cmplog_shmem.as_slice_mut();
            buf[OFF_HEADERS..OFF_LOG].fill(0);
            buf[OFF_SITE_IDS..OFF_ATTRIBUTES].fill(0);
        }

        let cov_id = cov_shmem.id().to_string();
        let cmplog_id = cmplog_shmem.id().to_string();

        let shm_base = if Path::new("/dev/shm").is_dir() {
            Path::new("/dev/shm")
        } else {
            Path::new("/tmp")
        };
        let cur_input_path = shm_base.join(format!(
            "fuzzkit_cmplog_input_{}_{}",
            w.id,
            std::process::id()
        ));
        let cur_input_file = InputFile::create(&cur_input_path)?;

        let args = if w.target_cmd.len() > 1 {
            &w.target_cmd[1..]
        } else {
            &[]
        };

        let mut env_pairs: Vec<(String, String)> = w
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        env_pairs.push(("__AFL_SHM_ID".to_string(), cov_id));
        env_pairs.push(("__AFL_CMPLOG_SHM_ID".to_string(), cmplog_id));

        let mut exec_builder = ForkserverExecutor::builder()
            .program(cmplog_bin)
            .args(args)
            .envs(env_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .input(InputLocation::StdIn {
                input_file: Some(cur_input_file),
            })
            .coverage_map_size(w.map_size)
            .min_input_size(0)
            .max_input_size(w.max_input_size)
            .timeout(Duration::from_millis(w.timeout_ms.min(500)))
            .is_persistent(w.is_persistent)
            .kill_signal(nix::sys::signal::Signal::SIGKILL);

        if w.is_persistent {
            exec_builder = exec_builder.shmem_provider(&mut shmem_prov);
        }

        let executor = exec_builder.build(tuple_list!())?;
        Ok(CmpLogRunner {
            executor,
            _cov_shmem: cov_shmem,
            cmplog_shmem,
        })
    }
}

impl<C, O, S> Named for CmpLogStage<C, O, S> {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("CmpLogStage");
        &NAME
    }
}

impl<C, O, S> Restartable<S> for CmpLogStage<C, O, S> {
    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        Ok(true)
    }

    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        Ok(())
    }
}

impl<C, E, EM, O, S, Z> Stage<E, EM, S, Z> for CmpLogStage<C, O, S>
where
    C: AsRef<O>,
    E: Executor<EM, BytesInput, S, Z> + HasObservers,
    E::Observers: ObserversTuple<BytesInput, S> + MatchNameRef,
    O: MapObserver<Entry = u8>,
    S: HasCorpus<BytesInput>
        + HasCurrentTestcase<BytesInput>
        + HasExecutions
        + HasMetadata
        + HasRand
        + HasMaxSize,
    Z: Evaluator<E, EM, BytesInput, S> + libafl::inputs::ToTargetBytes<BytesInput>,
{
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        if self.runner.is_none() {
            return Ok(());
        }

        let Some(corpus_id) = state.corpus().current() else {
            return Ok(());
        };
        if !self.traced.insert(*corpus_id) {
            return Ok(());
        }

        let input = {
            let tc = state.current_testcase()?;
            match tc.input() {
                Some(inp) => inp.clone(),
                None => return Ok(()),
            }
        };
        if input.target_bytes().as_slice().is_empty() {
            return Ok(());
        }

        // Colorize non-coverage-affecting bytes before CmpLog tracing so I2S
        // replacements match uniquely without colliding on common bytes.
        let traced_input = colorize_input(
            fuzzer,
            executor,
            state,
            manager,
            &self.observer_handle,
            &input,
        )?;

        let Some(runner) = self.runner.as_mut() else {
            return Ok(());
        };

        // Zero only headers (128 KB) + site_ids (256 KB) before tracing.
        {
            let buf = runner.cmplog_shmem.as_slice_mut();
            buf[OFF_HEADERS..OFF_LOG].fill(0);
            buf[OFF_SITE_IDS..OFF_ATTRIBUTES].fill(0);
        }

        let _ = runner
            .executor
            .run_target(fuzzer, state, manager, &traced_input);

        let mut cmps = Vec::new();
        let mut new_tokens = Vec::new();
        parse_cmp_map(
            runner.cmplog_shmem.as_slice(),
            &mut cmps,
            &mut new_tokens,
            MAX_CMP_VALUES_PER_INPUT,
        );

        self.total_traced += 1;
        if cmps.is_empty() {
            return Ok(());
        }
        self.total_cmps_found += cmps.len() as u64;

        // Harvest newly seen RTN byte operands into the worker's Tokens dictionary.
        if !new_tokens.is_empty() && self.harvested_tokens.len() < MAX_HARVESTED_TOKENS {
            let mut to_add = Vec::new();
            for tok in new_tokens {
                if self.harvested_tokens.len() >= MAX_HARVESTED_TOKENS {
                    break;
                }
                if self.harvested_tokens.insert(tok.clone()) {
                    to_add.push(tok);
                }
            }
            if !to_add.is_empty() {
                let tokens = state.metadata_or_insert_with(Tokens::new);
                for tok in to_add {
                    tokens.add_token(&tok);
                }
            }
        }

        let num_iters = (cmps.len() * 2).clamp(8, MAX_I2S_ITERS_PER_INPUT);
        {
            let meta = state.metadata_or_insert_with(CmpValuesMetadata::new);
            meta.list = cmps;
        }

        for _ in 0..num_iters {
            let mut candidate = traced_input.clone();
            if let Ok(MutationResult::Mutated) = self.mutator.mutate(state, &mut candidate) {
                if candidate.target_bytes().as_slice().len() <= self.max_input_size {
                    let _ = fuzzer.evaluate_input(state, executor, manager, &candidate)?;
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_and_parse_ins_and_rtn() {
        let mut buf = vec![0u8; CMP_MAP_TOTAL_SIZE];

        // Entry 0: INS, hits=1, shape=3 (4 bytes = u32), type=0
        let raw_h0: u16 = 1 | (3 << 6) | (0 << 11);
        buf[0..2].copy_from_slice(&raw_h0.to_ne_bytes());
        let off0 = OFF_LOG;
        buf[off0..off0 + 8].copy_from_slice(&0x12345678u64.to_ne_bytes());
        buf[off0 + 32..off0 + 40].copy_from_slice(&0xdeadbeefu64.to_ne_bytes());

        // Entry 1: RTN, hits=1, shape=3, type=1, "foo" vs "Infinity"
        let raw_h1: u16 = 1 | (3 << 6) | (1 << 11);
        buf[2..4].copy_from_slice(&raw_h1.to_ne_bytes());
        let off1 = OFF_LOG + CMP_MAP_H * CMP_OPERANDS_SIZE;
        buf[off1..off1 + 3].copy_from_slice(b"foo");
        buf[off1 + 32..off1 + 40].copy_from_slice(b"Infinity");
        buf[off1 + 64] = 3;
        buf[off1 + 65] = 8;

        let mut cmps = Vec::new();
        let mut toks = Vec::new();
        parse_cmp_map(&buf, &mut cmps, &mut toks, 64);

        assert_eq!(cmps.len(), 2);
        assert_eq!(cmps[0], CmpValues::U32((0x12345678, 0xdeadbeef, false)));
        match &cmps[1] {
            CmpValues::Bytes((a, b)) => {
                assert_eq!(a.as_slice(), b"foo");
                assert_eq!(b.as_slice(), b"Infinity");
            }
            other => panic!("expected Bytes, got {other:?}"),
        }
        assert!(toks.contains(&b"Infinity".to_vec()));
    }
}
