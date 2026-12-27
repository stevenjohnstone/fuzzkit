use crate::store::SqliteStore;
use libafl::corpus::{Corpus, CorpusId};
use libafl::executors::{Executor, ExitKind, HasObservers};
use libafl::inputs::{BytesInput, HasTargetBytes};
use libafl::observers::{MapObserver, ObserversTuple};
use libafl::stages::{Restartable, Stage};
use libafl::state::{HasCorpus, HasCurrentTestcase, HasExecutions};
use libafl::{Error, HasMetadata};
use libafl_bolts::tuples::{Handle, MatchNameRef};
use libafl_bolts::{AsSlice, Named};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::marker::PhantomData;
use std::path::PathBuf;

/// Fast 64-bit FNV-1a hash of the classified edge coverage map.
#[inline]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Zero-allocation 64-bit FNV-1a hash directly over a `MapObserver<Entry = u8>`.
#[inline]
pub fn fnv1a64_map<O: MapObserver<Entry = u8> + ?Sized>(map: &O) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let len = map.len();
    for i in 0..len {
        h ^= map.get(i) as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceHashMetadata {
    pub trace_hash: u64,
    pub active_edges: usize,
    pub unstable_edges: usize,
}
libafl_bolts::impl_serdeany!(TraceHashMetadata);

#[inline]
pub(crate) fn next_pow2(n: usize) -> usize {
    if n <= 1 {
        1
    } else {
        n.next_power_of_two()
    }
}

#[inline]
pub(crate) fn trim_step_bounds(payload_len: usize) -> (usize, usize) {
    let start = next_pow2(payload_len / 16).max(1);
    let end = (payload_len / 1024).max(1);
    (start, end.min(start))
}

/// AFL++-style power-of-two chunk removal trimming stage.
/// Runs once per locally calibrated, stable testcase right after `FastCalibrationStage`.
pub struct TrimStage<C, O> {
    observer_handle: Handle<C>,
    trimmed: HashSet<CorpusId>,
    header_bytes: usize,
    enabled: bool,
    max_steps: usize,
    build_id: i64,
    db_path: PathBuf,
    store: Option<SqliteStore>,
    _phantom: PhantomData<O>,
}

impl<C, O> TrimStage<C, O> {
    pub fn new(
        observer_handle: Handle<C>,
        header_bytes: usize,
        enabled: bool,
        max_steps: usize,
        build_id: i64,
        db_path: PathBuf,
    ) -> Self {
        Self {
            observer_handle,
            trimmed: HashSet::new(),
            header_bytes,
            enabled,
            max_steps,
            build_id,
            db_path,
            store: None,
            _phantom: PhantomData,
        }
    }
}

impl<C, O, S> Restartable<S> for TrimStage<C, O> {
    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        Ok(true)
    }

    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        Ok(())
    }
}

impl<C, E, EM, O, S, Z> Stage<E, EM, S, Z> for TrimStage<C, O>
where
    C: AsRef<O> + Named,
    E: Executor<EM, BytesInput, S, Z> + HasObservers,
    E::Observers: MatchNameRef + ObserversTuple<BytesInput, S>,
    O: MapObserver<Entry = u8>,
    S: HasCorpus<BytesInput> + HasCurrentTestcase<BytesInput> + HasExecutions,
{
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        if !self.enabled {
            return Ok(());
        }
        let Some(cid) = *state.corpus().current() else {
            return Ok(());
        };
        if !self.trimmed.insert(cid) {
            return Ok(());
        }

        let (orig_bytes, orig_hash) = {
            let mut tc = state.current_testcase_mut()?;
            if tc.disabled() {
                return Ok(());
            }
            let Ok(meta) = tc.metadata::<TraceHashMetadata>() else {
                return Ok(());
            };
            if meta.unstable_edges > 0 {
                return Ok(());
            }
            let Some(inp) = tc.input() else {
                return Ok(());
            };
            let bytes = inp.target_bytes().as_slice().to_vec();
            if bytes.len() <= self.header_bytes + 4 {
                return Ok(());
            }
            (bytes, meta.trace_hash)
        };

        let mut hasher = Sha256::new();
        hasher.update(&orig_bytes);
        let orig_sha256: [u8; 32] = hasher.finalize().into();

        let orig_len = orig_bytes.len();
        let mut cur = orig_bytes;
        let payload_len = orig_len.saturating_sub(self.header_bytes);
        let (mut step, min_step) = trim_step_bounds(payload_len);
        let mut steps_done = 0usize;

        while step >= min_step && steps_done < self.max_steps {
            let mut pos = self.header_bytes;
            while pos < cur.len() && steps_done < self.max_steps {
                let end = (pos + step).min(cur.len());
                let remove_len = end - pos;
                if remove_len == 0 || cur.len().saturating_sub(remove_len) <= self.header_bytes {
                    break;
                }

                let mut cand = Vec::with_capacity(cur.len() - remove_len);
                cand.extend_from_slice(&cur[..pos]);
                cand.extend_from_slice(&cur[end..]);
                let cand_input = BytesInput::new(cand);

                executor.observers_mut().pre_exec_all(state, &cand_input)?;
                let exit_kind = executor.run_target(fuzzer, state, manager, &cand_input)?;
                executor
                    .observers_mut()
                    .post_exec_all(state, &cand_input, &exit_kind)?;
                *state.executions_mut() += 1;
                steps_done += 1;

                let matched = if matches!(exit_kind, ExitKind::Ok) {
                    executor
                        .observers()
                        .get(&self.observer_handle)
                        .map(|mw| fnv1a64_map(mw.as_ref()) == orig_hash)
                        .unwrap_or(false)
                } else {
                    false
                };

                if matched {
                    cur = cand_input.target_bytes().as_slice().to_vec();
                } else {
                    pos += step;
                }
            }
            if step == 1 {
                break;
            }
            step /= 2;
        }

        if cur.len() < orig_len {
            if let Ok(mut tc) = state.current_testcase_mut() {
                tc.set_input(BytesInput::new(cur.clone()));
            }
            if self.store.is_none() {
                self.store = SqliteStore::open(&self.db_path).ok();
            }
            if let Some(ref store) = self.store {
                let _ = store.replace_trimmed_blob(&orig_sha256, &cur, self.build_id, orig_hash);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a64_is_deterministic_and_sensitive() {
        let a = vec![0u8, 1, 0, 2, 4, 0, 8];
        let mut b = a.clone();
        assert_eq!(fnv1a64(&a), fnv1a64(&b));

        b[3] = 3;
        assert_ne!(fnv1a64(&a), fnv1a64(&b));

        let empty = fnv1a64(&[]);
        assert_eq!(empty, 0xcbf2_9ce4_8422_2325);
        assert_ne!(empty, fnv1a64(&[0]));
    }

    #[test]
    fn power_of_two_step_bounds() {
        assert_eq!(next_pow2(0), 1);
        assert_eq!(next_pow2(1), 1);
        assert_eq!(next_pow2(2), 2);
        assert_eq!(next_pow2(3), 4);
        assert_eq!(next_pow2(16), 16);
        assert_eq!(next_pow2(17), 32);

        // Small payload: 16 bytes -> start=1, end=1
        assert_eq!(trim_step_bounds(16), (1, 1));
        // Medium payload: 256 bytes -> 256/16=16, 256/1024=0->1
        assert_eq!(trim_step_bounds(256), (16, 1));
        // Non-power-of-two payload: 300 bytes -> 300/16=18 -> next_pow2=32, end=1
        assert_eq!(trim_step_bounds(300), (32, 1));
        // Large payload: 4096 bytes -> 4096/16=256, 4096/1024=4
        assert_eq!(trim_step_bounds(4096), (256, 4));
    }
}
