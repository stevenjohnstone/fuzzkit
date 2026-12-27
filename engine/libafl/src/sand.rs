use crate::store::SqliteStore;
use libafl::corpus::{Corpus, CorpusId};
use libafl::inputs::{BytesInput, HasTargetBytes};
use libafl::stages::{Restartable, Stage};
use libafl::state::{HasCorpus, HasCurrentTestcase};
use libafl::Error;
use libafl_bolts::AsSlice;
use std::collections::HashSet;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// SAND-style secondary sanitizer replay stage (`aux_fuzzer` / `-w`).
/// Runs ONLY on newly discovered corpus entries (zero overhead on rejected mutations).
/// If `aux_bin` exits with a signal or non-zero crash status, records the crash
/// directly in `corpus.db` (`crashes` table).
pub struct AuxReplayStage {
    aux_bin: Option<PathBuf>,
    worker_id: String,
    fuzzer_id: String,
    build_id: i64,
    sync_group: String,
    db_path: PathBuf,
    replayed: HashSet<CorpusId>,
}

impl AuxReplayStage {
    pub fn new(
        aux_bin: Option<PathBuf>,
        worker_id: String,
        fuzzer_id: String,
        build_id: i64,
        sync_group: String,
        db_path: PathBuf,
    ) -> Self {
        Self {
            aux_bin,
            worker_id,
            fuzzer_id,
            build_id,
            sync_group,
            db_path,
            replayed: HashSet::new(),
        }
    }
}

impl<S> Restartable<S> for AuxReplayStage {
    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        Ok(true)
    }

    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        Ok(())
    }
}

impl<E, EM, S, Z> Stage<E, EM, S, Z> for AuxReplayStage
where
    S: HasCorpus<BytesInput> + HasCurrentTestcase<BytesInput>,
{
    fn perform(
        &mut self,
        _fuzzer: &mut Z,
        _executor: &mut E,
        state: &mut S,
        _manager: &mut EM,
    ) -> Result<(), Error> {
        let Some(ref aux_bin) = self.aux_bin else {
            return Ok(());
        };
        if !aux_bin.exists() {
            return Ok(());
        }
        let Some(cid) = *state.corpus().current() else {
            return Ok(());
        };
        if !self.replayed.insert(cid) {
            return Ok(());
        }
        let bytes = {
            let tc = state.current_testcase()?;
            match tc.input() {
                Some(inp) => inp.target_bytes().as_slice().to_vec(),
                None => return Ok(()),
            }
        };

        let mut child = match Command::new(aux_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return Ok(()),
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&bytes);
        }
        if let Ok(status) = child.wait() {
            if !status.success() {
                if let Ok(store) = SqliteStore::open(&self.db_path) {
                    let _ = store.insert_crash(
                        &self.worker_id,
                        &self.fuzzer_id,
                        self.build_id,
                        &self.sync_group,
                        &bytes,
                        status.signal(),
                    );
                }
            }
        }
        Ok(())
    }
}
