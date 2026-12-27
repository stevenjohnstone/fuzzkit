use crate::broker::SqliteBrokerMonitor;
use crate::cmplog::CmpLogStage;
use crate::plugins::{
    load_afl_dict, BytecodePluginMutator, JsonGrammarMutator, SyncGroupMeta,
};
use crate::prism_mutator::PrismMutator;
use crate::sand::AuxReplayStage;
use crate::stats::self_rss_kb;
use crate::store::{CalibrationDedup, SqliteInMemoryCorpus, SqliteStore};
use crate::topology::ResolvedWorker;
use crate::trim::{fnv1a64, TraceHashMetadata, TrimStage};
use libafl::corpus::{Corpus, CorpusId, Testcase};
use libafl::events::{Event, EventConfig, EventFirer, EventWithStats, Launcher};
use libafl::executors::forkserver::ForkserverExecutor;
use libafl::executors::{Executor, ExitKind, HasObservers, StdChildArgs};
use libafl::feedbacks::{CrashFeedback, Feedback, MaxMapFeedback, StateInitializer, TimeFeedback};
use libafl::fuzzer::{Evaluator, Fuzzer, StdFuzzer};
use libafl::inputs::{BytesInput, HasTargetBytes};
use libafl::monitors::stats::{AggregatorOps, UserStats, UserStatsValue};
use libafl::mutators::{
    havoc_mutations, tokens_mutations, GrimoireExtensionMutator, GrimoireRandomDeleteMutator,
    GrimoireRecursiveReplacementMutator, GrimoireStringReplacementMutator, HavocScheduledMutator,
};
use libafl::observers::{
    CanTrack, HitcountsMapObserver, MapObserver, ObserversTuple, StdMapObserver, TimeObserver,
};
use libafl::schedulers::powersched::PowerSchedule;
use libafl::schedulers::StdWeightedScheduler;
use libafl::stages::generalization::GeneralizationStage;
use libafl::stages::mutational::StdMutationalStage;
use libafl::stages::{Restartable, Stage};
use libafl::state::{HasCorpus, HasCurrentTestcase, HasExecutions, StdState};
use libafl::{feedback_and_fast, feedback_or, Error, HasMetadata};
use libafl_bolts::core_affinity::Cores;
use libafl_bolts::fs::InputFile;
use libafl_bolts::rands::StdRand;
use libafl_bolts::shmem::{ShMem, ShMemProvider, UnixShMemProvider};
use libafl_bolts::tuples::{tuple_list, Handle, Handled, MatchNameRef, Merge};
use libafl_bolts::{AsSlice, AsSliceMut, InputLocation, Named, StdTargetArgs};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Counts timeouts and periodically reports worker RSS (`rss_kb`) to the broker
/// without ever marking executions interesting (coverage stays ignored on timeouts).
#[derive(Debug, Clone)]
struct TelemetryFeedback {
    timeouts: u64,
    last_reported_timeouts: u64,
    last_rss_report: Instant,
}

impl TelemetryFeedback {
    fn new() -> Self {
        Self {
            timeouts: 0,
            last_reported_timeouts: 0,
            last_rss_report: Instant::now() - Duration::from_secs(60),
        }
    }
}

impl Named for TelemetryFeedback {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("TelemetryFeedback");
        &NAME
    }
}

impl<S> StateInitializer<S> for TelemetryFeedback {}

impl<EM, OT, S> Feedback<EM, BytesInput, OT, S> for TelemetryFeedback
where
    EM: EventFirer<BytesInput, S>,
    S: HasExecutions,
{
    fn is_interesting(
        &mut self,
        state: &mut S,
        manager: &mut EM,
        _input: &BytesInput,
        _observers: &OT,
        exit_kind: &ExitKind,
    ) -> Result<bool, Error> {
        if matches!(exit_kind, ExitKind::Timeout) {
            self.timeouts += 1;
            if self.timeouts == 1 || self.timeouts - self.last_reported_timeouts >= 5 {
                self.last_reported_timeouts = self.timeouts;
                let execs = *state.executions();
                let _ = manager.fire(
                    state,
                    EventWithStats::with_current_time(
                        Event::UpdateUserStats {
                            name: Cow::Borrowed("timeouts"),
                            value: UserStats::new(
                                UserStatsValue::Number(self.timeouts),
                                AggregatorOps::Sum,
                            ),
                            phantom: core::marker::PhantomData,
                        },
                        execs,
                    ),
                );
            }
        }
        let execs = *state.executions();
        if (execs & 4095) == 0 && self.last_rss_report.elapsed() >= Duration::from_secs(5) {
            self.last_rss_report = Instant::now();
            let rss = self_rss_kb();
            if rss > 0 {
                let _ = manager.fire(
                    state,
                    EventWithStats::with_current_time(
                        Event::UpdateUserStats {
                            name: Cow::Borrowed("rss_kb"),
                            value: UserStats::new(
                                UserStatsValue::Number(rss),
                                AggregatorOps::Max,
                            ),
                            phantom: core::marker::PhantomData,
                        },
                        execs,
                    ),
                );
            }
        }
        Ok(false)
    }
}

/// Monotonic-clock (`Instant::now`) fast calibration stage:
/// - Immune to VM wall-clock jumps (unlike upstream LibAFL 0.15 `CalibrationStage`).
/// - Runs 2 extra execs ONLY on locally discovered testcases (`parent_id.is_some()`),
///   skipping re-calibration of LLMP-imported testcases.
/// - Publishes real `stability` (stable_edges / total_edges) to the broker.
/// - Attaches `TraceHashMetadata`, records per-testcase stability/dedup in SQLite,
///   and disables quarantined / duplicate testcases (while keeping at least 1 active).
struct FastCalibrationStage<C, O> {
    observer_handle: Handle<C>,
    calibrated: HashSet<CorpusId>,
    seen_edges: HashSet<usize>,
    unstable_edges: HashSet<usize>,
    runs: usize,
    db_path: PathBuf,
    build_id: i64,
    store: Option<SqliteStore>,
    max_unstable_frac: f64,
    min_unstable_edges: usize,
    _phantom: std::marker::PhantomData<O>,
}

impl<C, O> FastCalibrationStage<C, O> {
    fn new(
        observer_handle: Handle<C>,
        runs: usize,
        db_path: PathBuf,
        build_id: i64,
    ) -> Self {
        let max_unstable_frac = std::env::var("FUZZ_MAX_UNSTABLE_FRAC")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.15);
        let min_unstable_edges = std::env::var("FUZZ_MIN_UNSTABLE_EDGES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4);
        Self {
            observer_handle,
            calibrated: HashSet::new(),
            seen_edges: HashSet::new(),
            unstable_edges: HashSet::new(),
            runs,
            db_path,
            build_id,
            store: None,
            max_unstable_frac,
            min_unstable_edges,
            _phantom: std::marker::PhantomData,
        }
    }
}

impl<C, O, S> Restartable<S> for FastCalibrationStage<C, O> {
    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        Ok(true)
    }

    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        Ok(())
    }
}

impl<C, E, EM, O, S, Z> Stage<E, EM, S, Z> for FastCalibrationStage<C, O>
where
    C: AsRef<O> + Named,
    E: Executor<EM, BytesInput, S, Z> + HasObservers,
    E::Observers: MatchNameRef + ObserversTuple<BytesInput, S>,
    EM: EventFirer<BytesInput, S>,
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
        let Some(cid) = *state.corpus().current() else {
            return Ok(());
        };
        if !self.calibrated.insert(cid) {
            return Ok(());
        }

        let (input, is_local) = {
            let tc = state.current_testcase()?;
            let is_local = tc.parent_id().is_some();
            let inp = tc.input().clone();
            (inp, is_local)
        };
        // Only calibrate locally discovered testcases (skip LLMP imports).
        if !is_local {
            return Ok(());
        }
        let Some(input) = input else {
            return Ok(());
        };

        let mut baseline: Vec<u8> = Vec::new();
        let mut tc_active_edges = 0usize;
        let mut tc_unstable: Vec<usize> = Vec::new();
        let mut total_dur = Duration::ZERO;
        let mut ok_runs = 0u32;

        for run_idx in 0..self.runs {
            executor.observers_mut().pre_exec_all(state, &input)?;
            let t0 = Instant::now();
            let exit_kind = executor.run_target(fuzzer, state, manager, &input)?;
            let dt = t0.elapsed();
            executor.observers_mut().post_exec_all(state, &input, &exit_kind)?;
            *state.executions_mut() += 1;

            if !matches!(exit_kind, ExitKind::Ok) {
                break;
            }
            total_dur += dt;
            ok_runs += 1;

            let obs = executor.observers();
            if let Some(map_wrap) = obs.get(&self.observer_handle) {
                let map = map_wrap.as_ref();
                let len = map.len();
                if run_idx == 0 {
                    baseline.clear();
                    baseline.reserve(len);
                    tc_active_edges = 0;
                    for i in 0..len {
                        let v = map.get(i);
                        baseline.push(v);
                        if v != 0 {
                            tc_active_edges += 1;
                            self.seen_edges.insert(i);
                        }
                    }
                } else {
                    for i in 0..len.min(baseline.len()) {
                        let a = baseline[i];
                        let b = map.get(i);
                        if a != 0 || b != 0 {
                            self.seen_edges.insert(i);
                            if a != b {
                                self.unstable_edges.insert(i);
                                tc_unstable.push(i);
                            }
                        }
                    }
                }
            }
        }

        if ok_runs > 0 {
            tc_unstable.sort_unstable();
            tc_unstable.dedup();
            let trace_hash = fnv1a64(&baseline);

            let should_quarantine = self.max_unstable_frac > 0.0
                && tc_unstable.len() >= self.min_unstable_edges
                && tc_active_edges > 0
                && (tc_unstable.len() as f64 / tc_active_edges as f64) > self.max_unstable_frac;

            let raw_bytes = input.target_bytes();
            let raw_slice = raw_bytes.as_slice();
            let mut hasher = Sha256::new();
            hasher.update(raw_slice);
            let sha256: [u8; 32] = hasher.finalize().into();

            if self.store.is_none() {
                self.store = SqliteStore::open(&self.db_path).ok();
            }
            let dedup = if let Some(ref store) = self.store {
                store
                    .record_calibration(
                        self.build_id,
                        &sha256,
                        raw_slice.len(),
                        trace_hash,
                        tc_unstable.len(),
                        &tc_unstable,
                        should_quarantine,
                    )
                    .unwrap_or(CalibrationDedup::Keep)
            } else {
                CalibrationDedup::Keep
            };

            let disable_tc =
                (should_quarantine || dedup == CalibrationDedup::Duplicate) && state.corpus().count() > 1;

            if let Ok(mut tc) = state.current_testcase_mut() {
                tc.set_exec_time(total_dur / ok_runs);
                tc.add_metadata(TraceHashMetadata {
                    trace_hash,
                    active_edges: tc_active_edges,
                    unstable_edges: tc_unstable.len(),
                });
                if disable_tc {
                    tc.set_disabled(true);
                }
            }
        }

        let total = self.seen_edges.len() as u64;
        if total > 0 {
            let stable = total.saturating_sub(self.unstable_edges.len() as u64);
            let execs = *state.executions();
            let _ = manager.fire(
                state,
                EventWithStats::with_current_time(
                    Event::UpdateUserStats {
                        name: Cow::Borrowed("stability"),
                        value: UserStats::new(
                            UserStatsValue::Ratio(stable, total),
                            AggregatorOps::Avg,
                        ),
                        phantom: core::marker::PhantomData,
                    },
                    execs,
                ),
            );
        }

        Ok(())
    }
}

/// Gates corpus admission (including LLMP imports from larger islands) so a
/// worker never admits inputs exceeding its configured `max_input_size` and
/// attaches `SyncGroupMeta` to every admitted testcase.
#[derive(Debug, Clone)]
struct IslandGateFeedback {
    max_len: usize,
    sync_group: String,
    shape: String,
    header_bytes: usize,
}

impl IslandGateFeedback {
    fn new(max_len: usize, sync_group: String, shape: String, header_bytes: usize) -> Self {
        Self {
            max_len,
            sync_group,
            shape,
            header_bytes,
        }
    }
}

impl Named for IslandGateFeedback {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("IslandGateFeedback");
        &NAME
    }
}

impl<S> StateInitializer<S> for IslandGateFeedback {}

impl<EM, OT, S> Feedback<EM, BytesInput, OT, S> for IslandGateFeedback {
    fn is_interesting(
        &mut self,
        _state: &mut S,
        _manager: &mut EM,
        input: &BytesInput,
        _observers: &OT,
        _exit_kind: &ExitKind,
    ) -> Result<bool, Error> {
        Ok(input.target_bytes().as_slice().len() <= self.max_len)
    }

    fn append_metadata(
        &mut self,
        _state: &mut S,
        _manager: &mut EM,
        _observers: &OT,
        testcase: &mut Testcase<BytesInput>,
    ) -> Result<(), Error> {
        if !testcase.has_metadata::<SyncGroupMeta>() {
            testcase.add_metadata(SyncGroupMeta {
                group: self.sync_group.clone(),
                shape: self.shape.clone(),
                header_bytes: self.header_bytes,
            });
        }
        Ok(())
    }
}

pub fn run_fleet(
    workers: Vec<ResolvedWorker>,
    db_path: PathBuf,
    bin_dir: Option<PathBuf>,
    broker_port: u16,
    remote_broker_addr: Option<std::net::SocketAddr>,
    stdout_log: Option<PathBuf>,
) -> Result<(), String> {
    if workers.is_empty() {
        return Err("no AFL-compatible workers found in launch plan".to_string());
    }

    // Ensure SQLite schema is created before spawning workers.
    let _ = SqliteStore::open(&db_path)?;

    let num_workers = workers.len();
    let avail_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(16)
        .max(1);
    let overcommit = if num_workers <= avail_cpus {
        1
    } else {
        (num_workers + avail_cpus - 1) / avail_cpus
    };
    let needed_cores = (num_workers + overcommit - 1) / overcommit;
    let cores = Cores::from((0..needed_cores).collect::<Vec<usize>>());
    let monitor = SqliteBrokerMonitor::new(db_path.clone(), workers.clone());
    let shmem_provider =
        UnixShMemProvider::new().map_err(|e| format!("failed to init shmem provider: {e}"))?;

    let workers_clone = workers.clone();
    let db_clone = db_path.clone();
    let bin_dir_clone = bin_dir.clone();

    let mut run_client = |state: Option<_>, mut mgr, client_desc: libafl::events::ClientDescription| -> Result<(), Error> {
        // LibAFL Launcher assigns 1-based client_desc.id() (1..=N; broker is 0),
        // matching broker.rs's ClientId((idx + 1) as u32) lookup.
        let idx = client_desc.id().saturating_sub(1);
        if idx >= workers_clone.len() {
            return Ok(());
        }
        let w = &workers_clone[idx];

        // Export worker environment so libprismmutator (loaded in-process) sees
        // PRISM_MUTATOR_* vars and ForkserverExecutor inherits/sets target vars.
        for (k, v) in &w.env {
            unsafe { std::env::set_var(k, v) };
        }
        if w.ulimit_v_kb > 0 {
            let bytes = w.ulimit_v_kb.saturating_mul(1024);
            let _ = nix::sys::resource::setrlimit(
                nix::sys::resource::Resource::RLIMIT_AS,
                bytes,
                bytes,
            );
        }

        // Allocate coverage map in shared memory for the forkserver child.
        let mut shmem_prov = UnixShMemProvider::new()?;
        let mut shmem = shmem_prov.new_shmem(w.map_size)?;
        unsafe { shmem.write_to_env("__AFL_SHM_ID")? };
        let shmem_buf = shmem.as_slice_mut();

        let edges_observer = unsafe {
            HitcountsMapObserver::new(StdMapObserver::new("edges", shmem_buf)).track_novelties()
        };
        let edges_handle = edges_observer.handle();
        let time_observer = TimeObserver::new("time");

        let program = &w.target_cmd[0];
        let args = &w.target_cmd[1..];
        let shm_base = if Path::new("/dev/shm").is_dir() {
            Path::new("/dev/shm")
        } else {
            Path::new("/tmp")
        };
        let cur_input_path = shm_base.join(format!("fuzzkit_cur_input_{}_{}", w.id, std::process::id()));
        let cur_input_file = InputFile::create(&cur_input_path)?;

        let mut exec_builder = ForkserverExecutor::builder()
            .program(program)
            .args(args)
            .envs(w.env.iter())
            .input(InputLocation::StdIn {
                input_file: Some(cur_input_file),
            })
            .coverage_map_size(w.map_size)
            .min_input_size(0)
            .max_input_size(w.max_input_size)
            .timeout(Duration::from_millis(w.timeout_ms))
            .is_persistent(w.is_persistent)
            .kill_signal(nix::sys::signal::Signal::SIGKILL);

        if w.is_persistent {
            exec_builder = exec_builder.shmem_provider(&mut shmem_prov);
        }

        // Downsize the coverage map observer to the exact map size reported by the
        // forkserver (FS_OPT_MAPSIZE) before constructing MaxMapFeedback / scheduler,
        // avoiding scanning a 300KB buffer on targets with a 12KB map.
        let mut executor = exec_builder.build_dynamic_map(edges_observer, tuple_list!(time_observer))?;
        if idx == 0 {
            eprintln!(
                "[fuzzkit-libafl] worker={} negotiated map_size={} (allocated={})",
                w.id,
                executor.coverage_map_size().unwrap_or(w.map_size),
                w.map_size
            );
        }

        // Register this worker's target binary build once at startup.
        let build_id = SqliteStore::open(&db_clone)
            .and_then(|s| {
                s.register_build_from_target(
                    bin_dir_clone.as_deref(),
                    Path::new(&w.target_cmd[0]),
                    &w.fuzzer,
                )
            })
            .map_err(Error::unknown)?;

        // Coverage feedback ONLY evaluates ExitKind::Ok (timeouts are ignored!),
        // enforces `max_input_size` so 512B workers reject >512B LLMP imports,
        // and tracks real timeout counts + RSS via TelemetryFeedback.
        let map_feedback = MaxMapFeedback::new(&executor.observers().0);
        let time_feedback = TimeFeedback::new(&executor.observers().1.0);
        let calibration: FastCalibrationStage<_, HitcountsMapObserver<StdMapObserver<'_, u8, false>>> =
            FastCalibrationStage::new(edges_handle.clone(), 2, db_clone.clone(), build_id);
        let trim_enabled = !w.ijon
            && std::env::var("FUZZ_DISABLE_TRIM")
                .map(|v| v != "1")
                .unwrap_or(true);
        let trim_stage: TrimStage<_, HitcountsMapObserver<StdMapObserver<'_, u8, false>>> =
            TrimStage::new(
                edges_handle.clone(),
                w.header_bytes,
                trim_enabled,
                64,
                build_id,
                db_clone.clone(),
            );
        let mut feedback = feedback_or!(
            TelemetryFeedback::new(),
            feedback_and_fast!(
                IslandGateFeedback::new(
                    w.max_input_size,
                    w.sync_group.clone(),
                    w.shape.clone(),
                    w.header_bytes,
                ),
                feedback_or!(map_feedback, time_feedback)
            )
        );

        // Objective: crashes / differential invariant aborts only (timeouts ignored).
        let mut objective = feedback_and_fast!(CrashFeedback::new());

        let worker_dir = w.output_dir.join(&w.id);
        let _ = fs::create_dir_all(&worker_dir);
        let _ = fs::write(worker_dir.join("cmdline"), format!("{}\n", w.target_cmd.join("\n")));
        let mut state = match state {
            Some(s) => s,
            None => {
                let corpus = SqliteInMemoryCorpus::new(
                    db_clone.clone(),
                    w.id.clone(),
                    w.fuzzer.clone(),
                    build_id,
                    w.sync_group.clone(),
                    false,
                )
                .map_err(Error::unknown)?;
                let solutions = SqliteInMemoryCorpus::new(
                    db_clone.clone(),
                    w.id.clone(),
                    w.fuzzer.clone(),
                    build_id,
                    w.sync_group.clone(),
                    true,
                )
                .map_err(Error::unknown)?;
                StdState::new(
                    StdRand::with_seed(
                        libafl_bolts::current_nanos().wrapping_add((idx as u64).wrapping_mul(0x9e3779b9)),
                    ),
                    corpus,
                    solutions,
                    &mut feedback,
                    &mut objective,
                )?
            }
        };

        let psched = parse_power_schedule(&w.schedule);
        let scheduler =
            StdWeightedScheduler::with_schedule(&mut state, &executor.observers().0, Some(psched));

        let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

        // Load initial seeds: shard across workers so all N workers evaluate in parallel
        // and fan out coverage-interesting seeds to peers over LLMP in microseconds.
        if state.corpus().count() == 0 {
            load_initial_seeds(
                &mut fuzzer,
                &mut executor,
                &mut state,
                &mut mgr,
                w,
                &db_clone,
                idx,
                workers_clone.len(),
            )?;
        }

        // Load AFL++-format token dictionary (-x) if configured.
        if let Some(ref dict_path) = w.dict_file {
            if dict_path.is_file() {
                if let Ok(tokens) = load_afl_dict(dict_path) {
                    if !tokens.is_empty() {
                        state.add_metadata(tokens);
                    }
                }
            }
        }

        let aux_replay = AuxReplayStage::new(
            w.aux_bin.clone(),
            w.id.clone(),
            w.fuzzer.clone(),
            build_id,
            w.sync_group.clone(),
            db_clone.clone(),
        );
        let cmplog_stage: CmpLogStage<_, HitcountsMapObserver<StdMapObserver<'_, u8, false>>, _> =
            CmpLogStage::try_new(w, edges_handle);

        // Build mutator stages:
        // 1. FastCalibrationStage (monotonic clock, local finds only, stability & trace-hash dedup)
        // 2. TrimStage (AFL++-style power-of-two chunk removal on stable testcases)
        // 3. AuxReplayStage (SAND sanitizer replay when aux_fuzzer / -w is configured)
        // 4. CmpLogStage (AFL++ CmpLog tracing + I2SRandReplace when -c cmplog_bin is configured)
        // 5. Configured mutator: gen_plugin (BytecodeMeta) | grammar (JSON CFG) | libprismmutator | havoc+tokens
        if let Some(ref plugin_so) = w.gen_plugin {
            if plugin_so.exists() {
                let pm = BytecodePluginMutator::load(plugin_so, w.max_input_size)
                    .map_err(Error::unknown)?;
                if w.mutator_only {
                    let mut stages = tuple_list!(calibration, trim_stage, aux_replay, cmplog_stage, StdMutationalStage::new(pm));
                    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
                } else {
                    let havoc = HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));
                    let mut stages = tuple_list!(
                        calibration,
                        trim_stage,
                        aux_replay,
                        cmplog_stage,
                        StdMutationalStage::new(pm),
                        StdMutationalStage::new(havoc),
                    );
                    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
                }
                return Ok(());
            }
        }

        if let Some(ref gram_path) = w.grammar {
            if gram_path.exists() {
                let gm = JsonGrammarMutator::from_file(gram_path, 8, w.max_input_size)
                    .map_err(Error::unknown)?;
                if w.mutator_only {
                    let mut stages = tuple_list!(calibration, trim_stage, aux_replay, cmplog_stage, StdMutationalStage::new(gm));
                    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
                } else {
                    let havoc = HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));
                    let mut stages = tuple_list!(
                        calibration,
                        trim_stage,
                        aux_replay,
                        cmplog_stage,
                        StdMutationalStage::new(gm),
                        StdMutationalStage::new(havoc),
                    );
                    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
                }
                return Ok(());
            }
        }

        if let Some(ref so_path) = w.mutator_so {
            if so_path.exists() {
                let seed = (libafl_bolts::current_nanos() as u32) ^ ((idx as u32).wrapping_mul(2654435761));
                let pm = PrismMutator::load(so_path, seed, w.max_input_size)
                    .map_err(Error::unknown)?;
                if w.mutator_only {
                    let mut stages = tuple_list!(calibration, trim_stage, aux_replay, cmplog_stage, StdMutationalStage::new(pm));
                    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
                } else {
                    let havoc = HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));
                    let mut stages = tuple_list!(
                        calibration,
                        trim_stage,
                        aux_replay,
                        cmplog_stage,
                        StdMutationalStage::new(pm),
                        StdMutationalStage::new(havoc),
                    );
                    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
                }
                return Ok(());
            }
        }

        let havoc = HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));
        // Dedicate worker idx == 1 (when fleet has >= 2 workers and no custom
        // mutator/grammar/plugin is set) to Grimoire grammarless structure
        // inference + structural splicing, broadcasting finds to peers via LLMP.
        let use_grimoire = idx == 1 && workers_clone.len() >= 2;
        if use_grimoire {
            eprintln!("[fuzzkit-libafl] worker={} grimoire generalization enabled", w.id);
            let generalization = GeneralizationStage::new(&executor.observers().0);
            let grimoire_mutator = HavocScheduledMutator::new(tuple_list!(
                GrimoireExtensionMutator::new(),
                GrimoireRecursiveReplacementMutator::new(),
                GrimoireStringReplacementMutator::new(),
                GrimoireRandomDeleteMutator::new(),
            ));
            let grimoire_stage = StdMutationalStage::transforming(grimoire_mutator);
            let mut stages = tuple_list!(
                calibration,
                trim_stage,
                aux_replay,
                cmplog_stage,
                generalization,
                grimoire_stage,
                StdMutationalStage::new(havoc),
            );
            fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
        } else {
            let mut stages = tuple_list!(calibration, trim_stage, aux_replay, cmplog_stage, StdMutationalStage::new(havoc));
            fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
        }
        Ok(())
    };

    if let Some(addr) = remote_broker_addr {
        eprintln!("[fuzzkit-libafl] peering with remote broker {addr}");
    }

    let stdout_str = stdout_log.as_deref().and_then(|p| p.to_str());
    let builder = Launcher::builder()
        .shmem_provider(shmem_provider)
        .configuration(EventConfig::from_name("fuzzkit-libafl"))
        .monitor(monitor)
        .run_client(&mut run_client)
        .cores(&cores)
        .overcommit(overcommit)
        .broker_port(broker_port)
        .remote_broker_addr(remote_broker_addr)
        .stdout_file(stdout_str);

    match builder.build().launch() {
        Ok(()) | Err(Error::ShuttingDown) => Ok(()),
        Err(e) => Err(format!("launcher failed: {e}")),
    }
}

fn load_initial_seeds<Z, E, S, EM>(
    fuzzer: &mut Z,
    executor: &mut E,
    state: &mut S,
    mgr: &mut EM,
    worker: &ResolvedWorker,
    db_path: &Path,
    worker_idx: usize,
    worker_total: usize,
) -> Result<(), Error>
where
    Z: Evaluator<E, EM, BytesInput, S>,
    S: HasCorpus<BytesInput>,
{
    let store = SqliteStore::open(db_path).map_err(Error::unknown)?;
    let mut allowed_groups = vec![worker.sync_group.clone()];
    for g in &worker.peer_import_groups {
        if !allowed_groups.contains(g) {
            allowed_groups.push(g.clone());
        }
    }
    let existing = store
        .load_unique_blobs_for_groups(&allowed_groups, Some(worker.max_input_size))
        .unwrap_or_default();

    let shard_total = worker_total.max(1);
    let should_eval = |i: usize, total_len: usize| -> bool {
        total_len <= shard_total || (i % shard_total) == (worker_idx % shard_total)
    };

    if !existing.is_empty() {
        let total_len = existing.len();
        for (i, bytes) in existing.into_iter().enumerate() {
            if !should_eval(i, total_len) {
                continue;
            }
            let input = BytesInput::new(bytes);
            let _ = fuzzer.evaluate_input(state, executor, mgr, &input);
        }
    } else if worker.input_dir.is_dir() {
        let mut paths: Vec<PathBuf> = fs::read_dir(&worker.input_dir)
            .map_err(|e| Error::unknown(format!("read_dir {}: {e}", worker.input_dir.display())))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file())
            .collect();
        paths.sort();

        let total_len = paths.len();
        for (i, p) in paths.into_iter().enumerate() {
            if !should_eval(i, total_len) {
                continue;
            }
            if let Ok(bytes) = fs::read(&p) {
                if bytes.is_empty() || bytes.len() > worker.max_input_size {
                    continue;
                }
                let input = BytesInput::new(bytes);
                let _ = fuzzer.evaluate_input(state, executor, mgr, &input);
            }
        }
    }

    // Guarantee at least one seed exists so the fuzz loop can start.
    if state.corpus().count() == 0 {
        let fallback = BytesInput::new(b"\x00\x00\x00\x001 + 1\n".to_vec());
        state.corpus_mut().add(Testcase::new(fallback))?;
    }

    Ok(())
}

fn parse_power_schedule(name: &str) -> PowerSchedule {
    match name.to_ascii_lowercase().as_str() {
        "explore" => PowerSchedule::explore(),
        "exploit" => PowerSchedule::exploit(),
        "coe" => PowerSchedule::coe(),
        "lin" => PowerSchedule::lin(),
        "quad" => PowerSchedule::quad(),
        _ => PowerSchedule::fast(),
    }
}
