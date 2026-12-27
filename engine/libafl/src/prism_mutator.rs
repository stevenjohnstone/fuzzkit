use libafl::corpus::Corpus;
use libafl::inputs::{BytesInput, HasMutatorBytes, HasTargetBytes, ResizableMutator};
use libafl::mutators::{MutationResult, Mutator};
use libafl::state::{HasCorpus, HasRand};
use libafl::{Error, HasMetadata};
use libafl_bolts::rands::Rand;
use libafl_bolts::{impl_serdeany, AsSlice, Named};
use libloading::Library;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::ffi::c_void;
use std::path::Path;
use std::ptr;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct PmMeta {
    pub valid: u8,
    pub has_node_type: u8,
    pub arm: u8,
    pub _pad: u8,
    pub node_type: u16,
    pub _pad2: u16,
    pub node_idx: u32,
}

impl_serdeany!(PmMeta);

type FnInit = unsafe extern "C" fn(*mut c_void, u32) -> *mut c_void;
type FnFuzz = unsafe extern "C" fn(
    *mut c_void,
    *mut u8,
    usize,
    *mut *mut u8,
    *mut u8,
    usize,
    usize,
) -> usize;
type FnDeinit = unsafe extern "C" fn(*mut c_void);
type FnGetMeta = unsafe extern "C" fn(*mut c_void, *mut PmMeta);
type FnSetFocus = unsafe extern "C" fn(*mut c_void, *const PmMeta);
type FnReward = unsafe extern "C" fn(*mut c_void, *const PmMeta);

pub struct PrismMutator {
    _lib: Library,
    ctx: *mut c_void,
    fn_fuzz: FnFuzz,
    fn_deinit: FnDeinit,
    fn_get_meta: Option<FnGetMeta>,
    fn_set_focus: Option<FnSetFocus>,
    fn_reward: Option<FnReward>,
    max_input_size: usize,
    last_meta: PmMeta,
}

unsafe impl Send for PrismMutator {}

impl PrismMutator {
    pub fn load(so_path: &Path, seed: u32, max_input_size: usize) -> Result<Self, String> {
        unsafe {
            let lib = Library::new(so_path)
                .map_err(|e| format!("dlopen {}: {e}", so_path.display()))?;

            let fn_init: FnInit = *lib
                .get::<FnInit>(b"afl_custom_init\0")
                .map_err(|e| format!("missing afl_custom_init: {e}"))?;
            let fn_fuzz: FnFuzz = *lib
                .get::<FnFuzz>(b"afl_custom_fuzz\0")
                .map_err(|e| format!("missing afl_custom_fuzz: {e}"))?;
            let fn_deinit: FnDeinit = *lib
                .get::<FnDeinit>(b"afl_custom_deinit\0")
                .map_err(|e| format!("missing afl_custom_deinit: {e}"))?;

            let fn_get_meta = lib
                .get::<FnGetMeta>(b"pm_mut_get_last_meta\0")
                .ok()
                .map(|s| *s);
            let fn_set_focus = lib
                .get::<FnSetFocus>(b"pm_mut_set_focus\0")
                .ok()
                .map(|s| *s);
            let fn_reward = lib
                .get::<FnReward>(b"pm_mut_reward\0")
                .ok()
                .map(|s| *s);

            let ctx = fn_init(ptr::null_mut(), seed);
            if ctx.is_null() {
                return Err(format!("afl_custom_init returned NULL for {}", so_path.display()));
            }

            Ok(Self {
                _lib: lib,
                ctx,
                fn_fuzz,
                fn_deinit,
                fn_get_meta,
                fn_set_focus,
                fn_reward,
                max_input_size,
                last_meta: PmMeta::default(),
            })
        }
    }

    #[allow(dead_code)]
    pub fn last_meta(&self) -> PmMeta {
        self.last_meta
    }

    pub fn set_focus(&mut self, meta: &PmMeta) {
        if let Some(f) = self.fn_set_focus {
            unsafe { f(self.ctx, meta as *const PmMeta) };
        }
    }

    pub fn reward(&mut self, meta: &PmMeta) {
        if let Some(f) = self.fn_reward {
            unsafe { f(self.ctx, meta as *const PmMeta) };
        }
    }
}

impl Drop for PrismMutator {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe { (self.fn_deinit)(self.ctx) };
            self.ctx = ptr::null_mut();
        }
    }
}

impl Named for PrismMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("PrismMutator");
        &NAME
    }
}

impl<S> Mutator<BytesInput, S> for PrismMutator
where
    S: HasRand + HasCorpus<BytesInput>,
{
    fn mutate(&mut self, state: &mut S, input: &mut BytesInput) -> Result<MutationResult, Error> {
        // Propagate AST focus metadata from the currently scheduled parent testcase.
        if let Some(cur_id) = *state.corpus().current() {
            if let Ok(tc_cell) = state.corpus().get(cur_id) {
                if let Ok(meta) = tc_cell.borrow().metadata::<PmMeta>() {
                    let m = *meta;
                    self.set_focus(&m);
                }
            }
        }

        let mut src = input.mutator_bytes().to_vec();
        if src.is_empty() {
            src.push(b'\n');
        }

        // Sample a second corpus entry for AST typed crossover.
        let mut add_buf: Vec<u8> = Vec::new();
        let corpus_len = state.corpus().count();
        if corpus_len > 1 {
            let idx = state.rand_mut().below(core::num::NonZeroUsize::new(corpus_len).unwrap());
            let cid = state.corpus().nth(idx);
            if let Ok(tc_cell) = state.corpus().get(cid) {
                let tc = tc_cell.borrow();
                if let Some(peer) = tc.input() {
                    add_buf.extend_from_slice(peer.target_bytes().as_slice());
                }
            }
        }

        let mut out_ptr: *mut u8 = ptr::null_mut();
        let out_len = unsafe {
            (self.fn_fuzz)(
                self.ctx,
                src.as_mut_ptr(),
                src.len(),
                &mut out_ptr,
                if add_buf.is_empty() {
                    ptr::null_mut()
                } else {
                    add_buf.as_mut_ptr()
                },
                add_buf.len(),
                self.max_input_size,
            )
        };

        if let Some(f) = self.fn_get_meta {
            let mut meta = PmMeta::default();
            unsafe { f(self.ctx, &mut meta) };
            self.last_meta = meta;
        }

        if out_ptr.is_null() || out_len == 0 {
            return Ok(MutationResult::Skipped);
        }

        let capped = out_len.min(self.max_input_size);
        let out_slice = unsafe { std::slice::from_raw_parts(out_ptr, capped) };
        input.resize(capped, 0);
        input.mutator_bytes_mut()[..capped].copy_from_slice(out_slice);
        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, state: &mut S, new_corpus_id: Option<libafl::corpus::CorpusId>) -> Result<(), Error> {
        if let Some(cid) = new_corpus_id {
            if self.last_meta.valid != 0 {
                let m = self.last_meta;
                self.reward(&m);
                if let Ok(tc_cell) = state.corpus().get(cid) {
                    tc_cell.borrow_mut().add_metadata(m);
                }
            }
        }
        Ok(())
    }
}
