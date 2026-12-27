use libafl::corpus::{Corpus, CorpusId};
use libafl::inputs::{BytesInput, HasMutatorBytes, ResizableMutator};
use libafl::mutators::{havoc_mutations, HavocScheduledMutator, MutationResult, Mutator, Tokens};
use libafl::state::{HasCorpus, HasMaxSize, HasRand};
use libafl::{Error, HasMetadata};
use libafl_bolts::rands::Rand;
use libafl_bolts::{impl_serdeany, Named};
use libloading::Library;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::num::NonZeroUsize;
use std::path::Path;

/// Island / sync-group metadata attached to every Testcase so LLMP broadcasts
/// carry island provenance and header width for cross-island bridge filtering.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncGroupMeta {
    pub group: String,
    pub shape: String,
    pub header_bytes: usize,
}

impl_serdeany!(SyncGroupMeta);

/// Originating bytecode stream attached to rendered text Testcases so generator
/// workers can mutate bytecode and render fresh text while havoc workers mutate
/// the rendered text directly on the exact same harness and LLMP mesh.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BytecodeMeta {
    pub bytes: Vec<u8>,
}

impl_serdeany!(BytecodeMeta);

/// Parses an AFL++-format token dictionary file (`key="val\x00"` or `"val"`).
pub fn load_afl_dict(path: &Path) -> Result<Tokens, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read dict {}: {e}", path.display()))?;
    let mut toks = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let quoted = match trimmed.find('"') {
            Some(start) => &trimmed[start + 1..],
            None => continue,
        };
        let end = match quoted.rfind('"') {
            Some(e) => e,
            None => continue,
        };
        let inner = &quoted[..end];
        let parsed = unescape_afl_token(inner);
        if !parsed.is_empty() {
            toks.push(parsed);
        }
    }
    Ok(Tokens::from(toks))
}

fn unescape_afl_token(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'x' if i + 3 < bytes.len() => {
                    if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                        out.push((hi << 4) | lo);
                        i += 4;
                        continue;
                    }
                }
                b'n' => { out.push(b'\n'); i += 2; continue; }
                b'r' => { out.push(b'\r'); i += 2; continue; }
                b't' => { out.push(b'\t'); i += 2; continue; }
                b'\\' => { out.push(b'\\'); i += 2; continue; }
                b'"' => { out.push(b'"'); i += 2; continue; }
                _ => {}
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

type FnGenRender = unsafe extern "C" fn(*const u8, usize, *mut u8, usize) -> usize;

/// Shared-binary `dlopen` bytecode renderer plugin:
/// - `fuzzkit-libafl` mutates `BytecodeMeta(Vec<u8>)` using generic havoc + splice.
/// - The `.so` plugin only implements `size_t gen_render(const uint8_t *bc, size_t bc_len, uint8_t *out, size_t max_out)`.
/// - Rendered text is written into `BytesInput` for the standard raw harness & LLMP.
pub struct BytecodePluginMutator {
    _lib: Library,
    fn_render: FnGenRender,
    max_input_size: usize,
    out_buf: Vec<u8>,
    last_bytecode: Vec<u8>,
}

unsafe impl Send for BytecodePluginMutator {}

impl BytecodePluginMutator {
    pub fn load(so_path: &Path, max_input_size: usize) -> Result<Self, String> {
        unsafe {
            let lib = Library::new(so_path)
                .map_err(|e| format!("dlopen gen_plugin {}: {e}", so_path.display()))?;
            let fn_render: FnGenRender = *lib
                .get::<FnGenRender>(b"gen_render\0")
                .map_err(|e| format!("missing gen_render in {}: {e}", so_path.display()))?;
            Ok(Self {
                _lib: lib,
                fn_render,
                max_input_size,
                out_buf: vec![0u8; max_input_size.max(4096)],
                last_bytecode: Vec::new(),
            })
        }
    }
}

impl Named for BytecodePluginMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("BytecodePluginMutator");
        &NAME
    }
}

impl<S> Mutator<BytesInput, S> for BytecodePluginMutator
where
    S: HasRand + HasCorpus<BytesInput> + HasMaxSize,
{
    fn mutate(&mut self, state: &mut S, input: &mut BytesInput) -> Result<MutationResult, Error> {
        let mut bc = state
            .corpus()
            .current()
            .and_then(|cid| state.corpus().get(cid).ok())
            .and_then(|cell| cell.borrow().metadata::<BytecodeMeta>().ok().map(|m| m.bytes.clone()))
            .unwrap_or_else(|| {
                let len = 16 + state.rand_mut().below(NonZeroUsize::new(64).unwrap());
                (0..len).map(|_| state.rand_mut().next() as u8).collect()
            });

        // Mutate the bytecode stream with standard havoc mutations.
        let mut bc_input = BytesInput::new(std::mem::take(&mut bc));
        let mut havoc = HavocScheduledMutator::new(havoc_mutations());
        let _ = havoc.mutate(state, &mut bc_input);
        let mutated_bc = bc_input.mutator_bytes().to_vec();

        let rendered_len = unsafe {
            (self.fn_render)(
                mutated_bc.as_ptr(),
                mutated_bc.len(),
                self.out_buf.as_mut_ptr(),
                self.out_buf.len(),
            )
        };
        if rendered_len == 0 {
            return Ok(MutationResult::Skipped);
        }
        let capped = rendered_len.min(self.max_input_size);
        input.resize(capped, 0);
        input.mutator_bytes_mut()[..capped].copy_from_slice(&self.out_buf[..capped]);
        self.last_bytecode = mutated_bc;
        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, state: &mut S, new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        if let Some(cid) = new_corpus_id {
            if !self.last_bytecode.is_empty() {
                if let Ok(cell) = state.corpus().get(cid) {
                    cell.borrow_mut().add_metadata(BytecodeMeta {
                        bytes: self.last_bytecode.clone(),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Runtime-loaded JSON CFG grammar mutator (Nautilus-compatible `{"START": [["..."]]}` format).
/// Loads a grammar file at startup with zero rebuilds of `fuzzkit-libafl`.
pub struct JsonGrammarMutator {
    rules: HashMap<String, Vec<String>>,
    start: String,
    max_depth: usize,
    max_input_size: usize,
}

impl JsonGrammarMutator {
    pub fn from_file(path: &Path, max_depth: usize, max_input_size: usize) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read grammar {}: {e}", path.display()))?;
        let val: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| format!("parse grammar {}: {e}", path.display()))?;
        let obj = val
            .as_object()
            .ok_or_else(|| format!("grammar {} must be a JSON object", path.display()))?;
        let mut rules: HashMap<String, Vec<String>> = HashMap::new();
        for (k, v) in obj {
            if let Some(arr) = v.as_array() {
                let prods: Vec<String> = arr
                    .iter()
                    .filter_map(|e| {
                        if let Some(s) = e.as_str() {
                            Some(s.to_string())
                        } else if let Some(pair) = e.as_array() {
                            pair.first().and_then(|x| x.as_str()).map(|s| s.to_string())
                        } else {
                            None
                        }
                    })
                    .collect();
                if !prods.is_empty() {
                    rules.insert(k.clone(), prods);
                }
            }
        }
        let start = if rules.contains_key("START") {
            "START".to_string()
        } else {
            rules
                .keys()
                .next()
                .cloned()
                .ok_or_else(|| format!("grammar {} has no rules", path.display()))?
        };
        Ok(Self {
            rules,
            start,
            max_depth,
            max_input_size,
        })
    }

    fn expand<R: Rand>(&self, sym: &str, depth: usize, rand: &mut R, out: &mut Vec<u8>) {
        if out.len() >= self.max_input_size || depth > self.max_depth {
            return;
        }
        let Some(prods) = self.rules.get(sym) else {
            out.extend_from_slice(sym.as_bytes());
            return;
        };
        let choice = &prods[rand.below(NonZeroUsize::new(prods.len()).unwrap())];
        let mut rest = choice.as_str();
        while !rest.is_empty() && out.len() < self.max_input_size {
            if let Some(open) = rest.find('{') {
                out.extend_from_slice(&rest.as_bytes()[..open]);
                let after = &rest[open + 1..];
                if let Some(close) = after.find('}') {
                    let nt = &after[..close];
                    if self.rules.contains_key(nt) {
                        self.expand(nt, depth + 1, rand, out);
                    } else {
                        out.extend_from_slice(b"{");
                        out.extend_from_slice(nt.as_bytes());
                        out.extend_from_slice(b"}");
                    }
                    rest = &after[close + 1..];
                    continue;
                }
            }
            out.extend_from_slice(rest.as_bytes());
            break;
        }
    }
}

impl Named for JsonGrammarMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("JsonGrammarMutator");
        &NAME
    }
}

impl<S> Mutator<BytesInput, S> for JsonGrammarMutator
where
    S: HasRand,
{
    fn mutate(&mut self, state: &mut S, input: &mut BytesInput) -> Result<MutationResult, Error> {
        let mut out = Vec::with_capacity(self.max_input_size.min(1024));
        self.expand(&self.start, 0, state.rand_mut(), &mut out);
        if out.is_empty() {
            return Ok(MutationResult::Skipped);
        }
        let capped = out.len().min(self.max_input_size);
        input.resize(capped, 0);
        input.mutator_bytes_mut()[..capped].copy_from_slice(&out[..capped]);
        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libafl_bolts::rands::StdRand;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn parses_afl_dict_and_expands_json_grammar() {
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let tmp = std::env::temp_dir().join(format!("fuzzkit_plugins_test_{ts}"));
        fs::create_dir_all(&tmp).unwrap();

        let dict_path = tmp.join("test.dict");
        fs::write(&dict_path, "# comment\nkw1=\"def\"\n\"\\x00\\x01foo\"\n").unwrap();
        let toks = load_afl_dict(&dict_path).unwrap();
        assert_eq!(toks.len(), 2);

        let gram_path = tmp.join("xml.json");
        fs::write(
            &gram_path,
            r#"{"START": ["<{TAG}>{BODY}</{TAG}>"], "TAG": ["a", "b"], "BODY": ["x", "{START}"]}"#,
        )
        .unwrap();
        let gm = JsonGrammarMutator::from_file(&gram_path, 4, 256).unwrap();
        let mut rand = StdRand::with_seed(42);
        let mut out = Vec::new();
        gm.expand("START", 0, &mut rand, &mut out);
        let s = String::from_utf8_lossy(&out);
        assert!(s.starts_with('<') && s.ends_with('>'), "unexpected: {s}");

        let _ = fs::remove_dir_all(&tmp);
    }
}
