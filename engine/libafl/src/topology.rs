use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct LaunchPlan {
    pub fuzz_dir: PathBuf,
    pub primary_afl_dir: Option<PathBuf>,
    #[serde(default)]
    pub workers: Vec<WorkerPlan>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct WorkerPlan {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub fuzzer: String,
    #[serde(default)]
    pub shape: String,
    pub sync_group: Option<String>,
    #[serde(default)]
    pub peer_import_groups: Vec<String>,
    pub header_bytes: Option<usize>,
    #[serde(default)]
    pub ijon: bool,
    pub grammar: Option<PathBuf>,
    pub gen_plugin: Option<PathBuf>,
    pub input_dir: Option<PathBuf>,
    pub output_dir: Option<PathBuf>,
    pub afl_launch: Option<AflLaunchSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct AflLaunchSpec {
    #[serde(default)]
    pub env_prefix: Vec<String>,
    #[serde(default)]
    pub afl_args_pre_input: Vec<String>,
    pub input_dir: PathBuf,
    #[serde(default)]
    pub afl_args_post_input: Vec<String>,
    pub target_cmd: Vec<String>,
    #[serde(default)]
    pub ulimit_v_kb: u64,
    pub bin_name: Option<String>,
    pub cmplog_name: Option<String>,
    pub aux_name: Option<String>,
    pub mutator_name: Option<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ResolvedWorker {
    pub id: String,
    pub fuzzer: String,
    pub shape: String,
    pub sync_group: String,
    pub peer_import_groups: Vec<String>,
    pub header_bytes: usize,
    pub target_cmd: Vec<String>,
    pub env: HashMap<String, String>,
    pub input_dir: PathBuf,
    pub output_dir: PathBuf,
    pub schedule: String,
    pub timeout_ms: u64,
    pub max_input_size: usize,
    pub map_size: usize,
    pub dict_file: Option<PathBuf>,
    pub mutator_so: Option<PathBuf>,
    pub mutator_only: bool,
    pub cmplog_bin: Option<PathBuf>,
    pub aux_bin: Option<PathBuf>,
    pub ijon: bool,
    pub grammar: Option<PathBuf>,
    pub gen_plugin: Option<PathBuf>,
    pub ulimit_v_kb: u64,
    pub is_persistent: bool,
}

impl LaunchPlan {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read launch plan {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse launch plan {}: {e}", path.display()))
    }

    pub fn resolve_workers(&self, bin_dir: Option<&Path>) -> Vec<ResolvedWorker> {
        self.workers
            .iter()
            .filter(|w| w.kind == "afl")
            .filter_map(|w| {
                let launch = w.afl_launch.as_ref()?;
                if launch.target_cmd.is_empty() {
                    return None;
                }
                let env = parse_env_prefix(&launch.env_prefix);
                let timeout_ms = parse_timeout_ms(&launch.afl_args_pre_input).unwrap_or(1000);
                let schedule = parse_flag_value(&launch.afl_args_post_input, "-p")
                    .unwrap_or_else(|| "fast".to_string());
                let max_input_size = env
                    .get("AFL_MAX_INPUT_SIZE")
                    .or_else(|| env.get("FUZZ_MAX_INPUT_SIZE"))
                    .and_then(|v| v.parse::<usize>().ok())
                    .or_else(|| {
                        parse_flag_value(&launch.afl_args_pre_input, "-G")
                            .and_then(|v| v.parse::<usize>().ok())
                    })
                    .unwrap_or(4096);
                let map_size = env
                    .get("AFL_MAP_SIZE")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(524_288);

                let dict_file = parse_flag_value(&launch.afl_args_pre_input, "-x").map(PathBuf::from);
                let cmplog_bin = parse_flag_value(&launch.afl_args_pre_input, "-c")
                    .map(PathBuf::from)
                    .or_else(|| {
                        launch
                            .cmplog_name
                            .as_ref()
                            .and_then(|n| bin_dir.map(|bd| bd.join(n)))
                    });
                let aux_bin = parse_flag_value(&launch.afl_args_pre_input, "-w")
                    .map(PathBuf::from)
                    .or_else(|| {
                        launch
                            .aux_name
                            .as_ref()
                            .and_then(|n| bin_dir.map(|bd| bd.join(n)))
                    });

                let mutator_so = env
                    .get("AFL_CUSTOM_MUTATOR_LIBRARY")
                    .map(PathBuf::from)
                    .or_else(|| {
                        launch.mutator_name.as_ref().and_then(|name| {
                            bin_dir.map(|bd| bd.join(name))
                        })
                    });
                let mutator_only = env
                    .get("AFL_CUSTOM_MUTATOR_ONLY")
                    .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);

                let output_dir = w
                    .output_dir
                    .clone()
                    .or_else(|| self.primary_afl_dir.clone())
                    .unwrap_or_else(|| self.fuzz_dir.join("afl"));

                let sync_group = w.sync_group.clone().unwrap_or_else(|| {
                    output_dir
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("afl")
                        .to_string()
                });

                let header_bytes = w.header_bytes.unwrap_or_else(|| {
                    env.get("PRISM_MUTATOR_HEADER_BYTES")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(if w.shape == "cruby_exec" { 4 } else { 0 })
                });

                let fuzzer = if w.fuzzer.is_empty() {
                    w.id.clone()
                } else {
                    w.fuzzer.clone()
                };

                Some(ResolvedWorker {
                    id: w.id.clone(),
                    fuzzer,
                    shape: w.shape.clone(),
                    sync_group,
                    peer_import_groups: w.peer_import_groups.clone(),
                    header_bytes,
                    target_cmd: launch.target_cmd.clone(),
                    env,
                    input_dir: launch.input_dir.clone(),
                    output_dir,
                    schedule,
                    timeout_ms,
                    max_input_size,
                    map_size,
                    dict_file,
                    mutator_so,
                    mutator_only,
                    cmplog_bin,
                    aux_bin,
                    ijon: w.ijon,
                    grammar: w.grammar.clone(),
                    gen_plugin: w.gen_plugin.clone(),
                    ulimit_v_kb: launch.ulimit_v_kb,
                    is_persistent: w.shape != "cruby_exec",
                })
            })
            .collect()
    }
}

fn parse_env_prefix(tokens: &[String]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for tok in tokens {
        if let Some((k, v)) = tok.split_once('=') {
            let unquoted = v
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .or_else(|| v.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                .unwrap_or(v);
            map.insert(k.to_string(), unquoted.to_string());
        }
    }
    map
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == flag {
            return it.next().cloned();
        }
    }
    None
}

fn parse_timeout_ms(args: &[String]) -> Option<u64> {
    let raw = parse_flag_value(args, "-t")?;
    let cleaned = raw.trim_end_matches('+');
    cleaned.parse::<u64>().ok()
}
