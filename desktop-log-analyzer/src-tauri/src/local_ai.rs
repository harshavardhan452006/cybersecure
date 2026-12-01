use crate::models::{AiStatus, DiscoveredGgufModel, GgufModelPreset};
use candle_core::quantized::gguf_file;
use candle_core::{DType, Device, Tensor};
use candle_transformers::generation::LogitsProcessor;
use candle_transformers::models::{
    quantized_gemma3, quantized_llama, quantized_phi3, quantized_qwen2, quantized_qwen3,
};
use futures_util::StreamExt;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter};
use walkdir::WalkDir;

pub fn get_model_presets() -> Vec<GgufModelPreset> {
    vec![
        GgufModelPreset {
            id: "qwen2.5-1.5b-q4".into(),
            name: "Qwen2.5 1.5B Instruct (Q4_K_M)".into(),
            filename: "qwen2.5-1.5b-instruct-q4_k_m.gguf".into(),
            architecture: "qwen2".into(),
            size_label: "~1.12 GB".into(),
            approx_bytes: 1_118_000_000,
            download_url: "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf?download=true".into(),
            description: "Best balance of reasoning quality and speed on standard laptop CPUs for plain-language threat & crash explanations.".into(),
            recommended: true,
        },
        GgufModelPreset {
            id: "qwen2.5-0.5b-q4".into(),
            name: "Qwen2.5 0.5B Instruct (Q4_K_M)".into(),
            filename: "qwen2.5-0.5b-instruct-q4_k_m.gguf".into(),
            architecture: "qwen2".into(),
            size_label: "~491 MB".into(),
            approx_bytes: 491_000_000,
            download_url: "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf?download=true".into(),
            description: "Ultra-lightweight model that downloads fast and runs smoothly even on 8 GB RAM laptops.".into(),
            recommended: false,
        },
        GgufModelPreset {
            id: "llama-3.2-1b-q4".into(),
            name: "Llama 3.2 1B Instruct (Q4_K_M)".into(),
            filename: "Llama-3.2-1B-Instruct-Q4_K_M.gguf".into(),
            architecture: "llama".into(),
            size_label: "~808 MB".into(),
            approx_bytes: 808_000_000,
            download_url: "https://huggingface.co/bartowski/Llama-3.2-1B-Instruct-GGUF/resolve/main/Llama-3.2-1B-Instruct-Q4_K_M.gguf?download=true".into(),
            description: "Compact Meta Llama 3.2 instruct model suited for concise log triage and remediation checklists.".into(),
            recommended: false,
        },
    ]
}

pub fn models_storage_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("CyberSecureLogGuard").join("models");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn scan_local_gguf_models() -> Vec<DiscoveredGgufModel> {
    let mut search_roots: Vec<(&str, PathBuf)> = vec![("models_dir", models_storage_dir())];

    if let Some(up) = std::env::var_os("USERPROFILE") {
        let home = PathBuf::from(up);
        search_roots.push(("downloads", home.join("Downloads")));
        search_roots.push(("huggingface", home.join(".cache").join("huggingface")));
        search_roots.push(("huggingface", home.join(".lmstudio").join("models")));
        search_roots.push(("ollama_blob", home.join(".ollama").join("models").join("blobs")));
    }

    let mut found = Vec::new();
    let mut seen = HashSet::new();

    for (source, root) in search_roots {
        if !root.exists() {
            continue;
        }
        let max_depth = if source == "ollama_blob" { 1 } else { 5 };
        for entry in WalkDir::new(&root)
            .max_depth(max_depth)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path().to_path_buf();
            if seen.contains(&p) {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            // Skip tiny non-LLM files
            if meta.len() < 40_000_000 {
                continue;
            }
            let ext_is_gguf = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.eq_ignore_ascii_case("gguf"))
                .unwrap_or(false);
            if !ext_is_gguf && source != "ollama_blob" {
                continue;
            }
            if !has_gguf_magic(&p) {
                continue;
            }
            seen.insert(p.clone());
            found.push(inspect_gguf_file(&p, source, meta.len()));
            if found.len() >= 25 {
                return found;
            }
        }
    }

    found
}

fn has_gguf_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && &magic == b"GGUF"
}

pub fn inspect_gguf_file(path: &Path, source: &str, size_bytes: u64) -> DiscoveredGgufModel {
    let mut name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "model.gguf".to_string());
    let mut architecture = None;
    let mut context_length = None;

    if let Ok(file) = File::open(path) {
        let mut reader = BufReader::new(file);
        if let Ok(ct) = gguf_file::Content::read(&mut reader) {
            if let Some(gguf_file::Value::String(n)) = ct.metadata.get("general.name") {
                if !n.trim().is_empty() {
                    name = n.clone();
                }
            }
            if let Some(gguf_file::Value::String(arch)) = ct.metadata.get("general.architecture") {
                architecture = Some(arch.clone());
                let ctx_key = format!("{arch}.context_length");
                if let Some(ctx_val) = ct.metadata.get(&ctx_key) {
                    context_length = ctx_val.to_u32().ok();
                }
            }
        }
    }

    DiscoveredGgufModel {
        name,
        path: path.to_string_lossy().to_string(),
        size_bytes,
        source: source.to_string(),
        architecture,
        quantization: infer_quant_tag(&path.to_string_lossy()),
        context_length,
    }
}

fn infer_quant_tag(s: &str) -> Option<String> {
    let up = s.to_ascii_uppercase();
    for tag in ["Q4_K_M", "Q4_K_S", "Q5_K_M", "Q6_K", "Q8_0", "Q4_0"] {
        if up.contains(tag) {
            return Some(tag.to_string());
        }
    }
    None
}

enum QuantizedBackend {
    Llama(quantized_llama::ModelWeights),
    Qwen2(quantized_qwen2::ModelWeights),
    Qwen3(quantized_qwen3::ModelWeights),
    Phi3(quantized_phi3::ModelWeights),
    Gemma3(quantized_gemma3::ModelWeights),
}

impl QuantizedBackend {
    fn forward(&mut self, input: &Tensor, index_pos: usize) -> candle_core::Result<Tensor> {
        match self {
            QuantizedBackend::Llama(m) => m.forward(input, index_pos),
            QuantizedBackend::Qwen2(m) => m.forward(input, index_pos),
            QuantizedBackend::Qwen3(m) => m.forward(input, index_pos),
            QuantizedBackend::Phi3(m) => m.forward(input, index_pos),
            QuantizedBackend::Gemma3(m) => m.forward(input, index_pos),
        }
    }

    fn clear_kv_cache(&mut self) {
        match self {
            QuantizedBackend::Llama(m) => m.clear_kv_cache(),
            QuantizedBackend::Qwen2(m) => m.clear_kv_cache(),
            QuantizedBackend::Qwen3(m) => m.clear_kv_cache(),
            QuantizedBackend::Phi3(_) | QuantizedBackend::Gemma3(_) => {
                // Re-checked: forward at index_pos == 0 resets KV cache cleanly
            }
        }
    }
}

#[derive(Clone)]
struct GgufTokenizer {
    model_kind: String, // "gpt2" | "llama"
    vocab: Vec<String>,
    token_to_id: HashMap<String, u32>,
    special_tokens: Vec<(String, u32)>,
    merges: HashMap<(String, String), usize>,
    bos_id: Option<u32>,
    eos_ids: HashSet<u32>,
    byte_encoder: [char; 256],
    byte_decoder: HashMap<char, u8>,
}

impl GgufTokenizer {
    fn from_gguf(ct: &gguf_file::Content) -> Result<Self, String> {
        let model_kind = match ct.metadata.get("tokenizer.ggml.model") {
            Some(gguf_file::Value::String(s)) => s.clone(),
            _ => "gpt2".to_string(),
        };

        let tokens_val = ct
            .metadata
            .get("tokenizer.ggml.tokens")
            .ok_or_else(|| "GGUF missing tokenizer.ggml.tokens metadata".to_string())?;
        let gguf_file::Value::Array(arr) = tokens_val else {
            return Err("Invalid tokenizer.ggml.tokens format".to_string());
        };

        let mut vocab = Vec::with_capacity(arr.len());
        let mut token_to_id = HashMap::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let tok = match item {
                gguf_file::Value::String(s) => s.clone(),
                _ => String::new(),
            };
            token_to_id.insert(tok.clone(), i as u32);
            vocab.push(tok);
        }

        let mut merges = HashMap::new();
        if let Some(gguf_file::Value::Array(m_arr)) = ct.metadata.get("tokenizer.ggml.merges") {
            for (rank, item) in m_arr.iter().enumerate() {
                if let gguf_file::Value::String(pair) = item {
                    if let Some((a, b)) = pair.split_once(' ') {
                        merges.insert((a.to_string(), b.to_string()), rank);
                    }
                }
            }
        }

        let bos_id = ct
            .metadata
            .get("tokenizer.ggml.bos_token_id")
            .and_then(|v| v.to_u32().ok());
        let mut eos_ids = HashSet::new();
        if let Some(eos) = ct
            .metadata
            .get("tokenizer.ggml.eos_token_id")
            .and_then(|v| v.to_u32().ok())
        {
            eos_ids.insert(eos);
        }

        let mut special_tokens = Vec::new();
        // Collect control tokens from token_type == 3 or well-known delimiters
        if let Some(gguf_file::Value::Array(tt_arr)) = ct.metadata.get("tokenizer.ggml.token_type") {
            for (i, tt) in tt_arr.iter().enumerate() {
                if tt.to_u32().ok() == Some(3) {
                    if let Some(tok) = vocab.get(i) {
                        if tok.len() >= 3 {
                            special_tokens.push((tok.clone(), i as u32));
                            if matches!(
                                tok.as_str(),
                                "<|im_end|>" | "<|eot_id|>" | "<|end|>" | "<end_of_turn>" | "</s>" | "<|endoftext|>"
                            ) {
                                eos_ids.insert(i as u32);
                            }
                        }
                    }
                }
            }
        }
        for known in [
            "<|im_start|>",
            "<|im_end|>",
            "<|endoftext|>",
            "<|begin_of_text|>",
            "<|end_of_text|>",
            "<|start_header_id|>",
            "<|end_header_id|>",
            "<|eot_id|>",
            "<|system|>",
            "<|user|>",
            "<|assistant|>",
            "<|end|>",
            "<start_of_turn>",
            "<end_of_turn>",
        ] {
            if let Some(&id) = token_to_id.get(known) {
                if !special_tokens.iter().any(|(s, _)| s == known) {
                    special_tokens.push((known.to_string(), id));
                }
                if matches!(
                    known,
                    "<|im_end|>" | "<|eot_id|>" | "<|end|>" | "<end_of_turn>" | "<|endoftext|>" | "<|end_of_text|>"
                ) {
                    eos_ids.insert(id);
                }
            }
        }
        special_tokens.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

        let (byte_encoder, byte_decoder) = build_gpt2_byte_tables();
        Ok(Self {
            model_kind,
            vocab,
            token_to_id,
            special_tokens,
            merges,
            bos_id,
            eos_ids,
            byte_encoder,
            byte_decoder,
        })
    }

    fn format_chat_prompt(&self, arch: &str, system: &str, user: &str) -> String {
        let has = |tok: &str| self.token_to_id.contains_key(tok);
        if has("<|im_start|>") {
            format!(
                "<|im_start|>system\n{system}<|im_end|>\n<|im_start|>user\n{user}<|im_end|>\n<|im_start|>assistant\n"
            )
        } else if has("<|start_header_id|>") {
            let bos = if has("<|begin_of_text|>") {
                "<|begin_of_text|>"
            } else {
                ""
            };
            format!(
                "{bos}<|start_header_id|>system<|end_header_id|>\n\n{system}<|eot_id|><|start_header_id|>user<|end_header_id|>\n\n{user}<|eot_id|><|start_header_id|>assistant<|end_header_id|>\n\n"
            )
        } else if has("<|user|>") && has("<|end|>") {
            format!("<|system|>\n{system}<|end|>\n<|user|>\n{user}<|end|>\n<|assistant|>\n")
        } else if arch.contains("gemma") && has("<start_of_turn>") {
            format!("<start_of_turn>user\n{system}\n\n{user}<end_of_turn>\n<start_of_turn>model\n")
        } else {
            format!("### System:\n{system}\n\n### User:\n{user}\n\n### Assistant:\n")
        }
    }

    fn encode(&self, text: &str) -> Vec<u32> {
        let mut ids = Vec::new();
        let mut remaining = text;

        while !remaining.is_empty() {
            // Find earliest special token
            let mut earliest: Option<(usize, &str, u32)> = None;
            for (tok, id) in &self.special_tokens {
                if let Some(pos) = remaining.find(tok.as_str()) {
                    if earliest.map(|e| pos < e.0).unwrap_or(true) {
                        earliest = Some((pos, tok.as_str(), *id));
                    }
                }
            }

            match earliest {
                Some((pos, tok, id)) => {
                    if pos > 0 {
                        self.encode_ordinary(&remaining[..pos], &mut ids);
                    }
                    ids.push(id);
                    remaining = &remaining[pos + tok.len()..];
                }
                None => {
                    self.encode_ordinary(remaining, &mut ids);
                    break;
                }
            }
        }
        ids
    }

    fn encode_ordinary(&self, text: &str, out: &mut Vec<u32>) {
        if self.model_kind == "gpt2" || !self.merges.is_empty() {
            // Split into pre-tokens preserving spaces/newlines cleanly so BPE stays accurate
            let chunks = split_pretokens(text);
            for chunk in chunks {
                let mut symbols: Vec<String> = if self.model_kind == "gpt2" {
                    chunk
                        .as_bytes()
                        .iter()
                        .map(|&b| self.byte_encoder[b as usize].to_string())
                        .collect()
                } else {
                    let norm = chunk.replace(' ', "\u{2581}");
                    norm.chars().map(|c| c.to_string()).collect()
                };

                self.apply_bpe_merges(&mut symbols);
                for sym in symbols {
                    if let Some(&id) = self.token_to_id.get(&sym) {
                        out.push(id);
                    } else {
                        for b in sym.as_bytes() {
                            let hex = format!("<0x{b:02X}>");
                            if let Some(&id) = self.token_to_id.get(&hex) {
                                out.push(id);
                            }
                        }
                    }
                }
            }
        } else {
            // SentencePiece greedy longest-prefix matching when merges are absent
            let norm = format!("\u{2581}{}", text.replace(' ', "\u{2581}"));
            let mut rest = norm.as_str();
            while !rest.is_empty() {
                let mut matched = None;
                let max_bytes = rest.len().min(48);
                for end in (1..=max_bytes).rev() {
                    if !rest.is_char_boundary(end) {
                        continue;
                    }
                    let slice = &rest[..end];
                    if let Some(&id) = self.token_to_id.get(slice) {
                        matched = Some((end, id));
                        break;
                    }
                }
                if let Some((len, id)) = matched {
                    out.push(id);
                    rest = &rest[len..];
                } else {
                    let ch = rest.chars().next().unwrap();
                    let mut buf = [0u8; 4];
                    let s = ch.encode_utf8(&mut buf);
                    for &b in s.as_bytes() {
                        let hex = format!("<0x{b:02X}>");
                        if let Some(&id) = self.token_to_id.get(&hex) {
                            out.push(id);
                        }
                    }
                    rest = &rest[ch.len_utf8()..];
                }
            }
        }
    }

    fn apply_bpe_merges(&self, word: &mut Vec<String>) {
        if word.len() < 2 || self.merges.is_empty() {
            return;
        }
        loop {
            let mut best_pair: Option<(usize, usize)> = None;
            let mut best_rank = usize::MAX;
            for i in 0..word.len().saturating_sub(1) {
                if let Some(&rank) = self.merges.get(&(word[i].clone(), word[i + 1].clone())) {
                    if rank < best_rank {
                        best_rank = rank;
                        best_pair = Some((i, rank));
                    }
                }
            }
            let Some((idx, _)) = best_pair else {
                break;
            };
            let merged = format!("{}{}", word[idx], word[idx + 1]);
            word[idx] = merged;
            word.remove(idx + 1);
            if word.len() < 2 {
                break;
            }
        }
    }

    fn decode_token_bytes(&self, id: u32) -> Vec<u8> {
        let Some(tok) = self.vocab.get(id as usize) else {
            return Vec::new();
        };
        if self.special_tokens.iter().any(|(s, _)| s == tok) {
            return Vec::new();
        }
        if tok.starts_with("<0x") && tok.ends_with('>') && tok.len() == 6 {
            if let Ok(b) = u8::from_str_radix(&tok[3..5], 16) {
                return vec![b];
            }
        }
        if self.model_kind == "gpt2" {
            let mut bytes = Vec::with_capacity(tok.len());
            for ch in tok.chars() {
                if let Some(&b) = self.byte_decoder.get(&ch) {
                    bytes.push(b);
                } else {
                    let mut tmp = [0u8; 4];
                    bytes.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                }
            }
            bytes
        } else {
            tok.replace('\u{2581}', " ").into_bytes()
        }
    }
}

fn split_pretokens(text: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut cur = String::new();
    let mut prev_space = false;

    for ch in text.chars() {
        if ch == '\n' || ch == '\r' {
            if !cur.is_empty() {
                chunks.push(std::mem::take(&mut cur));
            }
            chunks.push(ch.to_string());
            prev_space = false;
        } else if ch == ' ' {
            if !cur.is_empty() && !prev_space {
                chunks.push(std::mem::take(&mut cur));
            }
            cur.push(ch);
            prev_space = true;
        } else if ch.is_ascii_punctuation() {
            if !cur.is_empty() && !prev_space {
                chunks.push(std::mem::take(&mut cur));
            }
            cur.push(ch);
            chunks.push(std::mem::take(&mut cur));
            prev_space = false;
        } else {
            cur.push(ch);
            prev_space = false;
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

fn build_gpt2_byte_tables() -> ([char; 256], HashMap<char, u8>) {
    let mut bs: Vec<u8> = (b'!'..=b'~').collect();
    bs.extend(0xA1u8..=0xACu8);
    bs.extend(0xAEu8..=0xFFu8);
    let mut cs: Vec<u32> = bs.iter().map(|&b| b as u32).collect();
    let mut n = 0u32;
    for b in 0u8..=255u8 {
        if !bs.contains(&b) {
            bs.push(b);
            cs.push(256 + n);
            n += 1;
        }
    }
    let mut encoder = ['\0'; 256];
    let mut decoder = HashMap::with_capacity(256);
    for (b, c_code) in bs.into_iter().zip(cs.into_iter()) {
        let ch = char::from_u32(c_code).unwrap_or(' ');
        encoder[b as usize] = ch;
        decoder.insert(ch, b);
    }
    (encoder, decoder)
}

struct LoadedModel {
    backend: QuantizedBackend,
    tokenizer: GgufTokenizer,
    architecture: String,
    model_name: String,
    model_path: String,
}

pub struct LocalAiEngine {
    loaded: Arc<Mutex<Option<LoadedModel>>>,
    status: Arc<Mutex<AiStatus>>,
    cancel_flag: Arc<AtomicBool>,
    download_cancel: Arc<AtomicBool>,
}

impl LocalAiEngine {
    pub fn new() -> Self {
        Self {
            loaded: Arc::new(Mutex::new(None)),
            status: Arc::new(Mutex::new(AiStatus {
                loaded: false,
                loading: false,
                generating: false,
                model_name: None,
                model_path: None,
                architecture: None,
                vocab_size: None,
                last_error: None,
            })),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            download_cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn get_status(&self) -> AiStatus {
        self.status.lock().unwrap().clone()
    }

    pub fn stop_generation(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.download_cancel.store(true, Ordering::SeqCst);
    }

    pub fn load_model(&self, path_str: String, app: AppHandle) -> Result<AiStatus, String> {
        let path = PathBuf::from(&path_str);
        if !path.exists() {
            return Err(format!("GGUF file does not exist: {path_str}"));
        }

        {
            let mut st = self.status.lock().unwrap();
            st.loading = true;
            st.last_error = None;
            let _ = app.emit("ai://status", st.clone());
        }

        let res = (|| -> Result<LoadedModel, String> {
            let file = File::open(&path).map_err(|e| format!("Cannot open GGUF: {e}"))?;
            let mut reader = BufReader::new(file);
            let ct = gguf_file::Content::read(&mut reader)
                .map_err(|e| format!("Invalid GGUF file: {e}"))?;

            let arch = ct
                .metadata
                .get("general.architecture")
                .and_then(|v| match v {
                    gguf_file::Value::String(s) => Some(s.to_ascii_lowercase()),
                    _ => None,
                })
                .unwrap_or_else(|| "llama".to_string());

            let model_name = ct
                .metadata
                .get("general.name")
                .and_then(|v| match v {
                    gguf_file::Value::String(s) => Some(s.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| {
                    path.file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "Local GGUF".into())
                });

            let tokenizer = GgufTokenizer::from_gguf(&ct)?;
            let device = Device::Cpu;

            let backend = match arch.as_str() {
                "qwen2" => QuantizedBackend::Qwen2(
                    quantized_qwen2::ModelWeights::from_gguf(ct, &mut reader, &device)
                        .map_err(|e| format!("Failed loading Qwen2 GGUF: {e}"))?,
                ),
                "qwen3" => QuantizedBackend::Qwen3(
                    quantized_qwen3::ModelWeights::from_gguf(ct, &mut reader, &device)
                        .map_err(|e| format!("Failed loading Qwen3 GGUF: {e}"))?,
                ),
                "phi3" => QuantizedBackend::Phi3(
                    quantized_phi3::ModelWeights::from_gguf(false, ct, &mut reader, &device)
                        .map_err(|e| format!("Failed loading Phi3 GGUF: {e}"))?,
                ),
                "gemma3" | "gemma2" | "gemma" => QuantizedBackend::Gemma3(
                    quantized_gemma3::ModelWeights::from_gguf(ct, &mut reader, &device)
                        .map_err(|e| format!("Failed loading Gemma GGUF: {e}"))?,
                ),
                "llama" | "mistral" => QuantizedBackend::Llama(
                    quantized_llama::ModelWeights::from_gguf(ct, &mut reader, &device)
                        .map_err(|e| format!("Failed loading Llama GGUF: {e}"))?,
                ),
                other => {
                    // Attempt Llama-compatible fallback for compatible derivatives
                    QuantizedBackend::Llama(
                        quantized_llama::ModelWeights::from_gguf(ct, &mut reader, &device)
                            .map_err(|e| format!("Unsupported GGUF architecture '{other}': {e}"))?,
                    )
                }
            };

            Ok(LoadedModel {
                backend,
                tokenizer,
                architecture: arch,
                model_name,
                model_path: path_str.clone(),
            })
        })();

        match res {
            Ok(model) => {
                let vocab_size = model.tokenizer.vocab.len();
                let mut st = self.status.lock().unwrap();
                st.loaded = true;
                st.loading = false;
                st.model_name = Some(model.model_name.clone());
                st.model_path = Some(model.model_path.clone());
                st.architecture = Some(model.architecture.clone());
                st.vocab_size = Some(vocab_size);
                st.last_error = None;
                let snapshot = st.clone();
                drop(st);

                *self.loaded.lock().unwrap() = Some(model);
                let _ = app.emit("ai://status", snapshot.clone());
                Ok(snapshot)
            }
            Err(err) => {
                let mut st = self.status.lock().unwrap();
                st.loaded = false;
                st.loading = false;
                st.last_error = Some(err.clone());
                let _ = app.emit("ai://status", st.clone());
                Err(err)
            }
        }
    }

    pub fn generate_async(
        &self,
        request_id: String,
        system_prompt: String,
        user_prompt: String,
        max_tokens: usize,
        app: AppHandle,
        on_complete: impl FnOnce(String) + Send + 'static,
    ) -> Result<(), String> {
        {
            let guard = self.loaded.lock().unwrap();
            if guard.is_none() {
                return Err("No local .gguf model loaded. Select or download a GGUF model first.".into());
            }
        }
        {
            let mut st = self.status.lock().unwrap();
            if st.generating {
                return Err("Local AI is already generating a response. Stop it first.".into());
            }
            st.generating = true;
            st.last_error = None;
            let _ = app.emit("ai://status", st.clone());
        }

        self.cancel_flag.store(false, Ordering::SeqCst);
        let loaded_arc = self.loaded.clone();
        let status_arc = self.status.clone();
        let cancel_flag = self.cancel_flag.clone();

        std::thread::spawn(move || {
            let mut full_output = String::new();
            let result = (|| -> Result<String, String> {
                let mut guard = loaded_arc.lock().unwrap();
                let Some(model) = guard.as_mut() else {
                    return Err("Model unloaded".into());
                };
                model.backend.clear_kv_cache();

                let prompt = model
                    .tokenizer
                    .format_chat_prompt(&model.architecture, &system_prompt, &user_prompt);
                let mut tokens = model.tokenizer.encode(&prompt);
                if let Some(bos) = model.tokenizer.bos_id {
                    if tokens.first().copied() != Some(bos) && !prompt.contains("<|begin_of_text|>") && !prompt.contains("<|im_start|>") {
                        tokens.insert(0, bos);
                    }
                }
                if tokens.is_empty() {
                    return Err("Empty prompt tokens".into());
                }
                // Cap prompt context to protect laptop RAM/latency
                if tokens.len() > 1400 {
                    tokens.truncate(1400);
                }

                let device = Device::Cpu;
                let mut logits_processor = LogitsProcessor::new(299_792_458, Some(0.35), Some(0.9));

                // Prefill prompt tokens in one batch
                let input = Tensor::new(tokens.as_slice(), &device)
                    .map_err(|e| format!("Tensor error: {e}"))?
                    .unsqueeze(0)
                    .map_err(|e| format!("Unsqueeze error: {e}"))?;
                let logits = model
                    .backend
                    .forward(&input, 0)
                    .map_err(|e| format!("Prefill inference error: {e}"))?;
                let logits = logits
                    .squeeze(0)
                    .map_err(|e| format!("Logits squeeze error: {e}"))?;

                let mut all_tokens = tokens.clone();
                let mut next_token = sample_with_repeat_penalty(
                    &logits,
                    &mut logits_processor,
                    &all_tokens,
                    1.12,
                )?;

                let mut byte_buf: Vec<u8> = Vec::new();
                let prompt_len = tokens.len();

                for step in 0..max_tokens {
                    if cancel_flag.load(Ordering::Relaxed)
                        || model.tokenizer.eos_ids.contains(&next_token)
                    {
                        break;
                    }

                    all_tokens.push(next_token);
                    byte_buf.extend_from_slice(&model.tokenizer.decode_token_bytes(next_token));

                    // Flush complete valid UTF-8 prefix
                    if let Some(valid_text) = take_valid_utf8(&mut byte_buf) {
                        if !valid_text.is_empty() {
                            full_output.push_str(&valid_text);
                            let _ = app.emit(
                                "ai://token",
                                serde_json::json!({
                                    "requestId": request_id,
                                    "token": valid_text,
                                }),
                            );
                        }
                    }

                    let pos = prompt_len + step;
                    let step_input = Tensor::new(&[next_token], &device)
                        .map_err(|e| format!("Step tensor error: {e}"))?
                        .unsqueeze(0)
                        .map_err(|e| format!("Step unsqueeze error: {e}"))?;
                    let step_logits = model
                        .backend
                        .forward(&step_input, pos)
                        .map_err(|e| format!("Decode error: {e}"))?
                        .squeeze(0)
                        .map_err(|e| format!("Decode squeeze error: {e}"))?;

                    next_token = sample_with_repeat_penalty(
                        &step_logits,
                        &mut logits_processor,
                        &all_tokens,
                        1.12,
                    )?;
                }

                if !byte_buf.is_empty() {
                    let tail = String::from_utf8_lossy(&byte_buf).into_owned();
                    full_output.push_str(&tail);
                }

                Ok(full_output.trim().to_string())
            })();

            {
                let mut st = status_arc.lock().unwrap();
                st.generating = false;
                match &result {
                    Ok(_) => st.last_error = None,
                    Err(e) => st.last_error = Some(e.clone()),
                }
                let _ = app.emit("ai://status", st.clone());
            }

            match result {
                Ok(text) => {
                    let _ = app.emit(
                        "ai://done",
                        serde_json::json!({
                            "requestId": request_id,
                            "text": text,
                            "error": serde_json::Value::Null,
                        }),
                    );
                    on_complete(text);
                }
                Err(err) => {
                    let _ = app.emit(
                        "ai://done",
                        serde_json::json!({
                            "requestId": request_id,
                            "text": full_output,
                            "error": err,
                        }),
                    );
                }
            }
        });

        Ok(())
    }

    pub async fn download_preset(
        &self,
        preset_id: &str,
        app: AppHandle,
    ) -> Result<DiscoveredGgufModel, String> {
        let preset = get_model_presets()
            .into_iter()
            .find(|p| p.id == preset_id)
            .ok_or_else(|| format!("Unknown preset: {preset_id}"))?;

        self.download_cancel.store(false, Ordering::SeqCst);
        let dest = models_storage_dir().join(&preset.filename);
        let part = models_storage_dir().join(format!("{}.part", preset.filename));

        let client = reqwest::Client::builder()
            .user_agent("CYBERSECURE-LogGuard/0.1")
            .build()
            .map_err(|e| format!("HTTP client error: {e}"))?;

        let resp = client
            .get(&preset.download_url)
            .send()
            .await
            .map_err(|e| format!("Download request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Server returned HTTP {}", resp.status()));
        }

        let total = resp.content_length().unwrap_or(preset.approx_bytes);
        let mut downloaded: u64 = 0;
        let mut file = File::create(&part).map_err(|e| format!("Cannot create file: {e}"))?;
        let mut stream = resp.bytes_stream();
        let mut last_emit = std::time::Instant::now();

        while let Some(chunk_res) = stream.next().await {
            if self.download_cancel.load(Ordering::Relaxed) {
                let _ = std::fs::remove_file(&part);
                return Err("Model download cancelled.".into());
            }
            let chunk = chunk_res.map_err(|e| format!("Stream read error: {e}"))?;
            file.write_all(&chunk)
                .map_err(|e| format!("Disk write error: {e}"))?;
            downloaded += chunk.len() as u64;

            if last_emit.elapsed() >= std::time::Duration::from_millis(250) {
                last_emit = std::time::Instant::now();
                let pct = ((downloaded as f64 / total.max(1) as f64) * 100.0).min(99.9);
                let _ = app.emit(
                    "ai://download-progress",
                    serde_json::json!({
                        "presetId": preset.id,
                        "downloadedBytes": downloaded,
                        "totalBytes": total,
                        "percent": pct,
                    }),
                );
            }
        }
        drop(file);

        if !has_gguf_magic(&part) {
            let _ = std::fs::remove_file(&part);
            return Err("Downloaded file does not have a valid GGUF header.".into());
        }

        if dest.exists() {
            let _ = std::fs::remove_file(&dest);
        }
        std::fs::rename(&part, &dest)
            .map_err(|e| format!("Failed finalizing GGUF file: {e}"))?;

        let _ = app.emit(
            "ai://download-progress",
            serde_json::json!({
                "presetId": preset.id,
                "downloadedBytes": downloaded,
                "totalBytes": downloaded,
                "percent": 100.0,
            }),
        );

        let len = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(downloaded);
        Ok(inspect_gguf_file(&dest, "models_dir", len))
    }
}

fn sample_with_repeat_penalty(
    logits: &Tensor,
    processor: &mut LogitsProcessor,
    history: &[u32],
    penalty: f32,
) -> Result<u32, String> {
    let mut vec = logits
        .to_dtype(DType::F32)
        .and_then(|t| t.to_vec1::<f32>())
        .map_err(|e| format!("Logit vec error: {e}"))?;

    let tail_start = history.len().saturating_sub(64);
    for &tok in &history[tail_start..] {
        if let Some(val) = vec.get_mut(tok as usize) {
            if *val > 0.0 {
                *val /= penalty;
            } else {
                *val *= penalty;
            }
        }
    }

    let adjusted = Tensor::from_vec(vec, logits.shape(), logits.device())
        .map_err(|e| format!("Adjusted tensor error: {e}"))?;
    processor
        .sample(&adjusted)
        .map_err(|e| format!("Sampling error: {e}"))
}

fn take_valid_utf8(buf: &mut Vec<u8>) -> Option<String> {
    if buf.is_empty() {
        return None;
    }
    match std::str::from_utf8(buf) {
        Ok(s) => {
            let out = s.to_string();
            buf.clear();
            Some(out)
        }
        Err(e) => {
            let valid_up_to = e.valid_up_to();
            if valid_up_to == 0 {
                None
            } else {
                let out = String::from_utf8_lossy(&buf[..valid_up_to]).into_owned();
                buf.drain(0..valid_up_to);
                Some(out)
            }
        }
    }
}
