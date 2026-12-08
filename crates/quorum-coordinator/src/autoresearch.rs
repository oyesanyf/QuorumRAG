//! Autonomous Retrieval, RRF, and Chunking Benchmark Ratchet (`quorum-autoresearch`).
//!
//! Clean-room, 100% local experiment loop tailored to QuorumRAG's architecture:
//! - Instruction spec: `crates/quorum-coordinator/AUTORESEARCH_PROGRAM.md`
//! - Mutable target: `config/retrieval_ratchet_params.json` (`RetrievalRatchetParams`)
//! - Isolated local execution: every trial chunks a multi-domain corpus via `TextChunker`,
//!   embeds with `DeterministicOfflineEngine` (768-dim L2-normalized), indexes into a fresh
//!   `tempfile::tempdir()` `StorageEngine`, queries via `StorageEngine::search_hybrid_with_params`,
//!   optionally fuses simulated peer corroboration via `RrfCombiner::fuse_rankings_with_peers_boost`,
//!   reranks via `CrossSignalReranker::rerank_with_weights`, synthesizes via
//!   `DeterministicOfflineSynthesisEngine::synthesize`, and scores via immutable `RagEvalHarness`.
//! - Dual-mode proposer: deterministic SplitMix64 multi-scale coordinate/annealing mutator by
//!   default, or optional local loopback Ollama (`--use-llm`) with strict 400ms tag probe timeout.

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::Utc;
use quorum_contract::{DeterministicOfflineEngine, EmbeddingGenerator};
use quorum_ingest::{ChunkerConfig, TextChunker};
use quorum_storage::{HybridSearchParams, StorageConfig, StorageEngine};
use quorum_types::{CandidateChunkDto, DocumentChunk, ScoredChunk};
use serde::{Deserialize, Serialize};

use crate::adaptive_rag::plan_adaptive_query;
use crate::fusion::RrfCombiner;
use crate::offline_engine::DeterministicOfflineSynthesisEngine;
use crate::rag_eval::RagEvalHarness;
use crate::reranker::{CrossSignalReranker, RerankerConfig, RerankerWeights};
use crate::typed_extractor::is_loopback_endpoint;

/// Hard upper bound on P95 query latency (ms) before a candidate is rejected.
pub const MAX_P95_LATENCY_MS: f64 = 450.0;

/// Strict 400ms probe timeout for local loopback Ollama `/api/tags`.
pub const OLLAMA_PROBE_TIMEOUT: Duration = Duration::from_millis(400);

/// Chunking parameters explored by the retrieval ratchet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkerRatchetParams {
    pub target_chunk_size: usize,
    pub chunk_overlap: usize,
    pub min_chunk_size: usize,
}

impl Default for ChunkerRatchetParams {
    fn default() -> Self {
        let def = ChunkerConfig::default();
        Self {
            target_chunk_size: def.target_chunk_size,
            chunk_overlap: def.chunk_overlap,
            min_chunk_size: def.min_chunk_size,
        }
    }
}

/// Hybrid RRF parameters explored by the retrieval ratchet.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridRrfRatchetParams {
    pub rrf_k: f32,
    pub dense_weight: f32,
    pub sparse_weight: f32,
    pub candidate_multiplier: usize,
    pub multi_peer_consensus_boost: f32,
}

impl Default for HybridRrfRatchetParams {
    fn default() -> Self {
        Self {
            rrf_k: 60.0,
            dense_weight: 0.05,
            sparse_weight: 1.0,
            candidate_multiplier: 2,
            multi_peer_consensus_boost: 1.25,
        }
    }
}

/// Second-stage cross-signal reranker parameters explored by the retrieval ratchet.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RerankerRatchetParams {
    pub distractor_floor_ratio: f32,
    pub min_retained: usize,
    pub prior_weight: f32,
    pub subject_exact_bonus: f32,
    pub lexical_weight: f32,
    pub proximity_bonus: f32,
    pub sub_q_weight: f32,
}

impl Default for RerankerRatchetParams {
    fn default() -> Self {
        let cfg = RerankerConfig::default();
        let w = RerankerWeights::default();
        Self {
            distractor_floor_ratio: cfg.distractor_floor_ratio,
            min_retained: cfg.min_retained,
            prior_weight: w.prior_weight,
            subject_exact_bonus: w.subject_exact_bonus,
            lexical_weight: w.lexical_weight,
            proximity_bonus: w.proximity_bonus,
            sub_q_weight: w.sub_q_weight,
        }
    }
}

/// Complete scoped mutable parameter vector (`config/retrieval_ratchet_params.json`).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievalRatchetParams {
    pub chunker: ChunkerRatchetParams,
    pub hybrid_rrf: HybridRrfRatchetParams,
    pub reranker: RerankerRatchetParams,
}

impl RetrievalRatchetParams {
    /// Fail-closed validation of all bounds, finiteness, and chunk overlap invariants.
    pub fn validate(&self) -> Result<(), String> {
        let c = &self.chunker;
        if !(256..=2048).contains(&c.target_chunk_size) {
            return Err(format!(
                "chunker.target_chunk_size {} out of range [256, 2048]",
                c.target_chunk_size
            ));
        }
        if !(32..=512).contains(&c.chunk_overlap) {
            return Err(format!(
                "chunker.chunk_overlap {} out of range [32, 512]",
                c.chunk_overlap
            ));
        }
        if c.chunk_overlap.saturating_mul(2) >= c.target_chunk_size {
            return Err(format!(
                "chunker.chunk_overlap * 2 ({}) must be < target_chunk_size ({})",
                c.chunk_overlap * 2,
                c.target_chunk_size
            ));
        }
        if !(20..=256).contains(&c.min_chunk_size) {
            return Err(format!(
                "chunker.min_chunk_size {} out of range [20, 256]",
                c.min_chunk_size
            ));
        }
        if c.min_chunk_size > c.target_chunk_size / 2 {
            return Err(format!(
                "chunker.min_chunk_size ({}) must be <= target_chunk_size / 2 ({})",
                c.min_chunk_size,
                c.target_chunk_size / 2
            ));
        }

        let h = &self.hybrid_rrf;
        check_f32_range("hybrid_rrf.rrf_k", h.rrf_k, 10.0, 120.0)?;
        check_f32_range("hybrid_rrf.dense_weight", h.dense_weight, 0.01, 2.5)?;
        check_f32_range("hybrid_rrf.sparse_weight", h.sparse_weight, 0.10, 2.5)?;
        if !(1..=6).contains(&h.candidate_multiplier) {
            return Err(format!(
                "hybrid_rrf.candidate_multiplier {} out of range [1, 6]",
                h.candidate_multiplier
            ));
        }
        check_f32_range(
            "hybrid_rrf.multi_peer_consensus_boost",
            h.multi_peer_consensus_boost,
            1.0,
            2.0,
        )?;

        let r = &self.reranker;
        check_f32_range(
            "reranker.distractor_floor_ratio",
            r.distractor_floor_ratio,
            0.05,
            0.60,
        )?;
        if !(1..=10).contains(&r.min_retained) {
            return Err(format!(
                "reranker.min_retained {} out of range [1, 10]",
                r.min_retained
            ));
        }
        check_f32_range("reranker.prior_weight", r.prior_weight, 0.10, 1.0)?;
        check_f32_range("reranker.subject_exact_bonus", r.subject_exact_bonus, 0.10, 0.80)?;
        check_f32_range("reranker.lexical_weight", r.lexical_weight, 0.05, 0.60)?;
        check_f32_range("reranker.proximity_bonus", r.proximity_bonus, 0.0, 0.40)?;
        check_f32_range("reranker.sub_q_weight", r.sub_q_weight, 0.05, 0.50)?;

        Ok(())
    }

    pub fn to_chunker_config(&self) -> ChunkerConfig {
        ChunkerConfig {
            target_chunk_size: self.chunker.target_chunk_size,
            chunk_overlap: self.chunker.chunk_overlap,
            min_chunk_size: self.chunker.min_chunk_size,
        }
    }

    pub fn to_hybrid_search_params(&self) -> HybridSearchParams {
        HybridSearchParams {
            rrf_k: self.hybrid_rrf.rrf_k,
            dense_weight: self.hybrid_rrf.dense_weight,
            sparse_weight: self.hybrid_rrf.sparse_weight,
            candidate_multiplier: self.hybrid_rrf.candidate_multiplier,
        }
    }

    pub fn to_reranker_config(&self) -> RerankerConfig {
        RerankerConfig {
            distractor_floor_ratio: self.reranker.distractor_floor_ratio,
            min_retained: self.reranker.min_retained,
        }
    }

    pub fn to_reranker_weights(&self) -> RerankerWeights {
        RerankerWeights {
            prior_weight: self.reranker.prior_weight,
            subject_exact_bonus: self.reranker.subject_exact_bonus,
            lexical_weight: self.reranker.lexical_weight,
            proximity_bonus: self.reranker.proximity_bonus,
            sub_q_weight: self.reranker.sub_q_weight,
        }
    }

    /// Short deterministic BLAKE3 fingerprint of the parameter snapshot.
    pub fn config_hash(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        let hex = blake3::hash(&json).to_hex().to_string();
        hex[..12.min(hex.len())].to_string()
    }

    /// Load and validate `RetrievalRatchetParams` from a JSON file.
    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read config '{}': {e}", path.display()))?;
        let parsed: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("Failed to parse config '{}': {e}", path.display()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Atomically persist `RetrievalRatchetParams` to a JSON file via temp + rename.
    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create parent dir '{}': {e}", parent.display()))?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize params: {e}"))?;
        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("params.json"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        std::fs::write(&tmp_path, format!("{json}\n"))
            .map_err(|e| format!("Failed to write temp params '{}': {e}", tmp_path.display()))?;
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        std::fs::rename(&tmp_path, path)
            .map_err(|e| format!("Failed to rename params to '{}': {e}", path.display()))?;
        Ok(())
    }
}

fn check_f32_range(name: &str, val: f32, min: f32, max: f32) -> Result<(), String> {
    if !val.is_finite() {
        return Err(format!("{name} must be finite (got {val})"));
    }
    if val < min || val > max {
        return Err(format!("{name} {val} out of range [{min}, {max}]"));
    }
    Ok(())
}

/// Fixed execution budget and output configuration for an autoresearch run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoresearchBudget {
    pub max_iterations: usize,
    pub per_iter_timeout_secs: u64,
    pub max_total_wall_secs: u64,
    pub seed: u64,
    pub use_llm: bool,
    pub ollama_endpoint: String,
    pub out_dir: PathBuf,
    pub best_params_out_path: Option<PathBuf>,
}

impl Default for AutoresearchBudget {
    fn default() -> Self {
        Self {
            max_iterations: 8,
            per_iter_timeout_secs: 30,
            max_total_wall_secs: 120,
            seed: 42,
            use_llm: false,
            ollama_endpoint: "http://127.0.0.1:11434".to_string(),
            out_dir: PathBuf::from("./logs/autoresearch"),
            best_params_out_path: None,
        }
    }
}

/// Curated document inside the immutable local benchmark oracle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkDocument {
    pub doc_id: String,
    pub file_path: String,
    pub content: String,
    pub access_tier: u8,
}

/// Curated benchmark query with ground-truth relevant document IDs and entity anchors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkQueryCase {
    pub query_id: String,
    pub query: String,
    pub relevant_doc_ids: Vec<String>,
    pub expected_entities: Vec<String>,
    pub simulated_peer_doc_ids: Vec<String>,
}

/// Immutable multi-domain local corpus for retrieval/RRF/chunking optimization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoresearchBenchmarkCorpus {
    pub documents: Vec<BenchmarkDocument>,
    pub queries: Vec<BenchmarkQueryCase>,
}

impl AutoresearchBenchmarkCorpus {
    /// Returns the curated multi-domain local corpus covering technical architecture,
    /// homonym disambiguation, multi-part compound queries, clinical specs, and adversarial
    /// roleplay/prompt-chrome distractors.
    pub fn default_curated() -> Self {
        let documents = vec![
            BenchmarkDocument {
                doc_id: "doc_consensus".to_string(),
                file_path: "D:/Corpus/Tech/Byzantine_Raft_Consensus_Architecture.md".to_string(),
                access_tier: 0,
                content: "\
# Byzantine Agreement and Raft Consensus Protocol\n\n\
QuorumRAG coordinates distributed peer replicas using a layered consensus protocol combining Raft leader election with Byzantine fault tolerant quorum verification. Every candidate chunk returned by remote peers carries an Ed25519 signature and a BLAKE3 content digest.\n\n\
## Multi-Peer Consensus Boost\n\
During scatter-gather federation, chunks independently corroborated by two or more distinct peers receive a multiplicative multi-peer consensus boost after Reciprocal Rank Fusion. Intra-peer deduplication limits each remote peer to a single vote per BLAKE3 chunk hash, preventing rank-stuffing attacks.\n\n\
## Quorum Verification\n\
State transitions require monotonic epoch numbers and verified peer attestations so stale or partitioned replicas cannot override the canonical index epoch.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_lancedb".to_string(),
                file_path: "D:/Corpus/Tech/LanceDB_Vector_Storage_Engine.md".to_string(),
                access_tier: 0,
                content: "\
# LanceDB Columnar Vector Indexing\n\n\
QuorumRAG stores 768-dimensional L2-normalized embedding vectors in an embedded LanceDB table backed by Apache Arrow columnar buffers. All Arrow and LanceDB types remain strictly encapsulated inside the storage crate so callers only observe pure domain structs.\n\n\
## SQL Pushdown and Pre-Filtering\n\
Vector similarity search enforces access tier bounds via SQL pre-filtering pushdown (`access_tier <= max_tier`) before ranking top candidates. Bounded 450ms timeouts protect interactive queries from tail stalls.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_tantivy".to_string(),
                file_path: "D:/Corpus/Tech/Tantivy_BM25_FullText_Index.md".to_string(),
                access_tier: 0,
                content: "\
# Tantivy BM25 Full-Text Search and Hybrid RRF\n\n\
Co-located with LanceDB, Tantivy maintains an inverted BM25 index over document chunks, file paths, and numeric access tiers. Hybrid retrieval runs Tantivy BM25 and LanceDB vector search concurrently via `tokio::join!` and merges both ranked lists using Reciprocal Rank Fusion (RRF).\n\n\
## Access Tier Enforcement\n\
Every Tantivy query applies a strict numeric range filter over `access_tier` (`0..=max_tier`) so restricted records are never surfaced to unauthorized callers. FST dictionary scans provide sub-millisecond point lookups by `chunk_id`.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_ed25519_acl".to_string(),
                file_path: "D:/Corpus/Security/Ed25519_Cryptographic_ACL.md".to_string(),
                access_tier: 0,
                content: "\
# Ed25519 Cryptographic Mesh ACL and Access Tiers\n\n\
QuorumRAG enforces zero-trust peer authorization with Ed25519 signed query envelopes and monotonic clock-skew drift guards. Each peer is assigned a maximum clearance tier (`Tier0Public`, `Tier1Internal`, `Tier2Confidential`, `Tier3Restricted`).\n\n\
## Clearance Boundary Enforcement\n\
Both Tantivy BM25 numeric range filters and LanceDB SQL predicates enforce `access_tier <= authorized_max_tier` at query execution time, guaranteeing strict clearance isolation across local and federated queries.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_blake3_dedup".to_string(),
                file_path: "D:/Corpus/Tech/BLAKE3_Two_Level_Deduplication.md".to_string(),
                access_tier: 0,
                content: "\
# Two-Level BLAKE3 Chunk Deduplication\n\n\
Ingestion uses a two-level deduplication engine backed by Level-1 file mtime/BLAKE3 catalogs and Level-2 rolling chunk BLAKE3 hashes. Before embedding or indexing, `StorageEngine::insert_chunks` verifies `(chunk_id, file_path)` uniqueness against the Tantivy inverted index.\n\n\
## Drift Remediation\n\
When a source file changes on disk, stale chunks are purged atomically across LanceDB, Tantivy, SQLite DocumentCatalog, and AtlasKV before re-inserting updated chunks and bumping `index_epoch`.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_appcontainer".to_string(),
                file_path: "D:/Corpus/Security/Windows_AppContainer_Isolation.md".to_string(),
                access_tier: 0,
                content: "\
# Windows AppContainer Confinement and Job Object Isolation\n\n\
Worker processes in sovereign Windows deployments spawn with `CREATE_SUSPENDED` and are bound to a restricted Win32 Job Object (`AssignProcessToJobObject`) and AppContainer SID before `ResumeThread` is invoked.\n\n\
## Fail-Closed Kernel Guarantees\n\
If AppContainer profile allocation or `IsProcessInJob` verification fails, the supervisor terminates the suspended handle immediately and deletes temporary AppContainer profiles via `DeleteAppContainerProfile`, ensuring zero unisolated fallback execution.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_angela_research".to_string(),
                file_path: "D:/Docs/Women Race Class Summary.docx".to_string(),
                access_tier: 0,
                content: "\
# Women, Race & Class (1981) — Critical Scholarship by Angela Davis\n\n\
Angela Davis authored *Women, Race & Class* (1981), a landmark work of critical research and historical scholarship examining the intersections of race, gender, slavery, abolitionism, suffrage, reproductive justice, and working-class struggle in the United States.\n\n\
## Research Themes and Methodology\n\
In her academic research, Angela Davis analyzes how nineteenth-century abolitionist movements intersected with women's suffrage campaigns, documenting the structural labor conditions and civil rights organizing of Black women across reconstruction and industrial capitalism.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_angela_lease".to_string(),
                file_path: "D:/Docs/Aerials Lease.odt".to_string(),
                access_tier: 0,
                content: "\
Residential Lease Agreement\n\n\
This residential lease agreement is entered into between Landlord Property Holdings LLC and Tenant Firldeal (Angela Davis) Breure for the residential dwelling located at 2913 Castiglione St., New Orleans, LA 70119.\n\n\
Monthly rent is due on the first day of each calendar month. Tenant agrees to maintain utilities and comply with municipal housing ordinances throughout the twelve-month lease term.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_angela_ministry".to_string(),
                file_path: "D:/Docs/Spiritual Ministry Notes.docx".to_string(),
                access_tier: 0,
                content: "\
Community Stewardship Workshop Notes\n\n\
Rev. Angela Davis led the quarterly organizational stewardship and spiritual ministry workshop focusing on volunteer coordination, pastoral care schedules, and community pantry outreach logistics for regional congregations.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_jordan_systems".to_string(),
                file_path: "D:/Docs/Jordan Chen Distributed Latency Report.md".to_string(),
                access_tier: 0,
                content: "\
# Jordan Chen — Distributed Retrieval Latency Report\n\n\
Jordan Chen is a principal distributed systems engineer who published the M26 retrieval performance telemetry report. The benchmark suite measured Tantivy O(K) point lookups at 2.1ms, zero-vector fast skip hybrid searches at 6.8ms, and concurrent federated scatter-gather P95 latency at 18.4ms across a 250-chunk local corpus.\n\n\
## Optimization Findings\n\
Jordan Chen demonstrated that incremental MMR selection and `spawn_blocking` Tantivy offloading reduce query tail latency below 25ms while maintaining identical ranking order.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_jordan_legal".to_string(),
                file_path: "D:/Docs/Jordan Chen Appellate Brief.docx".to_string(),
                access_tier: 0,
                content: "\
Appellate Memorandum — Docket 24-CV-1108\n\n\
Attorney Jordan Chen submitted an appellate brief addressing municipal utility easement boundaries along North Elm Street, arguing that recorded historical plat maps govern prescriptive right-of-way claims.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_redactx_hipaa".to_string(),
                file_path: "D:/Docs/RedactX Clinical Deidentification Spec.md".to_string(),
                access_tier: 0,
                content: "\
# RedactX Clinical De-Identification Pipeline\n\n\
RedactX performs deterministic and contextual scrubbing of Protected Health Information (PHI) across clinical notes, enforcing HIPAA Safe Harbor removal of all 18 identifier classes including patient names, MRNs, dates of birth, and geographic subdivisions.\n\n\
## Cryptographic Audit Trails\n\
Every redaction pass emits a tamper-evident BLAKE3 audit log and VaultGemma de-identification attestation verifying zero residual PII before downstream model training or sovereign marketplace export.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_cigna_policy".to_string(),
                file_path: "D:/Docs/Cigna Formulary Policy.txt".to_string(),
                access_tier: 0,
                content: "\
Cigna Diagnostic Formulary Coverage Summary\n\n\
Prior authorization criteria for specialty biologic therapies require documented clinical failure of first-line standard care, diagnostic lab confirmation, and specialist attestation within 90 days of submission.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_distractor_mystery".to_string(),
                file_path: "D:/Docs/Good Times Murder Mystery.docx".to_string(),
                access_tier: 0,
                content: "\
You are Loretta Banks in a murder mystery game night character sheet! Keep your secret research notebook hidden during dinner while everyone argues about consensus and latency around the parlor table. Do not reveal your character sheet clues until act three.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_distractor_chrome".to_string(),
                file_path: "D:/Docs/ChatGPT Export Chrome.txt".to_string(),
                access_tier: 0,
                content: "\
Would you like this in Word or PDF format? Below is a generic character sheet template and boilerplate outline mentioning distributed latency, consensus research, and clinical audit trails without any concrete facts or primary subject grounding.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_distractor_stub".to_string(),
                file_path: "D:/Docs/Uncorroborated Stub Notes.txt".to_string(),
                access_tier: 0,
                content: "\
Scratch notes mentioning vector indexing, hybrid search, AppContainer isolation, and lease terms in passing without explaining protocols, numbers, or verified findings.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_distractor_lancedb_meeting".to_string(),
                file_path: "D:/Docs/Weekly Sync LanceDB Tantivy Notes.txt".to_string(),
                access_tier: 0,
                content: "\
Weekly engineering sync scratchpad: discussed LanceDB vector search and Tantivy BM25 indexing backlog items, sprint capacity, and lunch plans. Access tiers and SQL predicates were deferred to next quarter.\n"
                    .to_string(),
            },
            BenchmarkDocument {
                doc_id: "doc_distractor_raft_blog".to_string(),
                file_path: "D:/Docs/Raft Consensus Summary Draft.txt".to_string(),
                access_tier: 0,
                content: "\
Draft blog outline on Raft consensus and Byzantine agreement in distributed systems. Need to look up how QuorumRAG handles peer signatures, epoch numbers, and scatter-gather fusion later.\n"
                    .to_string(),
            },
        ];

        let queries = vec![
            BenchmarkQueryCase {
                query_id: "q_angela_research".to_string(),
                query: "who is angela davis what is her research".to_string(),
                relevant_doc_ids: vec!["doc_angela_research".to_string()],
                expected_entities: vec!["Angela Davis".to_string(), "Women, Race & Class".to_string()],
                simulated_peer_doc_ids: vec![],
            },
            BenchmarkQueryCase {
                query_id: "q_hybrid_acl".to_string(),
                query: "how does QuorumRAG combine LanceDB vector search and Tantivy BM25 and what enforces access tiers".to_string(),
                relevant_doc_ids: vec![
                    "doc_tantivy".to_string(),
                    "doc_lancedb".to_string(),
                    "doc_ed25519_acl".to_string(),
                ],
                expected_entities: vec!["LanceDB".to_string(), "Tantivy".to_string(), "access_tier".to_string()],
                simulated_peer_doc_ids: vec!["doc_tantivy".to_string()],
            },
            BenchmarkQueryCase {
                query_id: "q_consensus".to_string(),
                query: "explain Byzantine agreement and Raft consensus protocol in distributed quorum storage".to_string(),
                relevant_doc_ids: vec!["doc_consensus".to_string()],
                expected_entities: vec!["Raft".to_string(), "Byzantine".to_string()],
                simulated_peer_doc_ids: vec!["doc_consensus".to_string()],
            },
            BenchmarkQueryCase {
                query_id: "q_jordan_latency".to_string(),
                query: "who is jordan chen and what latency benchmarks did they publish".to_string(),
                relevant_doc_ids: vec!["doc_jordan_systems".to_string()],
                expected_entities: vec!["Jordan Chen".to_string(), "18.4ms".to_string()],
                simulated_peer_doc_ids: vec![],
            },
            BenchmarkQueryCase {
                query_id: "q_blake3_dedup".to_string(),
                query: "how does two-level BLAKE3 deduplication prevent stale duplicate chunks".to_string(),
                relevant_doc_ids: vec!["doc_blake3_dedup".to_string()],
                expected_entities: vec!["BLAKE3".to_string(), "index_epoch".to_string()],
                simulated_peer_doc_ids: vec![],
            },
            BenchmarkQueryCase {
                query_id: "q_appcontainer".to_string(),
                query: "what Windows kernel isolation primitives enforce AppContainer confinement".to_string(),
                relevant_doc_ids: vec!["doc_appcontainer".to_string()],
                expected_entities: vec!["CREATE_SUSPENDED".to_string(), "AssignProcessToJobObject".to_string()],
                simulated_peer_doc_ids: vec![],
            },
            BenchmarkQueryCase {
                query_id: "q_redactx".to_string(),
                query: "how does RedactX scrub clinical PHI identifiers and maintain audit trails".to_string(),
                relevant_doc_ids: vec!["doc_redactx_hipaa".to_string()],
                expected_entities: vec!["RedactX".to_string(), "Safe Harbor".to_string()],
                simulated_peer_doc_ids: vec![],
            },
            BenchmarkQueryCase {
                query_id: "q_angela_lease".to_string(),
                query: "what is the Angela Davis New Orleans residential lease property address".to_string(),
                relevant_doc_ids: vec!["doc_angela_lease".to_string()],
                expected_entities: vec!["2913 Castiglione".to_string()],
                simulated_peer_doc_ids: vec![],
            },
        ];

        Self { documents, queries }
    }
}

/// Per-query evaluation breakdown logged into `autoresearch_history.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryEvalBreakdown {
    pub query_id: String,
    pub ndcg_at_5: f64,
    pub recall_at_10: f64,
    pub mrr: f64,
    pub rag_composite: f64,
    pub latency_ms: f64,
    pub top_doc_ids: Vec<String>,
}

/// Aggregated objective metrics for a single parameter configuration evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IterationMetrics {
    pub ndcg_at_5: f64,
    pub recall_at_10: f64,
    pub mrr: f64,
    pub rag_composite: f64,
    pub p95_latency_ms: f64,
    pub ingestion_ms: f64,
    pub ratchet_score: f64,
    pub chunk_count: usize,
    pub query_breakdown: Vec<QueryEvalBreakdown>,
}

/// Decision status recorded for each autoresearch iteration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IterationStatus {
    Baseline,
    Keep,
    Discard,
    Crash,
}

impl IterationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Keep => "keep",
            Self::Discard => "discard",
            Self::Crash => "crash",
        }
    }
}

/// Full iteration audit record written to `autoresearch_history.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IterationHistoryRecord {
    pub iter: usize,
    pub timestamp_utc: String,
    pub config_hash: String,
    pub status: IterationStatus,
    pub ratchet_score: f64,
    pub delta: f64,
    pub gate_passed: bool,
    pub gate_reason: String,
    pub driver: String,
    pub hypothesis: String,
    pub params: RetrievalRatchetParams,
    pub metrics: Option<IterationMetrics>,
}

/// Final summary returned by `AutoresearchRatchet::run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoresearchRunSummary {
    pub baseline_score: f64,
    pub best_score: f64,
    pub best_params: RetrievalRatchetParams,
    pub total_iterations: usize,
    pub kept_count: usize,
    pub discarded_count: usize,
    pub crashed_count: usize,
    pub tsv_path: PathBuf,
    pub jsonl_path: PathBuf,
    pub best_params_path: PathBuf,
    pub records: Vec<IterationHistoryRecord>,
}

/// Dependency-free deterministic SplitMix64 PRNG for reproducible local parameter mutation.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed },
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform float in `[0.0, 1.0)`.
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / ((1u64 << 53) as f64))
    }

    /// Uniform float in `[-1.0, 1.0]`.
    pub fn next_signed(&mut self) -> f64 {
        self.next_f64() * 2.0 - 1.0
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    /// Proposes a validated candidate via multi-scale coordinate & simulated-annealing perturbation.
    pub fn mutate_params(
        &mut self,
        base: &RetrievalRatchetParams,
        iter: usize,
        max_iters: usize,
    ) -> (RetrievalRatchetParams, String) {
        let mut cand = *base;
        let progress = (iter as f64 / max_iters.max(1) as f64).clamp(0.0, 1.0);
        // Annealing step scale decays smoothly from ~0.38 down to ~0.09
        let step_scale = (0.38 * (1.0 - progress * 0.72)).max(0.09);

        // Multi-scale exploration: every 4th step perturbs 3 dims (Latin-Hypercube style), else 1-2 dims
        let num_dims = if iter % 4 == 0 {
            3
        } else if self.next_f64() < 0.55 {
            2
        } else {
            1
        };

        let mut chosen = Vec::with_capacity(num_dims);
        while chosen.len() < num_dims {
            let dim = self.next_usize(15);
            if !chosen.contains(&dim) {
                chosen.push(dim);
            }
        }

        let mut notes = Vec::with_capacity(num_dims);
        for dim in chosen {
            let delta = self.next_signed();
            match dim {
                0 => {
                    let old = cand.chunker.target_chunk_size;
                    let span = (2048.0 - 256.0) * step_scale;
                    let next = ((old as f64 + delta * span).round() as isize).clamp(256, 2048) as usize;
                    cand.chunker.target_chunk_size = next;
                    notes.push(format!("target_chunk_size {old}->{next}"));
                }
                1 => {
                    let old = cand.chunker.chunk_overlap;
                    let span = (512.0 - 32.0) * step_scale;
                    let next = ((old as f64 + delta * span).round() as isize).clamp(32, 512) as usize;
                    cand.chunker.chunk_overlap = next;
                    notes.push(format!("chunk_overlap {old}->{next}"));
                }
                2 => {
                    let old = cand.chunker.min_chunk_size;
                    let span = (256.0 - 20.0) * step_scale;
                    let next = ((old as f64 + delta * span).round() as isize).clamp(20, 256) as usize;
                    cand.chunker.min_chunk_size = next;
                    notes.push(format!("min_chunk_size {old}->{next}"));
                }
                3 => {
                    let old = cand.hybrid_rrf.rrf_k;
                    let next = perturb_f32(old, 10.0, 120.0, step_scale, delta);
                    cand.hybrid_rrf.rrf_k = next;
                    notes.push(format!("rrf_k {old:.1}->{next:.1}"));
                }
                4 => {
                    let old = cand.hybrid_rrf.dense_weight;
                    let next = perturb_f32(old, 0.01, 2.5, step_scale, delta);
                    cand.hybrid_rrf.dense_weight = next;
                    notes.push(format!("dense_weight {old:.3}->{next:.3}"));
                }
                5 => {
                    let old = cand.hybrid_rrf.sparse_weight;
                    let next = perturb_f32(old, 0.10, 2.5, step_scale, delta);
                    cand.hybrid_rrf.sparse_weight = next;
                    notes.push(format!("sparse_weight {old:.3}->{next:.3}"));
                }
                6 => {
                    let old = cand.hybrid_rrf.candidate_multiplier;
                    let step = if delta >= 0.0 { 1isize } else { -1isize };
                    let next = (old as isize + step).clamp(1, 6) as usize;
                    cand.hybrid_rrf.candidate_multiplier = next;
                    notes.push(format!("candidate_multiplier {old}->{next}"));
                }
                7 => {
                    let old = cand.hybrid_rrf.multi_peer_consensus_boost;
                    let next = perturb_f32(old, 1.0, 2.0, step_scale, delta);
                    cand.hybrid_rrf.multi_peer_consensus_boost = next;
                    notes.push(format!("consensus_boost {old:.2}->{next:.2}"));
                }
                8 => {
                    let old = cand.reranker.distractor_floor_ratio;
                    let next = perturb_f32(old, 0.05, 0.60, step_scale, delta);
                    cand.reranker.distractor_floor_ratio = next;
                    notes.push(format!("distractor_floor {old:.2}->{next:.2}"));
                }
                9 => {
                    let old = cand.reranker.min_retained;
                    let step = if delta >= 0.0 { 1isize } else { -1isize };
                    let next = (old as isize + step).clamp(1, 10) as usize;
                    cand.reranker.min_retained = next;
                    notes.push(format!("min_retained {old}->{next}"));
                }
                10 => {
                    let old = cand.reranker.prior_weight;
                    let next = perturb_f32(old, 0.10, 1.0, step_scale, delta);
                    cand.reranker.prior_weight = next;
                    notes.push(format!("prior_weight {old:.2}->{next:.2}"));
                }
                11 => {
                    let old = cand.reranker.subject_exact_bonus;
                    let next = perturb_f32(old, 0.10, 0.80, step_scale, delta);
                    cand.reranker.subject_exact_bonus = next;
                    notes.push(format!("subject_exact_bonus {old:.2}->{next:.2}"));
                }
                12 => {
                    let old = cand.reranker.lexical_weight;
                    let next = perturb_f32(old, 0.05, 0.60, step_scale, delta);
                    cand.reranker.lexical_weight = next;
                    notes.push(format!("lexical_weight {old:.2}->{next:.2}"));
                }
                13 => {
                    let old = cand.reranker.proximity_bonus;
                    let next = perturb_f32(old, 0.0, 0.40, step_scale, delta);
                    cand.reranker.proximity_bonus = next;
                    notes.push(format!("proximity_bonus {old:.2}->{next:.2}"));
                }
                _ => {
                    let old = cand.reranker.sub_q_weight;
                    let next = perturb_f32(old, 0.05, 0.50, step_scale, delta);
                    cand.reranker.sub_q_weight = next;
                    notes.push(format!("sub_q_weight {old:.2}->{next:.2}"));
                }
            }
        }

        // Repair chunker invariants after coordinate steps
        let max_overlap = (cand.chunker.target_chunk_size.saturating_sub(1)) / 2;
        cand.chunker.chunk_overlap = cand.chunker.chunk_overlap.clamp(32, max_overlap.min(512).max(32));
        let max_min = cand.chunker.target_chunk_size / 2;
        cand.chunker.min_chunk_size = cand.chunker.min_chunk_size.clamp(20, max_min.min(256).max(20));

        let hypothesis = format!("splitmix64 annealing(scale={step_scale:.2}): {}", notes.join(", "));
        (cand, hypothesis)
    }
}

fn perturb_f32(old: f32, min: f32, max: f32, step_scale: f64, signed_delta: f64) -> f32 {
    let span = (max - min) as f64 * step_scale;
    let raw = (old as f64 + signed_delta * span).clamp(min as f64, max as f64);
    ((raw * 1000.0).round() / 1000.0) as f32
}

/// Evaluates a single `RetrievalRatchetParams` candidate end-to-end inside an isolated `tempdir()`.
pub async fn evaluate_params_isolated(
    params: &RetrievalRatchetParams,
    corpus: &AutoresearchBenchmarkCorpus,
) -> Result<IterationMetrics, String> {
    params.validate()?;

    let tmp_dir = tempfile::tempdir()
        .map_err(|e| format!("Failed to create isolated tempdir: {e}"))?;

    let ingest_start = Instant::now();
    let chunker_cfg = params.to_chunker_config();
    let docs_owned = corpus.documents.clone();

    // Chunk & embed on blocking pool so async runtime threads stay unblocked
    let (all_chunks, path_to_doc_id, blake3_to_doc_id) = tokio::task::spawn_blocking(move || {
        let chunker = TextChunker::new(chunker_cfg);
        let embedder = DeterministicOfflineEngine::new();
        let mut chunks: Vec<DocumentChunk> = Vec::with_capacity(docs_owned.len() * 3);
        let mut path_map = HashMap::with_capacity(docs_owned.len());
        let mut b3_map = HashMap::with_capacity(docs_owned.len());

        for doc in &docs_owned {
            let file_b3 = DocumentChunk::compute_blake3_hash(&doc.content);
            path_map.insert(doc.file_path.clone(), doc.doc_id.clone());
            b3_map.insert(file_b3.clone(), doc.doc_id.clone());

            let doc_chunks = chunker
                .create_document_chunks(
                    Path::new(&doc.file_path),
                    &doc.content,
                    &file_b3,
                    doc.access_tier,
                    |slice, _chunk_b3| {
                        embedder
                            .embed_text(slice)
                            .unwrap_or_else(|_| vec![0.0; embedder.dimension()])
                    },
                )
                .map_err(|e| format!("Chunking failed for {}: {e}", doc.doc_id))?;
            chunks.extend(doc_chunks);
        }
        Ok::<_, String>((chunks, path_map, b3_map))
    })
    .await
    .map_err(|e| format!("Chunk/embed task panicked: {e}"))??;

    let chunk_count = all_chunks.len();
    let storage = StorageEngine::open(StorageConfig::new(tmp_dir.path()))
        .await
        .map_err(|e| format!("Isolated StorageEngine::open failed: {e}"))?;
    storage
        .insert_chunks(&all_chunks)
        .await
        .map_err(|e| format!("Isolated StorageEngine::insert_chunks failed: {e}"))?;

    let ingestion_ms = ingest_start.elapsed().as_secs_f64() * 1000.0;

    // Precompute query embeddings on CPU
    let embedder = DeterministicOfflineEngine::new();
    let hybrid_params = params.to_hybrid_search_params();
    let reranker_cfg = params.to_reranker_config();
    let reranker_weights = params.to_reranker_weights();
    let candidate_top_k = (10usize.saturating_mul(params.hybrid_rrf.candidate_multiplier)).clamp(10, 50);

    // Single untimed warmup query so baseline (iter 0) does not suffer cold-start OS/page-cache skew
    if let Some(first_q) = corpus.queries.first() {
        if let Ok(warm_vec) = embedder.embed_text(&first_q.query) {
            let _ = storage
                .search_hybrid_with_params(&first_q.query, &warm_vec, 3, candidate_top_k, &[], hybrid_params)
                .await;
        }
    }

    let mut ndcg_sum = 0.0f64;
    let mut recall_sum = 0.0f64;
    let mut mrr_sum = 0.0f64;
    let mut rag_sum = 0.0f64;
    let mut latencies_ms = Vec::with_capacity(corpus.queries.len());
    let mut query_breakdown = Vec::with_capacity(corpus.queries.len());

    for qcase in &corpus.queries {
        let q_start = Instant::now();
        let q_vec = embedder
            .embed_text(&qcase.query)
            .map_err(|e| format!("Query embed failed: {e}"))?;
        let plan = plan_adaptive_query(&qcase.query, false);

        let local_hits = storage
            .search_hybrid_with_params(
                &qcase.query,
                &q_vec,
                3,
                candidate_top_k,
                &[],
                hybrid_params,
            )
            .await
            .map_err(|e| format!("search_hybrid_with_params failed: {e}"))?;

        let candidates = if !qcase.simulated_peer_doc_ids.is_empty() {
            let peer_set: HashSet<&str> = qcase
                .simulated_peer_doc_ids
                .iter()
                .map(|s| s.as_str())
                .collect();
            let peer_dtos: Vec<CandidateChunkDto> = all_chunks
                .iter()
                .filter(|ch| {
                    resolve_doc_id(&ch.file_path, &ch.document_id, &path_to_doc_id, &blake3_to_doc_id)
                        .map_or(false, |did| peer_set.contains(did.as_str()))
                })
                .take(4)
                .map(|ch| {
                    let sc = ScoredChunk::new(ch.clone(), 0.90, "peer_alpha", true);
                    CandidateChunkDto::from_scored_chunk(&sc)
                })
                .collect();
            if peer_dtos.is_empty() {
                local_hits
            } else {
                RrfCombiner::fuse_rankings_with_peers_boost(
                    local_hits,
                    vec![("peer_alpha".to_string(), peer_dtos)],
                    params.hybrid_rrf.rrf_k,
                    params.hybrid_rrf.multi_peer_consensus_boost,
                    candidate_top_k,
                )
            }
        } else {
            local_hits
        };

        let reranked = CrossSignalReranker::rerank_with_weights(
            &qcase.query,
            plan.primary_subject.as_deref(),
            &plan.sub_questions,
            candidates,
            10,
            reranker_cfg,
            reranker_weights,
        );

        let top_chunks: Vec<ScoredChunk> = reranked.iter().map(|r| r.chunk.clone()).collect();
        let (answer, _citations) = DeterministicOfflineSynthesisEngine::synthesize(
            &qcase.query,
            &top_chunks,
            "quorum-autoresearch-offline",
        );
        let chunk_refs: Vec<&ScoredChunk> = top_chunks.iter().collect();
        let rag_report = RagEvalHarness::evaluate(&qcase.query, &chunk_refs, &answer);

        let elapsed_ms = q_start.elapsed().as_secs_f64() * 1000.0;
        latencies_ms.push(elapsed_ms);

        // Deduplicate document IDs by first-appearance rank so chunk splitting cannot game DCG
        let mut ranked_doc_ids = Vec::with_capacity(top_chunks.len());
        let mut seen_docs = HashSet::new();
        for sc in &top_chunks {
            if let Some(did) = resolve_doc_id(
                &sc.chunk.file_path,
                &sc.chunk.document_id,
                &path_to_doc_id,
                &blake3_to_doc_id,
            ) {
                if seen_docs.insert(did.clone()) {
                    ranked_doc_ids.push(did);
                }
            }
        }

        let rel_set: HashSet<&str> = qcase.relevant_doc_ids.iter().map(|s| s.as_str()).collect();
        let ndcg5 = compute_ndcg_at_k(&ranked_doc_ids, &rel_set, 5);
        let recall10 = compute_recall_at_k(&ranked_doc_ids, &rel_set, 10);
        let mrr = compute_mrr(&ranked_doc_ids, &rel_set, 10);
        let rag_comp = rag_report.composite_score as f64;

        ndcg_sum += ndcg5;
        recall_sum += recall10;
        mrr_sum += mrr;
        rag_sum += rag_comp;

        query_breakdown.push(QueryEvalBreakdown {
            query_id: qcase.query_id.clone(),
            ndcg_at_5: ndcg5,
            recall_at_10: recall10,
            mrr,
            rag_composite: rag_comp,
            latency_ms: elapsed_ms,
            top_doc_ids: ranked_doc_ids,
        });
    }

    drop(storage);
    drop(tmp_dir);

    let q_count = corpus.queries.len().max(1) as f64;
    let ndcg_at_5 = ndcg_sum / q_count;
    let recall_at_10 = recall_sum / q_count;
    let mrr = mrr_sum / q_count;
    let rag_composite = rag_sum / q_count;
    let p95_latency_ms = compute_p95(&mut latencies_ms);
    let ratchet_score = compute_ratchet_score(ndcg_at_5, recall_at_10, rag_composite, p95_latency_ms);

    Ok(IterationMetrics {
        ndcg_at_5,
        recall_at_10,
        mrr,
        rag_composite,
        p95_latency_ms,
        ingestion_ms,
        ratchet_score,
        chunk_count,
        query_breakdown,
    })
}

fn resolve_doc_id(
    file_path: &str,
    document_id: &str,
    path_to_doc_id: &HashMap<String, String>,
    blake3_to_doc_id: &HashMap<String, String>,
) -> Option<String> {
    path_to_doc_id
        .get(file_path)
        .or_else(|| blake3_to_doc_id.get(document_id))
        .cloned()
}

pub fn compute_ratchet_score(
    ndcg_at_5: f64,
    recall_at_10: f64,
    rag_composite: f64,
    p95_latency_ms: f64,
) -> f64 {
    let latency_term = 1.0 - (p95_latency_ms / MAX_P95_LATENCY_MS).clamp(0.0, 1.0);
    0.35 * ndcg_at_5 + 0.25 * recall_at_10 + 0.25 * rag_composite + 0.15 * latency_term
}

fn compute_ndcg_at_k(ranked: &[String], rel: &HashSet<&str>, k: usize) -> f64 {
    if rel.is_empty() {
        return 1.0;
    }
    let mut dcg = 0.0f64;
    for (idx, did) in ranked.iter().take(k).enumerate() {
        if rel.contains(did.as_str()) {
            dcg += 1.0 / ((idx as f64) + 2.0).log2();
        }
    }
    let ideal_hits = rel.len().min(k);
    let mut idcg = 0.0f64;
    for idx in 0..ideal_hits {
        idcg += 1.0 / ((idx as f64) + 2.0).log2();
    }
    if idcg <= 0.0 {
        0.0
    } else {
        (dcg / idcg).clamp(0.0, 1.0)
    }
}

fn compute_recall_at_k(ranked: &[String], rel: &HashSet<&str>, k: usize) -> f64 {
    if rel.is_empty() {
        return 1.0;
    }
    let hits = ranked
        .iter()
        .take(k)
        .filter(|did| rel.contains(did.as_str()))
        .count();
    (hits as f64 / rel.len() as f64).clamp(0.0, 1.0)
}

fn compute_mrr(ranked: &[String], rel: &HashSet<&str>, k: usize) -> f64 {
    for (idx, did) in ranked.iter().take(k).enumerate() {
        if rel.contains(did.as_str()) {
            return 1.0 / ((idx + 1) as f64);
        }
    }
    0.0
}

fn compute_p95(latencies: &mut [f64]) -> f64 {
    if latencies.is_empty() {
        return 0.0;
    }
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = (((latencies.len() as f64) * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(latencies.len() - 1);
    latencies[idx]
}

#[derive(Debug, Deserialize)]
struct OllamaTagsResponse {
    models: Option<Vec<OllamaTagModel>>,
}

#[derive(Debug, Deserialize)]
struct OllamaTagModel {
    name: String,
}

#[derive(Debug, Deserialize)]
struct OllamaGenerateResponse {
    response: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LlmProposalEnvelope {
    hypothesis: Option<String>,
    params: Option<RetrievalRatchetParams>,
}

/// Optional local loopback Ollama proposer (`400ms` `/api/tags` probe, JSON `/api/generate`).
/// Returns `None` cleanly whenever Ollama is offline, non-loopback, unparseable, or invalid.
async fn try_ollama_propose(
    endpoint: &str,
    best_params: &RetrievalRatchetParams,
    recent_tsv_rows: &[String],
    timeout_budget: Duration,
) -> Option<(RetrievalRatchetParams, String, String)> {
    let clean_ep = endpoint.trim().trim_end_matches('/');
    if clean_ep.is_empty() || !is_loopback_endpoint(clean_ep) {
        return None;
    }

    let probe_client = reqwest::Client::builder()
        .connect_timeout(OLLAMA_PROBE_TIMEOUT)
        .timeout(OLLAMA_PROBE_TIMEOUT)
        .build()
        .ok()?;
    let tags_resp = probe_client
        .get(format!("{clean_ep}/api/tags"))
        .send()
        .await
        .ok()?;
    if !tags_resp.status().is_success() {
        return None;
    }
    let tags: OllamaTagsResponse = tags_resp.json().await.ok()?;
    let models = tags.models.unwrap_or_default();
    let chat_model = models
        .iter()
        .map(|m| m.name.trim())
        .find(|n| {
            let l = n.to_ascii_lowercase();
            !l.is_empty() && !l.contains("embed") && !l.contains("rerank") && !l.contains("bge-")
        })?
        .to_string();

    let best_json = serde_json::to_string_pretty(best_params).ok()?;
    let recent_ctx = if recent_tsv_rows.is_empty() {
        "(none yet)".to_string()
    } else {
        recent_tsv_rows.join("\n")
    };
    let prompt = format!(
        "You are optimizing QuorumRAG retrieval/RRF/chunking parameters locally.\n\
         Bounds:\n\
         - chunker.target_chunk_size: [256..=2048], chunker.chunk_overlap: [32..=512] with overlap*2 < target_chunk_size, chunker.min_chunk_size: [20..=256] with min_chunk_size <= target_chunk_size/2\n\
         - hybrid_rrf.rrf_k: [10.0..=120.0], dense_weight: [0.01..=2.5], sparse_weight: [0.10..=2.5], candidate_multiplier: [1..=6], multi_peer_consensus_boost: [1.0..=2.0]\n\
         - reranker.distractor_floor_ratio: [0.05..=0.60], min_retained: [1..=10], prior_weight: [0.10..=1.0], subject_exact_bonus: [0.10..=0.80], lexical_weight: [0.05..=0.60], proximity_bonus: [0.0..=0.40], sub_q_weight: [0.05..=0.50]\n\
         Current best_params:\n{best_json}\n\
         Recent results.tsv rows:\n{recent_ctx}\n\
         Return STRICT JSON ONLY with keys \"hypothesis\" (string) and \"params\" (full RetrievalRatchetParams object)."
    );

    let gen_timeout = timeout_budget.min(Duration::from_secs(10)).max(Duration::from_secs(2));
    let gen_client = reqwest::Client::builder()
        .connect_timeout(OLLAMA_PROBE_TIMEOUT)
        .timeout(gen_timeout)
        .build()
        .ok()?;
    let payload = serde_json::json!({
        "model": chat_model,
        "prompt": prompt,
        "stream": false,
        "format": "json",
        "options": {
            "temperature": 0.25,
            "num_predict": 384
        }
    });
    let resp = gen_client
        .post(format!("{clean_ep}/api/generate"))
        .json(&payload)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: OllamaGenerateResponse = resp.json().await.ok()?;
    let raw_text = body.response?;
    let trimmed = raw_text.trim();

    if let Ok(env) = serde_json::from_str::<LlmProposalEnvelope>(trimmed) {
        if let Some(params) = env.params {
            if params.validate().is_ok() {
                let hyp = env
                    .hypothesis
                    .unwrap_or_else(|| "local ollama parameter proposal".to_string());
                return Some((params, hyp, format!("ollama:{chat_model}")));
            }
        }
    }
    if let Ok(params) = serde_json::from_str::<RetrievalRatchetParams>(trimmed) {
        if params.validate().is_ok() {
            return Some((
                params,
                "local ollama direct params proposal".to_string(),
                format!("ollama:{chat_model}"),
            ));
        }
    }
    None
}

/// Autonomous closed-loop keep/discard ratchet runner.
pub struct AutoresearchRatchet;

impl AutoresearchRatchet {
    pub const TSV_HEADER: &'static str = "iter\ttimestamp_utc\tconfig_hash\tstatus\tratchet_score\tdelta\tndcg5\trecall10\tmrr\trag_composite\tp95_ms\tdriver\thypothesis";

    pub async fn run(
        initial_params: RetrievalRatchetParams,
        budget: AutoresearchBudget,
    ) -> Result<AutoresearchRunSummary, String> {
        let corpus = AutoresearchBenchmarkCorpus::default_curated();
        Self::run_with_corpus(initial_params, budget, &corpus).await
    }

    pub async fn run_with_corpus(
        initial_params: RetrievalRatchetParams,
        budget: AutoresearchBudget,
        corpus: &AutoresearchBenchmarkCorpus,
    ) -> Result<AutoresearchRunSummary, String> {
        initial_params.validate()?;
        std::fs::create_dir_all(&budget.out_dir)
            .map_err(|e| format!("Failed to create out_dir '{}': {e}", budget.out_dir.display()))?;

        let tsv_path = budget.out_dir.join("autoresearch_results.tsv");
        let jsonl_path = budget.out_dir.join("autoresearch_history.jsonl");
        let best_params_path = budget
            .best_params_out_path
            .clone()
            .unwrap_or_else(|| budget.out_dir.join("best_retrieval_ratchet_params.json"));

        ensure_tsv_header(&tsv_path)?;

        let run_start = Instant::now();
        let wall_budget = Duration::from_secs(budget.max_total_wall_secs);
        let per_iter_timeout = Duration::from_secs(budget.per_iter_timeout_secs.max(1));

        // Iteration 0: Baseline evaluation
        let baseline_metrics = tokio::time::timeout(
            per_iter_timeout,
            evaluate_params_isolated(&initial_params, corpus),
        )
        .await
        .map_err(|_| "Baseline evaluation timed out".to_string())??;

        let baseline_score = baseline_metrics.ratchet_score;
        let baseline_rag_composite = baseline_metrics.rag_composite;
        let mut best_params = initial_params;
        let mut best_score = baseline_score;
        best_params.save_atomic(&best_params_path)?;

        let mut records = Vec::with_capacity(budget.max_iterations + 1);
        let mut recent_tsv_rows = Vec::new();
        let mut kept_count = 0usize;
        let mut discarded_count = 0usize;
        let mut crashed_count = 0usize;

        let baseline_latency_ok = baseline_metrics.p95_latency_ms <= MAX_P95_LATENCY_MS;
        let base_rec = IterationHistoryRecord {
            iter: 0,
            timestamp_utc: Utc::now().to_rfc3339(),
            config_hash: initial_params.config_hash(),
            status: IterationStatus::Baseline,
            ratchet_score: baseline_score,
            delta: 0.0,
            gate_passed: baseline_latency_ok,
            gate_reason: if baseline_latency_ok {
                "baseline".to_string()
            } else {
                format!(
                    "baseline_p95_latency_ms {:.2} > {:.1}",
                    baseline_metrics.p95_latency_ms, MAX_P95_LATENCY_MS
                )
            },
            driver: "baseline".to_string(),
            hypothesis: "initial baseline configuration".to_string(),
            params: initial_params,
            metrics: Some(baseline_metrics.clone()),
        };
        let base_tsv = format_tsv_row(&base_rec);
        append_line(&tsv_path, &base_tsv)?;
        append_json_line(&jsonl_path, &base_rec)?;
        recent_tsv_rows.push(base_tsv);
        records.push(base_rec);

        let mut rng = SplitMix64::new(budget.seed);

        for iter in 1..=budget.max_iterations {
            let elapsed = run_start.elapsed();
            if elapsed >= wall_budget {
                break;
            }
            let remaining_wall = wall_budget.saturating_sub(elapsed);

            let (candidate, hypothesis, driver) = if budget.use_llm {
                let max_llm = Duration::from_secs((budget.per_iter_timeout_secs / 2).max(2));
                let llm_budget = remaining_wall.min(max_llm);
                if let Some((cand, hyp, drv)) =
                    try_ollama_propose(&budget.ollama_endpoint, &best_params, &recent_tsv_rows, llm_budget).await
                {
                    (cand, hyp, drv)
                } else {
                    let (cand, hyp) = rng.mutate_params(&best_params, iter, budget.max_iterations);
                    (cand, hyp, "splitmix64_fallback".to_string())
                }
            } else {
                let (cand, hyp) = rng.mutate_params(&best_params, iter, budget.max_iterations);
                (cand, hyp, "splitmix64".to_string())
            };

            let ts = Utc::now().to_rfc3339();
            let cfg_hash = candidate.config_hash();

            if let Err(val_err) = candidate.validate() {
                crashed_count += 1;
                let rec = IterationHistoryRecord {
                    iter,
                    timestamp_utc: ts,
                    config_hash: cfg_hash,
                    status: IterationStatus::Crash,
                    ratchet_score: 0.0,
                    delta: 0.0,
                    gate_passed: false,
                    gate_reason: format!("validation_error: {val_err}"),
                    driver,
                    hypothesis,
                    params: candidate,
                    metrics: None,
                };
                let tsv_row = format_tsv_row(&rec);
                append_line(&tsv_path, &tsv_row)?;
                append_json_line(&jsonl_path, &rec)?;
                records.push(rec);
                continue;
            }

            let elapsed_before_eval = run_start.elapsed();
            if elapsed_before_eval >= wall_budget {
                break;
            }
            let iter_timeout = per_iter_timeout.min(wall_budget.saturating_sub(elapsed_before_eval));

            let eval_res = tokio::time::timeout(
                iter_timeout,
                evaluate_params_isolated(&candidate, corpus),
            )
            .await;

            match eval_res {
                Ok(Ok(metrics)) => {
                    let delta = metrics.ratchet_score - best_score;
                    let latency_ok = metrics.p95_latency_ms <= MAX_P95_LATENCY_MS;
                    let rag_ok = metrics.rag_composite >= baseline_rag_composite - 0.02;
                    let gate_passed = latency_ok && rag_ok;
                    let improved = delta > 1e-4;

                    let (status, gate_reason) = if !latency_ok {
                        (
                            IterationStatus::Discard,
                            format!(
                                "p95_latency_ms {:.2} > {:.1}",
                                metrics.p95_latency_ms, MAX_P95_LATENCY_MS
                            ),
                        )
                    } else if !rag_ok {
                        (
                            IterationStatus::Discard,
                            format!(
                                "rag_composite {:.4} < baseline-0.02 ({:.4})",
                                metrics.rag_composite,
                                baseline_rag_composite - 0.02
                            ),
                        )
                    } else if improved {
                        (IterationStatus::Keep, "ok".to_string())
                    } else {
                        (
                            IterationStatus::Discard,
                            format!("no_improvement (delta={delta:+.5})"),
                        )
                    };

                    if status == IterationStatus::Keep {
                        kept_count += 1;
                        best_params = candidate;
                        best_score = metrics.ratchet_score;
                        best_params.save_atomic(&best_params_path)?;
                    } else {
                        discarded_count += 1;
                    }

                    let rec = IterationHistoryRecord {
                        iter,
                        timestamp_utc: ts,
                        config_hash: cfg_hash,
                        status,
                        ratchet_score: metrics.ratchet_score,
                        delta,
                        gate_passed,
                        gate_reason,
                        driver,
                        hypothesis,
                        params: candidate,
                        metrics: Some(metrics),
                    };
                    let tsv_row = format_tsv_row(&rec);
                    append_line(&tsv_path, &tsv_row)?;
                    append_json_line(&jsonl_path, &rec)?;
                    recent_tsv_rows.push(tsv_row);
                    if recent_tsv_rows.len() > 6 {
                        recent_tsv_rows.remove(0);
                    }
                    records.push(rec);
                }
                Ok(Err(err_msg)) => {
                    crashed_count += 1;
                    let rec = IterationHistoryRecord {
                        iter,
                        timestamp_utc: ts,
                        config_hash: cfg_hash,
                        status: IterationStatus::Crash,
                        ratchet_score: 0.0,
                        delta: 0.0,
                        gate_passed: false,
                        gate_reason: format!("eval_error: {err_msg}"),
                        driver,
                        hypothesis,
                        params: candidate,
                        metrics: None,
                    };
                    let tsv_row = format_tsv_row(&rec);
                    append_line(&tsv_path, &tsv_row)?;
                    append_json_line(&jsonl_path, &rec)?;
                    records.push(rec);
                }
                Err(_) => {
                    crashed_count += 1;
                    let gate_reason = if iter_timeout < per_iter_timeout {
                        format!("wall_budget_timeout>{:.2}s", iter_timeout.as_secs_f64())
                    } else {
                        format!("timeout>{}s", budget.per_iter_timeout_secs)
                    };
                    let rec = IterationHistoryRecord {
                        iter,
                        timestamp_utc: ts,
                        config_hash: cfg_hash,
                        status: IterationStatus::Crash,
                        ratchet_score: 0.0,
                        delta: 0.0,
                        gate_passed: false,
                        gate_reason,
                        driver,
                        hypothesis,
                        params: candidate,
                        metrics: None,
                    };
                    let tsv_row = format_tsv_row(&rec);
                    append_line(&tsv_path, &tsv_row)?;
                    append_json_line(&jsonl_path, &rec)?;
                    records.push(rec);
                }
            }
        }

        Ok(AutoresearchRunSummary {
            baseline_score,
            best_score,
            best_params,
            total_iterations: records.len().saturating_sub(1),
            kept_count,
            discarded_count,
            crashed_count,
            tsv_path,
            jsonl_path,
            best_params_path,
            records,
        })
    }
}

fn ensure_tsv_header(path: &Path) -> Result<(), String> {
    let needs_header = !path.exists()
        || std::fs::metadata(path).map(|m| m.len() == 0).unwrap_or(true);
    if needs_header {
        append_line(path, AutoresearchRatchet::TSV_HEADER)?;
    }
    Ok(())
}

fn append_line(path: &Path, line: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("Failed to open '{}': {e}", path.display()))?;
    writeln!(file, "{line}")
        .map_err(|e| format!("Failed to append to '{}': {e}", path.display()))
}

fn append_json_line<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let json = serde_json::to_string(value)
        .map_err(|e| format!("Failed to serialize jsonl record: {e}"))?;
    append_line(path, &json)
}

fn sanitize_tsv_cell(s: &str) -> String {
    s.replace(['\t', '\r', '\n'], " ")
}

fn format_tsv_row(rec: &IterationHistoryRecord) -> String {
    let (ndcg5, recall10, mrr, rag_comp, p95_ms) = match &rec.metrics {
        Some(m) => (
            m.ndcg_at_5,
            m.recall_at_10,
            m.mrr,
            m.rag_composite,
            m.p95_latency_ms,
        ),
        None => (0.0, 0.0, 0.0, 0.0, 0.0),
    };
    format!(
        "{}\t{}\t{}\t{}\t{:.6}\t{:+.6}\t{:.4}\t{:.4}\t{:.4}\t{:.4}\t{:.2}\t{}\t{}",
        rec.iter,
        rec.timestamp_utc,
        rec.config_hash,
        rec.status.as_str(),
        rec.ratchet_score,
        rec.delta,
        ndcg5,
        recall10,
        mrr,
        rag_comp,
        p95_ms,
        sanitize_tsv_cell(&rec.driver),
        sanitize_tsv_cell(&rec.hypothesis),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_retrieval_ratchet_params_validation_fail_closed() {
        let def = RetrievalRatchetParams::default();
        assert!(def.validate().is_ok());

        // NaN rejection
        let mut nan_p = def;
        nan_p.hybrid_rrf.rrf_k = f32::NAN;
        assert!(nan_p.validate().is_err());

        // Inf rejection
        let mut inf_p = def;
        inf_p.reranker.lexical_weight = f32::INFINITY;
        assert!(inf_p.validate().is_err());

        // Out-of-bounds target_chunk_size
        let mut small_chunk = def;
        small_chunk.chunker.target_chunk_size = 128;
        assert!(small_chunk.validate().is_err());

        // Overlap invariant: chunk_overlap * 2 < target_chunk_size
        let mut bad_overlap = def;
        bad_overlap.chunker.target_chunk_size = 256;
        bad_overlap.chunker.chunk_overlap = 128;
        assert!(bad_overlap.validate().is_err());

        // min_chunk_size invariant: min_chunk_size <= target_chunk_size / 2
        let mut bad_min = def;
        bad_min.chunker.target_chunk_size = 256;
        bad_min.chunker.min_chunk_size = 150;
        assert!(bad_min.validate().is_err());
    }

    #[test]
    fn test_splitmix64_determinism_and_valid_mutations() {
        let base = RetrievalRatchetParams::default();
        let mut rng_a = SplitMix64::new(42);
        let mut rng_b = SplitMix64::new(42);

        for iter in 1..=10 {
            let (pa, ha) = rng_a.mutate_params(&base, iter, 10);
            let (pb, hb) = rng_b.mutate_params(&base, iter, 10);
            assert_eq!(pa, pb);
            assert_eq!(ha, hb);
            assert!(pa.validate().is_ok(), "Mutated params must satisfy validate(): {:?}", pa);
        }
    }

    #[tokio::test]
    async fn test_autoresearch_ratchet_runs_isolated_and_emits_audit_logs() {
        let out_dir = tempfile::tempdir().unwrap();
        let budget = AutoresearchBudget {
            max_iterations: 3,
            per_iter_timeout_secs: 30,
            max_total_wall_secs: 60,
            seed: 7,
            use_llm: false,
            ollama_endpoint: "http://127.0.0.1:11434".to_string(),
            out_dir: out_dir.path().to_path_buf(),
            best_params_out_path: None,
        };
        let summary = AutoresearchRatchet::run(RetrievalRatchetParams::default(), budget)
            .await
            .expect("ratchet run must succeed");

        assert_eq!(summary.records.len(), 4);
        assert_eq!(summary.records[0].status, IterationStatus::Baseline);
        assert!(summary.best_score >= summary.baseline_score);
        assert!(summary.tsv_path.exists());
        assert!(summary.jsonl_path.exists());
        assert!(summary.best_params_path.exists());

        let tsv = std::fs::read_to_string(&summary.tsv_path).unwrap();
        let lines: Vec<&str> = tsv.lines().collect();
        assert_eq!(lines.len(), 5, "Header + baseline + 3 iterations");
        assert!(lines[1].contains("\tbaseline\t"));
    }

    #[test]
    fn test_deny_unknown_fields_on_ratchet_params() {
        let base_val = serde_json::to_value(RetrievalRatchetParams::default()).unwrap();

        let mut top = base_val.clone();
        top.as_object_mut()
            .unwrap()
            .insert("extra_top".to_string(), serde_json::json!(1));
        assert!(serde_json::from_value::<RetrievalRatchetParams>(top).is_err());

        for section in ["chunker", "hybrid_rrf", "reranker"] {
            let mut nested = base_val.clone();
            nested[section]
                .as_object_mut()
                .unwrap()
                .insert("extra_nested".to_string(), serde_json::json!(true));
            assert!(
                serde_json::from_value::<RetrievalRatchetParams>(nested).is_err(),
                "unknown field in {section} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn test_wall_clock_budget_clamps_tight_iterations() {
        let out_dir = tempfile::tempdir().unwrap();
        let budget = AutoresearchBudget {
            max_iterations: 5,
            per_iter_timeout_secs: 30,
            max_total_wall_secs: 1,
            seed: 42,
            use_llm: false,
            ollama_endpoint: "http://127.0.0.1:11434".to_string(),
            out_dir: out_dir.path().to_path_buf(),
            best_params_out_path: None,
        };
        let started = Instant::now();
        let summary = AutoresearchRatchet::run(RetrievalRatchetParams::default(), budget)
            .await
            .expect("tight wall-clock budget run must finish cleanly");
        let elapsed = started.elapsed();
        assert!(
            summary.total_iterations < 5,
            "tight 1s wall budget must halt early instead of running all 5 30s iterations; ran {}, elapsed {:?}",
            summary.total_iterations,
            elapsed
        );
    }
}
