//! Black-box acceptance tests for QuorumRAG Autoresearch Retrieval, RRF & Chunking Ratchet.
//!
//! Validates:
//! 1. Program & params integrity (`AUTORESEARCH_PROGRAM.md`, `config/retrieval_ratchet_params.json`,
//!    and fail-closed validation on NaN/Inf, out-of-bounds, and overlap invariants).
//! 2. Additive hook backward compatibility (`StorageEngine::search_hybrid_with_exclusion` vs
//!    `search_hybrid_with_params`, `CrossSignalReranker::rerank` vs `rerank_with_weights`,
//!    `RrfCombiner::fuse_rankings_with_peers` vs `fuse_rankings_with_peers_boost`).
//! 3. Hard gates, budget fail-closed behavior, and crash/invalid-mutation handling without
//!    overwriting the incumbent baseline.
//! 4. End-to-end multi-iteration local ratchet execution (library + CLI), emitting
//!    `autoresearch_results.tsv`, `autoresearch_history.jsonl`, and `best_retrieval_ratchet_params.json`
//!    in isolated tempdirs while leaving `config/retrieval_ratchet_params.json` and live dirs untouched.
//! 5. Local Ollama 400ms timeout fallback against a stalled loopback TCP listener.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use quorum_cli::{run_autoresearch, AutoresearchArgs, Cli, Commands};
use quorum_contract::{DeterministicOfflineEngine, EmbeddingGenerator};
use quorum_coordinator::autoresearch::{
    compute_ratchet_score, evaluate_params_isolated, AutoresearchBenchmarkCorpus,
    AutoresearchBudget, AutoresearchRatchet, IterationHistoryRecord, IterationStatus,
    RetrievalRatchetParams, MAX_P95_LATENCY_MS, OLLAMA_PROBE_TIMEOUT,
};
use quorum_coordinator::{
    CrossSignalReranker, RerankerConfig, RerankerWeights, RrfCombiner,
};
use quorum_ingest::{ChunkerConfig, TextChunker};
use quorum_storage::{HybridSearchParams, StorageConfig, StorageEngine};
use quorum_types::{CandidateChunkDto, DocumentChunk, ScoredChunk};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve repository root")
}

// ---------------------------------------------------------------------------
// 1. Program & Params Integrity + Fail-Closed Validation
// ---------------------------------------------------------------------------

#[test]
fn t1_program_and_params_integrity_and_fail_closed_validation() {
    let root = repo_root();
    let program_path = root.join("crates/quorum-coordinator/AUTORESEARCH_PROGRAM.md");
    let config_path = root.join("config/retrieval_ratchet_params.json");

    assert!(
        program_path.exists(),
        "AUTORESEARCH_PROGRAM.md must exist at {}",
        program_path.display()
    );
    let program_md = std::fs::read_to_string(&program_path).expect("read AUTORESEARCH_PROGRAM.md");
    assert!(
        program_md.contains("ratchet_score")
            && program_md.contains("p95_latency_ms")
            && program_md.contains("rag_composite")
            && program_md.contains("RetrievalRatchetParams"),
        "AUTORESEARCH_PROGRAM.md must document objective, gates, and RetrievalRatchetParams"
    );

    assert!(
        config_path.exists(),
        "config/retrieval_ratchet_params.json must exist at {}",
        config_path.display()
    );
    let loaded = RetrievalRatchetParams::load_from_file(&config_path)
        .expect("config/retrieval_ratchet_params.json must load and validate");
    assert!(loaded.validate().is_ok());
    assert_eq!(loaded, RetrievalRatchetParams::default());

    let def = RetrievalRatchetParams::default();

    // NaN / Inf / -Inf rejection across all float fields
    let mut bad = def;
    bad.hybrid_rrf.rrf_k = f32::NAN;
    assert!(bad.validate().is_err(), "NaN rrf_k must fail validation");

    bad = def;
    bad.hybrid_rrf.dense_weight = f32::INFINITY;
    assert!(bad.validate().is_err(), "Inf dense_weight must fail validation");

    bad = def;
    bad.hybrid_rrf.sparse_weight = f32::NEG_INFINITY;
    assert!(bad.validate().is_err(), "-Inf sparse_weight must fail validation");

    bad = def;
    bad.hybrid_rrf.multi_peer_consensus_boost = f32::NAN;
    assert!(bad.validate().is_err());

    bad = def;
    bad.reranker.distractor_floor_ratio = f32::NAN;
    assert!(bad.validate().is_err());

    bad = def;
    bad.reranker.prior_weight = f32::INFINITY;
    assert!(bad.validate().is_err());

    bad = def;
    bad.reranker.subject_exact_bonus = f32::NAN;
    assert!(bad.validate().is_err());

    bad = def;
    bad.reranker.lexical_weight = f32::INFINITY;
    assert!(bad.validate().is_err());

    bad = def;
    bad.reranker.proximity_bonus = f32::NEG_INFINITY;
    assert!(bad.validate().is_err());

    bad = def;
    bad.reranker.sub_q_weight = f32::NAN;
    assert!(bad.validate().is_err());

    // Out-of-bounds checks
    for target in [0usize, 255, 2049] {
        let mut p = def;
        p.chunker.target_chunk_size = target;
        assert!(p.validate().is_err(), "target_chunk_size={target} must fail");
    }
    for overlap in [0usize, 31, 513] {
        let mut p = def;
        p.chunker.target_chunk_size = 2048;
        p.chunker.chunk_overlap = overlap;
        assert!(p.validate().is_err(), "chunk_overlap={overlap} must fail");
    }
    for min_sz in [0usize, 19, 257] {
        let mut p = def;
        p.chunker.target_chunk_size = 2048;
        p.chunker.min_chunk_size = min_sz;
        assert!(p.validate().is_err(), "min_chunk_size={min_sz} must fail");
    }

    // Overlap invariants: chunk_overlap * 2 < target_chunk_size and min_chunk_size <= target_chunk_size / 2
    let mut bad_overlap_eq = def;
    bad_overlap_eq.chunker.target_chunk_size = 256;
    bad_overlap_eq.chunker.chunk_overlap = 128; // 128 * 2 == 256 (invalid)
    bad_overlap_eq.chunker.min_chunk_size = 40;
    assert!(bad_overlap_eq.validate().is_err());

    let mut bad_overlap_gt = def;
    bad_overlap_gt.chunker.target_chunk_size = 256;
    bad_overlap_gt.chunker.chunk_overlap = 200;
    bad_overlap_gt.chunker.min_chunk_size = 40;
    assert!(bad_overlap_gt.validate().is_err());

    let mut bad_min_gt = def;
    bad_min_gt.chunker.target_chunk_size = 256;
    bad_min_gt.chunker.chunk_overlap = 64;
    bad_min_gt.chunker.min_chunk_size = 129; // > 256 / 2
    assert!(bad_min_gt.validate().is_err());

    // Valid tight boundary
    let mut tight_ok = def;
    tight_ok.chunker.target_chunk_size = 256;
    tight_ok.chunker.chunk_overlap = 127;
    tight_ok.chunker.min_chunk_size = 128;
    assert!(tight_ok.validate().is_ok());

    // Hybrid RRF & Reranker out-of-bounds
    for k in [9.99f32, 120.01] {
        let mut p = def;
        p.hybrid_rrf.rrf_k = k;
        assert!(p.validate().is_err());
    }
    for dw in [0.0f32, 0.009, 2.51] {
        let mut p = def;
        p.hybrid_rrf.dense_weight = dw;
        assert!(p.validate().is_err());
    }
    for sw in [0.09f32, 2.51] {
        let mut p = def;
        p.hybrid_rrf.sparse_weight = sw;
        assert!(p.validate().is_err());
    }
    for mult in [0usize, 7] {
        let mut p = def;
        p.hybrid_rrf.candidate_multiplier = mult;
        assert!(p.validate().is_err());
    }
    for boost in [0.99f32, 2.01] {
        let mut p = def;
        p.hybrid_rrf.multi_peer_consensus_boost = boost;
        assert!(p.validate().is_err());
    }
    for ratio in [0.049f32, 0.601] {
        let mut p = def;
        p.reranker.distractor_floor_ratio = ratio;
        assert!(p.validate().is_err());
    }
    for min_ret in [0usize, 11] {
        let mut p = def;
        p.reranker.min_retained = min_ret;
        assert!(p.validate().is_err());
    }
    for pw in [0.09f32, 1.01] {
        let mut p = def;
        p.reranker.prior_weight = pw;
        assert!(p.validate().is_err());
    }
    for seb in [0.09f32, 0.81] {
        let mut p = def;
        p.reranker.subject_exact_bonus = seb;
        assert!(p.validate().is_err());
    }
    for lw in [0.04f32, 0.61] {
        let mut p = def;
        p.reranker.lexical_weight = lw;
        assert!(p.validate().is_err());
    }
    for pb in [-0.01f32, 0.41] {
        let mut p = def;
        p.reranker.proximity_bonus = pb;
        assert!(p.validate().is_err());
    }
    for sqw in [0.04f32, 0.51] {
        let mut p = def;
        p.reranker.sub_q_weight = sqw;
        assert!(p.validate().is_err());
    }

    // Fail-closed JSON file loading & save_atomic preservation
    let tmp = tempfile::tempdir().expect("tempdir");
    let invalid_json_path = tmp.path().join("invalid_params.json");
    let mut bad_json_params = def;
    bad_json_params.hybrid_rrf.rrf_k = 500.0;
    std::fs::write(
        &invalid_json_path,
        serde_json::to_string_pretty(&bad_json_params).unwrap(),
    )
    .unwrap();
    assert!(RetrievalRatchetParams::load_from_file(&invalid_json_path).is_err());

    let protected_path = tmp.path().join("protected.json");
    def.save_atomic(&protected_path)
        .expect("save valid params");
    let original_bytes = std::fs::read(&protected_path).unwrap();
    assert!(bad_json_params.save_atomic(&protected_path).is_err());
    assert_eq!(
        std::fs::read(&protected_path).unwrap(),
        original_bytes,
        "save_atomic must not overwrite existing valid file when validation fails"
    );
}

// ---------------------------------------------------------------------------
// 2. Additive Hook Backward Compatibility
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t2_additive_hooks_backward_compatibility() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let storage = StorageEngine::open(StorageConfig::new(tmp.path()))
        .await
        .expect("open storage");
    let chunker = TextChunker::new(ChunkerConfig::default());
    let embedder = DeterministicOfflineEngine::new();

    let docs = [
        (
            "D:/Corpus/byzantine.md",
            "Byzantine Agreement and Raft consensus combine leader election with Ed25519 peer quorum attestations.",
        ),
        (
            "D:/Corpus/lancedb.md",
            "LanceDB stores 768-dimensional embedding vectors and enforces access_tier SQL pre-filtering pushdown.",
        ),
        (
            "D:/Corpus/tantivy.md",
            "Tantivy BM25 maintains an inverted full-text index paired with LanceDB via Reciprocal Rank Fusion.",
        ),
        (
            "D:/Corpus/angela.md",
            "Angela Davis authored Women, Race & Class (1981), critical historical scholarship on abolitionism and labor.",
        ),
    ];

    let mut chunks = Vec::new();
    for (path, content) in docs {
        let b3 = DocumentChunk::compute_blake3_hash(content);
        let doc_chunks = chunker
            .create_document_chunks(Path::new(path), content, &b3, 0, |slice, _| {
                embedder.embed_text(slice).unwrap()
            })
            .expect("chunk doc");
        chunks.extend(doc_chunks);
    }
    let excluded_id = chunks[0].chunk_id.clone();
    storage.insert_chunks(&chunks).await.expect("insert chunks");

    let query = "Tantivy BM25 LanceDB Reciprocal Rank Fusion";
    let q_vec = embedder.embed_text(query).expect("embed query");
    let exclude = vec![excluded_id.clone()];

    // StorageEngine: search_hybrid_with_exclusion vs search_hybrid_with_params (default parity)
    let legacy_hits = storage
        .search_hybrid_with_exclusion(query, &q_vec, 3, 10, &exclude)
        .await
        .expect("search_hybrid_with_exclusion");
    let param_hits = storage
        .search_hybrid_with_params(
            query,
            &q_vec,
            3,
            10,
            &exclude,
            HybridSearchParams::for_engine(storage.is_neural()),
        )
        .await
        .expect("search_hybrid_with_params");

    assert!(!legacy_hits.is_empty());
    assert_eq!(legacy_hits.len(), param_hits.len());
    for (a, b) in legacy_hits.iter().zip(param_hits.iter()) {
        assert_eq!(a.chunk.chunk_id, b.chunk.chunk_id);
        assert!(
            (a.score - b.score).abs() < 1e-6,
            "legacy score {} != param score {}",
            a.score,
            b.score
        );
        assert_ne!(a.chunk.chunk_id, excluded_id);
    }

    // Tuned HybridSearchParams shifts RRF scores while still honoring exclusions
    let tuned_hits = storage
        .search_hybrid_with_params(
            query,
            &q_vec,
            3,
            10,
            &exclude,
            HybridSearchParams {
                rrf_k: 20.0,
                dense_weight: 1.5,
                sparse_weight: 2.0,
                candidate_multiplier: 4,
            },
        )
        .await
        .expect("tuned search_hybrid_with_params");
    assert!(!tuned_hits.is_empty());
    assert!(tuned_hits.iter().all(|h| h.chunk.chunk_id != excluded_id));
    assert!(
        (tuned_hits[0].score - legacy_hits[0].score).abs() > 1e-4,
        "tuned HybridSearchParams should alter RRF score"
    );

    // CrossSignalReranker: rerank vs rerank_with_weights(RerankerWeights::default())
    let c_anchored = DocumentChunk::new(
        "c_anchored",
        "doc_angela_research",
        "D:/Docs/Women Race Class Summary.docx",
        1,
        10,
        0,
        vec![0.0; 768],
        "Angela Davis authored Women, Race & Class (1981) examining abolitionism and research on suffrage.",
        None,
    )
    .unwrap();
    let c_homonym = DocumentChunk::new(
        "c_homonym",
        "doc_angela_lease",
        "D:/Docs/Residential Lease.docx",
        1,
        10,
        0,
        vec![0.0; 768],
        "Residential lease for Angela Davis at 2913 Castiglione St., monthly rent due first of month.",
        None,
    )
    .unwrap();
    let c_distractor = DocumentChunk::new(
        "c_distractor",
        "doc_mystery",
        "D:/Docs/Murder Mystery.docx",
        1,
        10,
        0,
        vec![0.0; 768],
        "You are Loretta Banks in a murder mystery character sheet! Keep your research notebook hidden.",
        None,
    )
    .unwrap();

    let rerank_candidates = vec![
        ScoredChunk::new(c_distractor.clone(), 0.90, "local", false),
        ScoredChunk::new(c_homonym.clone(), 0.70, "local", false),
        ScoredChunk::new(c_anchored.clone(), 0.65, "local", false),
    ];
    let sub_qs = vec![
        "who is angela davis".to_string(),
        "what is her research".to_string(),
    ];
    let rerank_cfg = RerankerConfig::default();

    let rerank_default = CrossSignalReranker::rerank(
        "who is angela davis what is her research",
        Some("Angela Davis"),
        &sub_qs,
        rerank_candidates.clone(),
        5,
        rerank_cfg,
    );
    let rerank_weighted_default = CrossSignalReranker::rerank_with_weights(
        "who is angela davis what is her research",
        Some("Angela Davis"),
        &sub_qs,
        rerank_candidates.clone(),
        5,
        rerank_cfg,
        RerankerWeights::default(),
    );

    assert_eq!(rerank_default.len(), rerank_weighted_default.len());
    for (a, b) in rerank_default.iter().zip(rerank_weighted_default.iter()) {
        assert_eq!(a.chunk.chunk.chunk_id, b.chunk.chunk.chunk_id);
        assert!((a.combined_score - b.combined_score).abs() < 1e-6);
        assert_eq!(a.subject_anchored, b.subject_anchored);
        assert_eq!(a.sub_question_hits, b.sub_question_hits);
        assert_eq!(a.distractor_penalized, b.distractor_penalized);
    }

    let custom_weights = RerankerWeights {
        prior_weight: 0.80,
        subject_exact_bonus: 0.75,
        lexical_weight: 0.45,
        proximity_bonus: 0.30,
        sub_q_weight: 0.40,
    };
    let rerank_custom = CrossSignalReranker::rerank_with_weights(
        "who is angela davis what is her research",
        Some("Angela Davis"),
        &sub_qs,
        rerank_candidates,
        5,
        rerank_cfg,
        custom_weights,
    );
    assert!(
        (rerank_custom[0].combined_score - rerank_default[0].combined_score).abs() > 1e-3,
        "custom RerankerWeights must change combined_score"
    );

    // RrfCombiner: fuse_rankings_with_peers vs fuse_rankings_with_peers_boost(..., 1.25, ...)
    let local_rrf = vec![
        ScoredChunk::new(c_anchored.clone(), 0.85, "local", false),
        ScoredChunk::new(c_homonym.clone(), 0.60, "local", false),
    ];
    let peer_dto = CandidateChunkDto::from_scored_chunk(&ScoredChunk::new(
        c_anchored.clone(),
        0.92,
        "peer_1",
        true,
    ));
    let peers = vec![("peer_1".to_string(), vec![peer_dto])];

    let fused_default =
        RrfCombiner::fuse_rankings_with_peers(local_rrf.clone(), peers.clone(), 60.0, 5);
    let fused_boost_125 = RrfCombiner::fuse_rankings_with_peers_boost(
        local_rrf.clone(),
        peers.clone(),
        60.0,
        1.25,
        5,
    );

    assert_eq!(fused_default.len(), fused_boost_125.len());
    for (a, b) in fused_default.iter().zip(fused_boost_125.iter()) {
        assert_eq!(a.chunk.chunk_id, b.chunk.chunk_id);
        assert_eq!(a.source_peer, b.source_peer);
        assert!((a.score - b.score).abs() < 1e-6);
    }

    let fused_boost_180 =
        RrfCombiner::fuse_rankings_with_peers_boost(local_rrf, peers, 60.0, 1.80, 5);
    let s125 = fused_boost_125
        .iter()
        .find(|c| c.chunk.chunk_id == "c_anchored")
        .unwrap()
        .score;
    let s180 = fused_boost_180
        .iter()
        .find(|c| c.chunk.chunk_id == "c_anchored")
        .unwrap()
        .score;
    assert!(
        (s180 / s125 - 1.80 / 1.25).abs() < 1e-5,
        "multi-peer consensus boost ratio must scale corroborated chunk score"
    );
}

// ---------------------------------------------------------------------------
// 3. Hard Gates, Budget Fail-Closed & Crash/Invalid-Mutation Handling
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t3_hard_gates_budget_fail_closed_and_crash_handling() {
    // CLI fails closed on negative budget/iteration arguments
    assert!(Cli::try_parse_from(["quorum-cli", "autoresearch", "--iters", "-1"]).is_err());
    assert!(Cli::try_parse_from(["quorum-cli", "autoresearch", "--budget-secs", "-5"]).is_err());
    assert!(
        Cli::try_parse_from(["quorum-cli", "autoresearch", "--per-iter-timeout-secs", "-2"])
            .is_err()
    );

    // Zero iteration budget runs only baseline (0 mutations)
    let out_zero_iters = tempfile::tempdir().expect("tempdir");
    let summary_zero = AutoresearchRatchet::run(
        RetrievalRatchetParams::default(),
        AutoresearchBudget {
            max_iterations: 0,
            per_iter_timeout_secs: 30,
            max_total_wall_secs: 60,
            seed: 42,
            use_llm: false,
            ollama_endpoint: "http://127.0.0.1:11434".to_string(),
            out_dir: out_zero_iters.path().to_path_buf(),
            best_params_out_path: None,
        },
    )
    .await
    .expect("zero-iteration run evaluates baseline cleanly");
    assert_eq!(summary_zero.records.len(), 1);
    assert_eq!(summary_zero.records[0].status, IterationStatus::Baseline);
    assert_eq!(summary_zero.total_iterations, 0);
    assert_eq!(summary_zero.kept_count, 0);
    assert_eq!(summary_zero.discarded_count, 0);

    // Zero wall-clock budget stops immediately after baseline
    let out_zero_wall = tempfile::tempdir().expect("tempdir");
    let summary_wall = AutoresearchRatchet::run(
        RetrievalRatchetParams::default(),
        AutoresearchBudget {
            max_iterations: 5,
            per_iter_timeout_secs: 30,
            max_total_wall_secs: 0,
            seed: 42,
            use_llm: false,
            ollama_endpoint: "http://127.0.0.1:11434".to_string(),
            out_dir: out_zero_wall.path().to_path_buf(),
            best_params_out_path: None,
        },
    )
    .await
    .expect("zero wall budget terminates cleanly after baseline");
    assert_eq!(summary_wall.records.len(), 1);
    assert_eq!(summary_wall.total_iterations, 0);

    // Invalid initial_params fail closed without overwriting existing baseline artifact
    let tmp_protected = tempfile::tempdir().expect("tempdir");
    let baseline_file = tmp_protected.path().join("best.json");
    RetrievalRatchetParams::default()
        .save_atomic(&baseline_file)
        .expect("write baseline");
    let baseline_bytes = std::fs::read(&baseline_file).unwrap();

    let mut invalid_params = RetrievalRatchetParams::default();
    invalid_params.hybrid_rrf.rrf_k = f32::NAN;

    assert!(
        evaluate_params_isolated(&invalid_params, &AutoresearchBenchmarkCorpus::default_curated())
            .await
            .is_err(),
        "evaluate_params_isolated must fail closed on invalid params"
    );

    let failed_run = AutoresearchRatchet::run(
        invalid_params,
        AutoresearchBudget {
            max_iterations: 2,
            per_iter_timeout_secs: 30,
            max_total_wall_secs: 60,
            seed: 42,
            use_llm: false,
            ollama_endpoint: "http://127.0.0.1:11434".to_string(),
            out_dir: tmp_protected.path().join("run"),
            best_params_out_path: Some(baseline_file.clone()),
        },
    )
    .await;
    assert!(failed_run.is_err(), "run must fail closed on invalid initial_params");
    assert_eq!(
        std::fs::read(&baseline_file).unwrap(),
        baseline_bytes,
        "failed run must never overwrite existing best_params file"
    );

    // Hard gate scoring check: p95_latency_ms > 450.0 clamps latency contribution to 0.0
    let at_limit = compute_ratchet_score(1.0, 1.0, 1.0, MAX_P95_LATENCY_MS);
    let over_limit = compute_ratchet_score(1.0, 1.0, 1.0, MAX_P95_LATENCY_MS + 200.0);
    assert!((at_limit - 0.85).abs() < 1e-9);
    assert!((over_limit - 0.85).abs() < 1e-9);

    // Malicious/invalid Ollama proposal JSON is rejected without crashing or corrupting baseline
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ollama");
    let addr = listener.local_addr().unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);
    let server_handle = std::thread::spawn(move || {
        listener.set_nonblocking(true).ok();
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("GET /api/tags") {
                        r#"{"models":[{"name":"qwen2.5:7b"}]}"#.to_string()
                    } else {
                        // Propose out-of-bounds invalid params (target_chunk_size=64, rrf_k=999.0)
                        serde_json::json!({
                            "response": r#"{"hypothesis":"invalid aggressive shrink","params":{"chunker":{"target_chunk_size":64,"chunk_overlap":40,"min_chunk_size":50},"hybrid_rrf":{"rrf_k":999.0,"dense_weight":0.05,"sparse_weight":1.0,"candidate_multiplier":2,"multi_peer_consensus_boost":1.25},"reranker":{"distractor_floor_ratio":0.28,"min_retained":3,"prior_weight":0.45,"subject_exact_bonus":0.45,"lexical_weight":0.25,"proximity_bonus":0.14,"sub_q_weight":0.22}}}"#
                        })
                        .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let out_invalid_llm = tempfile::tempdir().expect("tempdir");
    let summary_llm_invalid = AutoresearchRatchet::run(
        RetrievalRatchetParams::default(),
        AutoresearchBudget {
            max_iterations: 2,
            per_iter_timeout_secs: 30,
            max_total_wall_secs: 60,
            seed: 42,
            use_llm: true,
            ollama_endpoint: format!("http://{addr}"),
            out_dir: out_invalid_llm.path().to_path_buf(),
            best_params_out_path: None,
        },
    )
    .await
    .expect("invalid Ollama mutation must be rejected safely via fallback without crashing");

    stop_flag.store(true, Ordering::Relaxed);
    let _ = server_handle.join();

    assert_eq!(summary_llm_invalid.records.len(), 3);
    assert!(summary_llm_invalid.best_params.validate().is_ok());
    for rec in &summary_llm_invalid.records[1..] {
        assert_eq!(
            rec.driver, "splitmix64_fallback",
            "invalid LLM proposal must be rejected and fall back cleanly"
        );
    }

    // Verify hard-gate invariants across all records of any multi-iteration run
    let baseline_rag = summary_llm_invalid.records[0]
        .metrics
        .as_ref()
        .unwrap()
        .rag_composite;
    for rec in &summary_llm_invalid.records {
        if let Some(m) = &rec.metrics {
            if m.p95_latency_ms > MAX_P95_LATENCY_MS || m.rag_composite < baseline_rag - 0.02 {
                assert!(!rec.gate_passed);
                assert_ne!(rec.status, IterationStatus::Keep);
            }
        }
        if !rec.gate_passed {
            assert_ne!(rec.status, IterationStatus::Keep);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. End-to-End Multi-Iteration Local Ratchet (Library + CLI)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t4_end_to_end_multi_iteration_local_ratchet_lib_and_cli() {
    let root = repo_root();
    let default_cfg_path = root.join("config/retrieval_ratchet_params.json");
    let default_cfg_before =
        std::fs::read(&default_cfg_path).expect("read config/retrieval_ratchet_params.json");
    let live_data_existed_before = root.join(".quorumrag-live-data").exists();
    let rag_index_existed_before = root.join(".quorumrag-rag-index").exists();

    // A. Library run from default params (4 iterations, seed 42)
    let lib_out = tempfile::tempdir().expect("lib tempdir");
    let summary_lib = AutoresearchRatchet::run(
        RetrievalRatchetParams::default(),
        AutoresearchBudget {
            max_iterations: 4,
            per_iter_timeout_secs: 30,
            max_total_wall_secs: 180,
            seed: 42,
            use_llm: false,
            ollama_endpoint: "http://127.0.0.1:11434".to_string(),
            out_dir: lib_out.path().to_path_buf(),
            best_params_out_path: None,
        },
    )
    .await
    .expect("library multi-iteration ratchet run must succeed");

    assert_eq!(summary_lib.total_iterations, 4);
    assert_eq!(summary_lib.records.len(), 5);
    assert_eq!(summary_lib.records[0].status, IterationStatus::Baseline);
    assert!(summary_lib.best_score >= summary_lib.baseline_score);
    assert_eq!(
        summary_lib.kept_count + summary_lib.discarded_count + summary_lib.crashed_count,
        summary_lib.total_iterations
    );

    // A2. Library run from valid-but-suboptimal initial params (6 iterations) to reliably verify both keep & discard rows
    let subopt_out = tempfile::tempdir().expect("subopt tempdir");
    let mut subopt_params = RetrievalRatchetParams::default();
    subopt_params.chunker.target_chunk_size = 2048;
    subopt_params.chunker.chunk_overlap = 32;
    subopt_params.chunker.min_chunk_size = 256;
    subopt_params.hybrid_rrf.rrf_k = 120.0;
    subopt_params.hybrid_rrf.dense_weight = 2.5;
    subopt_params.hybrid_rrf.sparse_weight = 0.10;
    subopt_params.hybrid_rrf.candidate_multiplier = 1;
    subopt_params.reranker.distractor_floor_ratio = 0.05;
    subopt_params.reranker.min_retained = 10;
    subopt_params.reranker.prior_weight = 0.10;
    subopt_params.reranker.subject_exact_bonus = 0.10;
    subopt_params.reranker.lexical_weight = 0.05;
    subopt_params.reranker.proximity_bonus = 0.0;
    subopt_params.reranker.sub_q_weight = 0.05;
    assert!(subopt_params.validate().is_ok());

    let summary_subopt = AutoresearchRatchet::run(
        subopt_params,
        AutoresearchBudget {
            max_iterations: 6,
            per_iter_timeout_secs: 30,
            max_total_wall_secs: 180,
            seed: 42,
            use_llm: false,
            ollama_endpoint: "http://127.0.0.1:11434".to_string(),
            out_dir: subopt_out.path().to_path_buf(),
            best_params_out_path: None,
        },
    )
    .await
    .expect("suboptimal-start ratchet run must succeed");

    assert_eq!(summary_subopt.total_iterations, 6);
    assert_eq!(summary_subopt.records.len(), 7);
    assert!(summary_subopt.best_score >= summary_subopt.baseline_score);
    assert!(
        summary_subopt.kept_count >= 1 || summary_lib.kept_count >= 1,
        "expected at least 1 kept improvement across multi-iteration runs"
    );
    assert!(
        summary_subopt.discarded_count >= 1 || summary_lib.discarded_count >= 1,
        "expected at least 1 discarded iteration across multi-iteration runs"
    );

    // Verify TSV output
    assert!(summary_subopt.tsv_path.exists());
    let tsv = std::fs::read_to_string(&summary_subopt.tsv_path).expect("read TSV");
    let tsv_lines: Vec<&str> = tsv.lines().collect();
    assert_eq!(tsv_lines.len(), 8, "header + baseline + 6 iterations");
    assert_eq!(tsv_lines[0], AutoresearchRatchet::TSV_HEADER);
    assert!(tsv_lines[1].contains("\tbaseline\t"));
    assert!(
        tsv_lines.iter().skip(2).any(|l| l.contains("\tkeep\t"))
            || std::fs::read_to_string(&summary_lib.tsv_path)
                .unwrap()
                .contains("\tkeep\t")
    );
    assert!(
        tsv_lines.iter().skip(2).any(|l| l.contains("\tdiscard\t"))
            || std::fs::read_to_string(&summary_lib.tsv_path)
                .unwrap()
                .contains("\tdiscard\t")
    );

    // Verify JSONL output & monotonic running best
    assert!(summary_subopt.jsonl_path.exists());
    let jsonl = std::fs::read_to_string(&summary_subopt.jsonl_path).expect("read JSONL");
    let jsonl_lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(jsonl_lines.len(), 7);
    let mut running_best = summary_subopt.baseline_score;
    for (idx, line) in jsonl_lines.iter().enumerate() {
        let rec: IterationHistoryRecord =
            serde_json::from_str(line).expect("parse JSONL record");
        assert_eq!(rec.iter, idx);
        assert_eq!(rec.status, summary_subopt.records[idx].status);
        if rec.status == IterationStatus::Keep {
            assert!(rec.gate_passed);
            assert!(rec.ratchet_score > running_best + 1e-4);
            running_best = rec.ratchet_score;
        }
    }
    assert!((running_best - summary_subopt.best_score).abs() < 1e-9);

    // Verify best_retrieval_ratchet_params.json round-trip
    assert!(summary_subopt.best_params_path.exists());
    let loaded_best = RetrievalRatchetParams::load_from_file(&summary_subopt.best_params_path)
        .expect("load best_retrieval_ratchet_params.json");
    assert_eq!(loaded_best, summary_subopt.best_params);
    assert!(summary_lib.tsv_path.exists());
    assert!(summary_lib.jsonl_path.exists());
    assert!(summary_lib.best_params_path.exists());

    // B. CLI parser + run_autoresearch
    let cli_out = tempfile::tempdir().expect("cli tempdir");
    let cli_out_str = cli_out.path().to_str().expect("utf8 path");
    let parsed = Cli::try_parse_from([
        "quorum-cli",
        "autoresearch",
        "--iters",
        "4",
        "--budget-secs",
        "120",
        "--seed",
        "42",
        "--out-dir",
        cli_out_str,
    ])
    .expect("parse quorum-cli autoresearch args");

    let summary_cli = match parsed.command {
        Commands::Autoresearch(ref args) => run_autoresearch(args)
            .await
            .expect("run_autoresearch must succeed"),
        other => panic!("expected Commands::Autoresearch, got {other:?}"),
    };
    assert_eq!(summary_cli.total_iterations, 4);
    assert!(summary_cli.best_score >= summary_cli.baseline_score);
    assert!(cli_out.path().join("autoresearch_results.tsv").exists());
    assert!(cli_out.path().join("autoresearch_history.jsonl").exists());
    assert!(cli_out
        .path()
        .join("best_retrieval_ratchet_params.json")
        .exists());

    // C. Optional direct binary spawn (tolerant of Windows Smart App Control OS error 4551)
    if let Ok(exe) = std::env::current_exe() {
        if let Some(deps_dir) = exe.parent() {
            let bin_dir = deps_dir.parent().unwrap_or(deps_dir);
            let cli_bin = bin_dir.join(if cfg!(windows) {
                "quorum-cli.exe"
            } else {
                "quorum-cli"
            });
            if cli_bin.exists() {
                match std::process::Command::new(&cli_bin)
                    .args(["autoresearch", "--help"])
                    .output()
                {
                    Ok(out) => {
                        assert!(
                            out.status.success(),
                            "quorum-cli autoresearch --help failed: {}",
                            String::from_utf8_lossy(&out.stderr)
                        );
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        assert!(stdout.contains("--iters"));
                        assert!(stdout.contains("--ollama-url"));
                    }
                    Err(e) if e.raw_os_error() == Some(4551) => {
                        // Windows Smart App Control blocked newly linked unsigned binary; CLI covered via in-process runner above.
                    }
                    Err(e) => panic!("unexpected error running {}: {e}", cli_bin.display()),
                }
            }
        }
    }

    // D. Default config & live data dirs remain 100% untouched
    let default_cfg_after =
        std::fs::read(&default_cfg_path).expect("re-read config/retrieval_ratchet_params.json");
    assert_eq!(
        default_cfg_before, default_cfg_after,
        "config/retrieval_ratchet_params.json must never be mutated by isolated autoresearch runs"
    );
    if !live_data_existed_before {
        assert!(
            !root.join(".quorumrag-live-data").exists(),
            ".quorumrag-live-data must never be created"
        );
    }
    if !rag_index_existed_before {
        assert!(
            !root.join(".quorumrag-rag-index").exists(),
            ".quorumrag-rag-index must never be created"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Local Ollama 400ms Timeout Fallback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t5_local_ollama_400ms_timeout_fallback() {
    // Bind a stalled loopback TCP listener that accepts connections and never sends HTTP headers
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stalled loopback listener");
    let addr = listener.local_addr().unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);

    let stalled_thread = std::thread::spawn(move || {
        listener.set_nonblocking(true).ok();
        let mut held_sockets = Vec::new();
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    held_sockets.push(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        drop(held_sockets);
    });

    assert_eq!(OLLAMA_PROBE_TIMEOUT, Duration::from_millis(400));

    let out_dir = tempfile::tempdir().expect("tempdir");
    let args = AutoresearchArgs {
        iters: 2,
        budget_secs: 60,
        per_iter_timeout_secs: 30,
        out_dir: out_dir.path().to_path_buf(),
        use_llm: true,
        ollama_url: format!("http://{addr}"),
        seed: 42,
        config: None,
        save_best: None,
    };

    let start = Instant::now();
    let summary = run_autoresearch(&args)
        .await
        .expect("run_autoresearch with stalled Ollama must fall back cleanly without hanging");
    let elapsed = start.elapsed();

    stop_flag.store(true, Ordering::Relaxed);
    let _ = stalled_thread.join();

    assert_eq!(summary.total_iterations, 2);
    assert_eq!(summary.records.len(), 3);
    assert_eq!(summary.records[0].driver, "baseline");
    for rec in &summary.records[1..] {
        assert_eq!(
            rec.driver, "splitmix64_fallback",
            "stalled Ollama endpoint must time out at 400ms and fall back to splitmix64_fallback"
        );
    }
    assert!(
        elapsed < Duration::from_secs(25),
        "2-iteration run with stalled Ollama took {elapsed:?}, expected fast 400ms probe timeout fallback"
    );
    assert!(summary.tsv_path.exists());
    assert!(summary.jsonl_path.exists());
    assert!(summary.best_params_path.exists());
}

// ---------------------------------------------------------------------------
// 6. Regression: Unknown Fields in RetrievalRatchetParams Config Must Fail Closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn t6_unknown_config_fields_rejected_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base_val = serde_json::to_value(RetrievalRatchetParams::default()).unwrap();

    // Case 1: unknown top-level key
    let mut top_unknown = base_val.clone();
    top_unknown
        .as_object_mut()
        .unwrap()
        .insert("unknown_top".to_string(), serde_json::json!(123));
    let top_path = tmp.path().join("unknown_top.json");
    std::fs::write(&top_path, serde_json::to_string_pretty(&top_unknown).unwrap()).unwrap();
    assert!(
        RetrievalRatchetParams::load_from_file(&top_path).is_err(),
        "top-level unknown config field must fail closed"
    );

    // Case 2: unknown nested keys in chunker, hybrid_rrf, and reranker
    for section in ["chunker", "hybrid_rrf", "reranker"] {
        let mut nested_unknown = base_val.clone();
        nested_unknown[section]
            .as_object_mut()
            .unwrap()
            .insert("unknown_nested_key".to_string(), serde_json::json!(999));
        let nested_path = tmp.path().join(format!("unknown_{section}.json"));
        std::fs::write(
            &nested_path,
            serde_json::to_string_pretty(&nested_unknown).unwrap(),
        )
        .unwrap();
        assert!(
            RetrievalRatchetParams::load_from_file(&nested_path).is_err(),
            "unknown field in '{section}' must fail closed"
        );
    }

    // Case 3: CLI run_autoresearch must fail closed without creating out_dir
    let out_dir = tmp.path().join("should_not_exist");
    let args = AutoresearchArgs {
        iters: 0,
        budget_secs: 30,
        per_iter_timeout_secs: 30,
        out_dir: out_dir.clone(),
        use_llm: false,
        ollama_url: "http://127.0.0.1:11434".to_string(),
        seed: 42,
        config: Some(top_path),
        save_best: None,
    };
    assert!(
        run_autoresearch(&args).await.is_err(),
        "run_autoresearch must reject config with unknown fields"
    );
    assert!(
        !out_dir.exists(),
        "out_dir must not be created when initial config fails validation"
    );
}

