# QuorumRAG Retrieval, RRF & Chunking Autoresearch Program (`AUTORESEARCH_PROGRAM.md`)

## 1. Optimization Objective

Maximize end-to-end local retrieval quality and grounded synthesis quality without sacrificing interactive query latency on local CPU compute:

```text
ratchet_score = 0.35 * ndcg_at_5
              + 0.25 * recall_at_10
              + 0.25 * rag_composite
              + 0.15 * (1.0 - min(p95_latency_ms / 450.0, 1.0))
```

Where:
- `ndcg_at_5` (`0.0..=1.0`): Normalized Discounted Cumulative Gain at rank 5 over unique retrieved `document_id`s.
- `recall_at_10` (`0.0..=1.0`): Fraction of ground-truth relevant documents retrieved within top-10 unique `document_id`s.
- `mrr` (`0.0..=1.0`): Mean Reciprocal Rank of the first ground-truth relevant document.
- `rag_composite` (`0.0..=1.0`): Immutable `RagEvalHarness::evaluate` composite score (`faithfulness * 0.30 + answer_relevance * 0.25 + context_precision * 0.20 + markdown_hygiene * 0.25`) over `DeterministicOfflineSynthesisEngine::synthesize`.
- `p95_latency_ms`: 95th percentile end-to-end query latency (hybrid search + cross-signal rerank + synthesis).

## 2. Hard Acceptance & Safety Gates

A candidate configuration is **strictly rejected** (`discard` or `crash`) if ANY of the following fail:
1. Parameter validation fails (`NaN`, `Inf`, out-of-bounds, or invalid chunker overlap/min-size invariant).
2. Iteration times out (`tokio::time::timeout`) or fails execution.
3. `p95_latency_ms > 450.0` (violates interactive latency budget).
4. `rag_composite < baseline_rag_composite - 0.02` (unacceptable faithfulness / hygiene regression).
5. `ratchet_score <= best_score + 1e-4` (no strict improvement over incumbent best).

## 3. Mutable Parameter Target & Bounds (`RetrievalRatchetParams`)

Only `config/retrieval_ratchet_params.json` (and explicit `--out-dir` best-params artifacts) may be mutated:

### `chunker`
- `target_chunk_size`: integer in `256..=2048` (baseline `500`)
- `chunk_overlap`: integer in `32..=512` (baseline `100`), invariant: `chunk_overlap * 2 < target_chunk_size`
- `min_chunk_size`: integer in `20..=256` (baseline `40`), invariant: `min_chunk_size <= target_chunk_size / 2`

### `hybrid_rrf`
- `rrf_k`: float in `10.0..=120.0` (baseline `60.0`)
- `dense_weight`: float in `0.01..=2.5` (baseline `0.05`)
- `sparse_weight`: float in `0.10..=2.5` (baseline `1.0`)
- `candidate_multiplier`: integer in `1..=6` (baseline `2`)
- `multi_peer_consensus_boost`: float in `1.0..=2.0` (baseline `1.25`)

### `reranker`
- `distractor_floor_ratio`: float in `0.05..=0.60` (baseline `0.28`)
- `min_retained`: integer in `1..=10` (baseline `3`)
- `prior_weight`: float in `0.10..=1.0` (baseline `0.45`)
- `subject_exact_bonus`: float in `0.10..=0.80` (baseline `0.45`)
- `lexical_weight`: float in `0.05..=0.60` (baseline `0.25`)
- `proximity_bonus`: float in `0.0..=0.40` (baseline `0.14`)
- `sub_q_weight`: float in `0.05..=0.50` (baseline `0.22`)

## 4. Immutable Oracle & Security Invariants

- **Immutable Evaluation Oracle**: `RagEvalHarness`, `AutoresearchBenchmarkCorpus`, `acl.rs`, `crypto.rs`, `dlp_mesh.rs`, and `artemis_airgap.rs` MUST NOT be modified by the loop.
- **Preserved Defaults**: `ChunkerConfig::default()`, `CoordinatorConfig::default()`, `RerankerConfig::default()`, and `StorageEngine::search_hybrid_with_exclusion` retain 100% unchanged default behavior.
- **Storage Isolation**: Every experiment iteration runs in an isolated `tempfile::tempdir()` `StorageEngine`. Live production folders (`.quorumrag-live-data/`, `.quorumrag-rag-index/`) are never accessed or modified.
- **100% Local Execution**: Runs locally on CPU. Optional `--use-llm` proposer probes loopback `http://127.0.0.1:11434/api/tags` with a strict `400ms` timeout and falls back immediately to the deterministic SplitMix64 multi-scale coordinate/annealing mutator.

## 5. Proposal JSON Schema (for Optional Local Ollama Proposer)

When proposing a candidate parameter set, respond strictly with valid JSON matching:

```json
{
  "hypothesis": "Brief rationale describing which parameter(s) are adjusted and expected effect",
  "params": {
    "chunker": {
      "target_chunk_size": 500,
      "chunk_overlap": 100,
      "min_chunk_size": 40
    },
    "hybrid_rrf": {
      "rrf_k": 60.0,
      "dense_weight": 0.05,
      "sparse_weight": 1.0,
      "candidate_multiplier": 2,
      "multi_peer_consensus_boost": 1.25
    },
    "reranker": {
      "distractor_floor_ratio": 0.28,
      "min_retained": 3,
      "prior_weight": 0.45,
      "subject_exact_bonus": 0.45,
      "lexical_weight": 0.25,
      "proximity_bonus": 0.14,
      "sub_q_weight": 0.22
    }
  }
}
```
