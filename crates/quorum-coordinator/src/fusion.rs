use quorum_types::{CandidateChunkDto, DocumentChunk, ScoredChunk};
use std::collections::{HashMap, HashSet};

pub struct RrfCombiner;

impl RrfCombiner {
    /// Computes theoretical RRF score across 1-based ranks: sum 1 / (k + r).
    pub fn compute_rrf_score(ranks: &[usize], k: f32) -> f32 {
        ranks.iter().map(|&r| 1.0 / (k + r as f32)).sum()
    }

    /// Combines dense vector hits and sparse lexical BM25 hits via Reciprocal Rank Fusion ($k=60.0$)
    /// with deterministic tie-breaking on `(score DESC, chunk_id ASC, blake3_hash ASC)`.
    pub fn fuse_dense_and_sparse(
        dense_hits: Vec<ScoredChunk>,
        sparse_hits: Vec<ScoredChunk>,
        k: f32,
        dense_weight: f32,
        sparse_weight: f32,
        top_k: usize,
    ) -> Vec<ScoredChunk> {
        let mut rrf_map: HashMap<String, (f32, DocumentChunk)> = HashMap::new();

        let mut current_rank = 1;
        for (i, scored) in dense_hits.iter().enumerate() {
            if i > 0 && (scored.score - dense_hits[i - 1].score).abs() > 1e-6 {
                current_rank = i + 1;
            }
            let rrf = dense_weight / (k + current_rank as f32);
            let entry = rrf_map
                .entry(scored.chunk.chunk_id.clone())
                .or_insert_with(|| (0.0, scored.chunk.clone()));
            entry.0 += rrf;
        }

        let mut current_rank = 1;
        for (i, scored) in sparse_hits.iter().enumerate() {
            if i > 0 && (scored.score - sparse_hits[i - 1].score).abs() > 1e-6 {
                current_rank = i + 1;
            }
            let rrf = sparse_weight / (k + current_rank as f32);
            let entry = rrf_map
                .entry(scored.chunk.chunk_id.clone())
                .or_insert_with(|| (0.0, scored.chunk.clone()));
            entry.0 += rrf;
        }

        let mut combined: Vec<ScoredChunk> = rrf_map
            .into_iter()
            .map(|(_id, (score, chunk))| ScoredChunk::new(chunk, score, "local", false))
            .collect();

        combined.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.chunk.chunk_id.cmp(&b.chunk.chunk_id))
                .then_with(|| a.chunk.blake3_hash.cmp(&b.chunk.blake3_hash))
        });

        combined.truncate(top_k);
        combined
    }

    /// Combines local rankings and remote peer candidate lists using Reciprocal Rank Fusion ($k=60.0$)
    /// with BLAKE3 deduplication, 1.25x multi-peer consensus boost, and deterministic tie-breaking on `(chunk_id, blake3_hash)`.
    pub fn fuse_rankings(
        local_results: Vec<ScoredChunk>,
        remote_peer_lists: Vec<Vec<CandidateChunkDto>>,
        k: f32,
        top_k: usize,
    ) -> Vec<ScoredChunk> {
        let paired = remote_peer_lists
            .into_iter()
            .enumerate()
            .map(|(i, list)| (format!("remote_peer_{}", i + 1), list))
            .collect();
        Self::fuse_rankings_with_peers(local_results, paired, k, top_k)
    }

    /// Combines local rankings and remote peer candidate lists paired with real `responder_peer_id`,
    /// preserving the actual peer identity in `ScoredChunk.source_peer`.
    pub fn fuse_rankings_with_peers(
        local_results: Vec<ScoredChunk>,
        remote_peer_lists: Vec<(String, Vec<CandidateChunkDto>)>,
        k: f32,
        top_k: usize,
    ) -> Vec<ScoredChunk> {
        Self::fuse_rankings_with_peers_boost(local_results, remote_peer_lists, k, 1.25, top_k)
    }

    /// Combines local rankings and remote peer candidate lists with a configurable
    /// multi-peer consensus boost multiplier applied to chunks corroborated across >= 2 peers.
    pub fn fuse_rankings_with_peers_boost(
        local_results: Vec<ScoredChunk>,
        mut remote_peer_lists: Vec<(String, Vec<CandidateChunkDto>)>,
        k: f32,
        consensus_boost: f32,
        top_k: usize,
    ) -> Vec<ScoredChunk> {
        // Sort remote peer lists deterministically by peer_id ASC before iteration
        remote_peer_lists.sort_by(|a, b| a.0.cmp(&b.0));

        // Map from cryptographic blake3_hash to (base_rrf_score, ScoredChunk, HashSet of distinct peer IDs)
        // Local is peer 0; remote peers are indexed 1..=N
        let mut rrf_map: HashMap<String, (f32, ScoredChunk, HashSet<usize>)> = HashMap::new();

        const LOCAL_PEER_ID: usize = 0;

        // 1. Local chunk rankings with intra-local deduplication
        let mut seen_local_hashes: HashSet<String> = HashSet::new();
        for (rank_0, scored) in local_results.into_iter().enumerate() {
            let hash = if scored.chunk.blake3_hash.is_empty() {
                DocumentChunk::compute_blake3_hash(&scored.chunk.text_content)
            } else {
                scored.chunk.blake3_hash.clone()
            };

            if !seen_local_hashes.insert(hash.clone()) {
                continue;
            }

            let score = 1.0 / (k + (rank_0 + 1) as f32);
            let entry = rrf_map
                .entry(hash)
                .or_insert_with(|| (0.0, scored, HashSet::new()));
            entry.0 += score;
            entry.2.insert(LOCAL_PEER_ID);
        }

        // 2. Remote peer chunk rankings with intra-peer anti-stuffing protection
        for (remote_idx, (peer_id, list)) in remote_peer_lists.into_iter().enumerate() {
            let remote_peer_numeric_id = remote_idx + 1;
            let mut seen_peer_hashes: HashSet<String> = HashSet::new();

            for (rank_0, candidate) in list.into_iter().enumerate() {
                let content_hash = DocumentChunk::compute_blake3_hash(&candidate.content);

                // Byzantine consensus hardening: a remote peer contributes at most ONCE per unique chunk content
                if !seen_peer_hashes.insert(content_hash.clone()) {
                    continue;
                }

                let score = 1.0 / (k + (rank_0 + 1) as f32);
                let CandidateChunkDto {
                    chunk_id,
                    file_path,
                    line_start,
                    line_end,
                    content,
                    score: cand_score,
                    access_tier,
                    expanded_window,
                    ..
                } = candidate;
                let non_empty_window = expanded_window.filter(|w| !w.trim().is_empty());
                let entry = rrf_map.entry(content_hash.clone()).or_insert_with(|| {
                    let derived_doc_id = chunk_id
                        .rsplit_once(':')
                        .map(|(d, _)| d.to_string())
                        .unwrap_or_else(|| format!("remote:{}", file_path));
                    let doc_chunk = DocumentChunk {
                        chunk_id,
                        document_id: derived_doc_id,
                        file_path,
                        line_start,
                        line_end,
                        blake3_hash: content_hash,
                        access_tier,
                        vector: vec![0.0; 768],
                        text_content: non_empty_window.clone().unwrap_or(content),
                        metadata_json: "{}".to_string(),
                    };
                    let scored = ScoredChunk::new(doc_chunk, cand_score, peer_id.clone(), true);
                    (0.0, scored, HashSet::new())
                });
                if entry.1.is_remote {
                    if let Some(win) = non_empty_window {
                        if win.len() > entry.1.chunk.text_content.len() {
                            entry.1.chunk.text_content = win;
                        }
                    }
                }
                entry.0 += score;
                entry.2.insert(remote_peer_numeric_id);
            }
        }

        // 3. Finalize scores with multi-peer consensus boost for chunks seen across >= 2 peers
        let boost = if consensus_boost.is_finite() && consensus_boost >= 1.0 {
            consensus_boost
        } else {
            1.25
        };
        let mut fused: Vec<ScoredChunk> = rrf_map
            .into_iter()
            .map(|(_hash, (base_score, mut chunk, peers))| {
                let final_score = if peers.len() >= 2 {
                    base_score * boost
                } else {
                    base_score
                };
                chunk.score = final_score;
                chunk
            })
            .collect();

        // 4. Deterministic tie-breaking & global score ranking
        fused.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.chunk.blake3_hash.cmp(&b.chunk.blake3_hash))
                .then_with(|| a.chunk.chunk_id.cmp(&b.chunk.chunk_id))
        });

        fused.truncate(top_k);
        fused
    }
}
