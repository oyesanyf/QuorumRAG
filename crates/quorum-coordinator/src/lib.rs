pub mod acl;
pub mod adaptive_rag;
pub mod agentic;
pub mod answer_orchestrator;
pub mod artemis_airgap;
pub mod autoresearch;
pub mod bounty_runner;
pub mod cache;
pub mod config;
pub mod coordinator;
pub mod crypto;
pub mod dlp_mesh;
pub mod error;
pub mod forensic_normalizer;
pub mod fusion;
pub mod hardware;
pub mod langextract;
pub mod marketplace_engine;
pub mod memo_protocol;
pub mod mesh;
pub mod model_router;
pub mod nimble_client;
pub mod offline_engine;
pub mod rag_eval;
pub mod relevance_attestor;
pub mod reranker;
pub mod response_formatter_watchdog;
pub mod rlm_orchestrator;
pub mod scatter_gather;
pub mod structured_output;
pub mod telemetry;
pub mod tpm;
pub mod typed_extractor;
pub mod types;
pub mod dfir_consensus;
pub mod vision;
pub mod volatile;

pub use acl::{AccessTierPolicy, AttestationTier, PeerAclManager, PeerAttestationRecord};
pub use tpm::{
    compute_pcr_composite_digest, default_pcr_selection, extend_simulated_pcr_16,
    inspect_tpm_hardware, reset_simulated_pcr_16, simulated_pcr, TpmEkCertificate,
    TpmHardwareInspection, TpmOemVendor, PCR_APPLICATION_AUDIT, PCR_PLATFORM_FIRMWARE,
    PCR_SECURE_BOOT,
};
pub use agentic::{
    AgenticStateGraphRunner, ContinuationFacetExtractor, RewriteContinuationNode,
};
pub use cache::{
    derive_embedding_cache_key, derive_query_cache_key, normalize_text_for_caching,
    CachedQueryEntry, CacheManager, EmbeddingCache, QueryCache,
};
pub use config::CoordinatorConfig;
pub use coordinator::QueryCoordinator;
pub use crypto::{
    canonical_query_bytes, oracle_sign_query, oracle_verify_query, sign_query, sign_request,
    verify_query, verify_request,
};
pub use error::CoordinatorError;
pub use fusion::RrfCombiner;
pub use hardware::HardwareTelemetry;
pub use mesh::{
    LocalOnlyDispatcher, MeshQueryAdmissionController, MeshQueryDispatcher, MockMeshDispatcher, MockRemotePeer,
    global_peer_health_registry, OsoosiMeshInboundHandler, PeerHealthRegistry, PeerHealthStats, SwarmMeshDispatcher, P2P_WATCHER_CANARY_QUERY,
};
pub use answer_orchestrator::query_framing;
pub use model_router::{AutoFusionRouter, ModelProvisionPlan};
pub use nimble_client::*;
pub use offline_engine::DeterministicOfflineSynthesisEngine;
pub use relevance_attestor::{DocumentRelevanceAttestor, NimbleRelevanceAttestation};
pub use rlm_orchestrator::{
    execute_rlm_subqueries_unordered, execute_rlm_tools_concurrent, RlmDepthAwareSemaphore,
    RlmOrchestrator, RlmParentSliceCache, RlmToolInvocation, RlmToolOutput, RlmWorkspaceState,
};
pub use scatter_gather::{FederatedQueryCoordinator, ScatterGatherEngine, StorageSearcher};
pub use telemetry::AgenticTelemetryEvent;
pub use types::{
    AgenticGraphState, AgenticStateName, ChatTurnMessage, QueryIntentType, RelevanceGrade,
    SynthesisModelFamily,
};
pub use volatile::{scrub_volatile, wrap_candidates, VolatileRemoteChunk};
pub use langextract::{
    extract_query_metadata_filters, filter_grounded, ground_extraction, ConsensusExtractionResult,
    ExampleData, Extraction, LlmFusionArmReport, LlmFusionConsensus,
};
pub use dlp_mesh::{
    global_mesh_dlp_controller, ArchivedChatEntry, ChatGptUiSettings, DetectedPhiSpan,
    DlpAuditEvent, DlpEnforcementMode, DlpInspectionResult, DlpTelemetryStats, MeshDlpPolicy,
    OsoosiMeshDlpController, OsoosiMeshSettings, PersistedDaemonSettings, SharedFolderEntry,
    UiPreferencesConfig,
};

pub use marketplace_engine::{
    canonicalize_ip, cidr_contains_ip, contains_trade_secret_or_proprietary_code,
    decrypt_batch_bytes, encrypt_batch_bytes, global_vaultgemma_engine,
    is_blocked_foreign_adversary_ip, is_high_risk_datacenter_or_proxy_asn,
    verify_us_sovereign_buyer_against_domestic_evasion, DeidPolicyError, DeidVerificationResult,
    MarketplaceSanitizer, RawTrajectoryCandidate, VaultGemmaDeidPolicy,
    VaultGemmaDeidPolicyEngine, VaultGemmaPolicyEngine, BLOCKED_ADVERSARY_JURISDICTIONS,
    FOREIGN_ADVERSARY_IPV4_CIDRS, HIGH_RISK_DATACENTER_PROXY_ASNS,
};

pub use bounty_runner::{BountyMatchResult, BountyRunner};
pub use artemis_airgap::{
    contains_artemis_query, default_allowed_categories, has_cloud_drive_metadata,
    is_airgap_restricted_chunk, is_airgap_restricted_chunk_dto, is_artemis_dfir_chunk,
    is_artemis_uri, is_forensic_query_text, is_forensics_enabled, percent_decode_ascii_lossy,
    prohibited_categories, resolve_local_retrieval_policy, ArtemisDfirSettings,
    LocalRetrievalPolicy,
};
pub use quorum_types::{
    CloudDriveConfigEntry, CloudDriveMountStatus, CloudDriveProvider, CloudDrivesSettings,
    CloudPlaceholderMode, CloudPlaceholderPolicy, DlpContentGate,
};
pub use forensic_normalizer::{
    is_internal_private_ip, ArtifactCategoryGate, ForensicStructuralNormalizer, NormalizerPreview,
};
pub use offline_engine::ForensicQueryIntent;
pub use response_formatter_watchdog::{ResponseFormatterWatchdog, WatchdogAuditReport};
pub use adaptive_rag::{
    build_adaptive_hyde_passage, decompose_compound_query, extract_clean_primary_subject,
    generate_query_variants, plan_adaptive_query, AdaptiveQueryPlan, RetrievalDepth,
};
pub use typed_extractor::{
    compile_json_schema_to_gbnf, generate_inlined_draft07_schema, is_loopback_endpoint,
    LlmJudgeEvaluation, SelfRagCritique, TypedStructuredExtractor,
};
pub use reranker::{
    CrossSignalReranker, NeuralRerankBackend, NeuralReranker, RerankedCandidate, RerankerConfig,
    RerankerWeights,
};
pub use rag_eval::{score_markdown_hygiene, MemoEvalMetrics, RagEvalHarness, RagEvalReport};
pub use memo_protocol::{
    annotate_chunks_self_containment, apply_live_stage2_pin_decision, build_stage1_clue_probes,
    format_memo_synthesis_context, prune_distractor_chunks_for_stage3,
    should_engage_memo_protocol, verify_and_annotate_chunk_self_containment, AtomicClueProbe,
    CandidateEntityState, MemoProtocolConfig, MemoStage,
    Stage1ClueProbeOutput, Stage2EntityPinDecision, Stage2TurnDirective,
    UncertainAnswerStreakTracker,
};
pub use autoresearch::{
    evaluate_params_isolated, AutoresearchBenchmarkCorpus, AutoresearchBudget,
    AutoresearchRatchet, AutoresearchRunSummary, BenchmarkDocument, BenchmarkQueryCase,
    ChunkerRatchetParams, HybridRrfRatchetParams, IterationHistoryRecord, IterationMetrics,
    IterationStatus, QueryEvalBreakdown, RerankerRatchetParams, RetrievalRatchetParams,
    SplitMix64,
};
pub use dfir_consensus::{
    DfirConsensusVerdict, DfirTelemetryInput, DfirVoterReport, MultiVoterConsensusEngine,
};
