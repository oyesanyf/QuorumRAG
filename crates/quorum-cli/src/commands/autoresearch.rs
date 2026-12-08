use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use quorum_coordinator::{
    AutoresearchBudget, AutoresearchRatchet, AutoresearchRunSummary, RetrievalRatchetParams,
};

#[derive(Args, Debug, Clone)]
pub struct AutoresearchArgs {
    /// Maximum number of mutation iterations after baseline (iter 0)
    #[arg(long, default_value_t = 8)]
    pub iters: usize,

    /// Total wall-clock budget in seconds across all iterations
    #[arg(long, default_value_t = 120)]
    pub budget_secs: u64,

    /// Per-iteration evaluation timeout in seconds
    #[arg(long, default_value_t = 30)]
    pub per_iter_timeout_secs: u64,

    /// Directory where autoresearch_results.tsv, autoresearch_history.jsonl, and best params are written
    #[arg(long, default_value = "./logs/autoresearch")]
    pub out_dir: PathBuf,

    /// Enable optional local loopback Ollama proposer (400ms tag probe, falls back to SplitMix64)
    #[arg(long, default_value_t = false)]
    pub use_llm: bool,

    /// Loopback Ollama base URL when --use-llm is enabled
    #[arg(long, default_value = "http://127.0.0.1:11434")]
    pub ollama_url: String,

    /// Deterministic SplitMix64 PRNG seed
    #[arg(long, default_value_t = 42)]
    pub seed: u64,

    /// Optional initial RetrievalRatchetParams JSON file path
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Optional additional output path to atomically persist winning RetrievalRatchetParams JSON
    #[arg(long)]
    pub save_best: Option<PathBuf>,
}

pub async fn run_autoresearch(args: &AutoresearchArgs) -> Result<AutoresearchRunSummary> {
    let initial_params = match &args.config {
        Some(path) => RetrievalRatchetParams::load_from_file(path)
            .map_err(|e| anyhow::anyhow!("Invalid initial config '{}': {}", path.display(), e))?,
        None => RetrievalRatchetParams::default(),
    };

    let budget = AutoresearchBudget {
        max_iterations: args.iters,
        per_iter_timeout_secs: args.per_iter_timeout_secs,
        max_total_wall_secs: args.budget_secs,
        seed: args.seed,
        use_llm: args.use_llm,
        ollama_endpoint: args.ollama_url.clone(),
        out_dir: args.out_dir.clone(),
        best_params_out_path: args.save_best.clone(),
    };

    let summary = AutoresearchRatchet::run(initial_params, budget)
        .await
        .map_err(|e| anyhow::anyhow!("Autoresearch ratchet failed: {}", e))?;

    println!(
        "QuorumRAG Autoresearch complete: iters={}, baseline={:.6}, best={:.6} (kept={}, discarded={}, crashed={})",
        summary.total_iterations,
        summary.baseline_score,
        summary.best_score,
        summary.kept_count,
        summary.discarded_count,
        summary.crashed_count,
    );
    println!("TSV: {}", summary.tsv_path.display());
    println!("JSONL: {}", summary.jsonl_path.display());
    println!("Best params: {}", summary.best_params_path.display());

    Ok(summary)
}
