use clap::Parser;
use clap::Subcommand;
use std::path::PathBuf;
use std::time::Duration;

use crate::profiler::ProfilerConfig;

use crate::cli::validators::parse_duration;
use crate::cli::validators::sample_freq_in_range;
use crate::cli::validators::value_is_power_of_two;

#[derive(clap::ValueEnum, Debug, Clone, Default)]
pub enum LoggingLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

#[derive(clap::ValueEnum, Debug, Clone, Default)]
pub enum ProfileFormat {
    None,
    #[default]
    FlameGraph,
    Firefox,
    Perfetto,
    Pprof,
}

#[derive(clap::ValueEnum, Debug, Clone, Copy)]
pub enum ServerProfileFormat {
    Firefox,
    Perfetto,
}

#[derive(clap::ValueEnum, Debug, Clone, Default, PartialEq)]
pub enum FlamegraphAggregation {
    #[default]
    Function,
    All,
}

#[derive(PartialEq, clap::ValueEnum, Debug, Clone, Default)]
pub enum ProfileSender {
    /// Discard the profile. Used for kernel tests.
    None,
    #[default]
    LocalDisk,
    Remote,
    Pyroscope,
}

#[derive(PartialEq, clap::ValueEnum, Debug, Clone, Default)]
pub enum Symbolizer {
    #[default]
    Local,
    None,
}

#[derive(PartialEq, clap::ValueEnum, Debug, Clone, Default)]
pub enum DebugInfoBackend {
    #[default]
    None,
    Copy,
    Remote,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    ObjectInfo {
        path: String,
    },
    ShowUnwind {
        path: String,
    },
    SystemInfo,
    Server {
        /// Completed profile to serve. Detects the default Firefox or Perfetto
        /// output when omitted.
        #[arg(long)]
        profile: Option<PathBuf>,
        /// Profile format. Inferred from .json or .pftrace when omitted.
        #[arg(long, value_enum)]
        format: Option<ServerProfileFormat>,
        #[arg(long)]
        no_open: bool,
    },
}

#[derive(Parser, Debug)]
#[command(version)]
pub struct CliArgs {
    /// Specific PIDs to profile
    #[arg(long)]
    pub pids: Vec<i32>,
    /// How long this agent will run in seconds
    #[arg(short='D', long, default_value = ProfilerConfig::default().duration.as_secs().to_string(),
        value_parser = parse_duration)]
    pub duration: Duration,
    /// Enable libbpf logs. This includes the BPF verifier output
    #[arg(long)]
    pub libbpf_debug: bool,
    /// Enable BPF programs logging
    #[arg(long)]
    pub bpf_logging: bool,
    /// Alternative BTF file.
    #[arg(long)]
    pub btf_custom_path: Option<String>,
    /// Set lightswitch's logging level
    #[arg(long, default_value_t, value_enum)]
    pub logging: LoggingLevel,
    // Verification for this option guarantees the only possible selections
    // are prime numbers up to and including 1001
    /// Per-CPU Sampling Frequency in Hz
    #[arg(long, default_value_t = ProfilerConfig::default().sample_freq, value_name = "SAMPLE_FREQ_IN_HZ",
      value_parser = sample_freq_in_range,
    )]
    pub sample_freq: u64,
    /// Output file for Flame Graph in SVG format
    #[arg(long, default_value_t, value_enum)]
    pub profile_format: ProfileFormat,
    /// What information to show in the flamegraph. Won't do anything for other
    /// profile formats.
    #[arg(long, default_value_t, value_enum)]
    pub flamegraph_aggregation: FlamegraphAggregation,
    /// Path for the generated profile.
    #[arg(long)]
    pub profile_path: Option<PathBuf>,
    /// Name for the generated profile.
    #[arg(long)]
    pub profile_name: Option<PathBuf>,
    /// Where to write the profile.
    #[arg(long, default_value_t, value_enum)]
    pub sender: ProfileSender,
    #[arg(long)]
    pub server_url: Option<String>,
    #[arg(long)]
    pub token: Option<String>,
    /// Application name for Pyroscope
    #[arg(long, default_value = "lightswitch")]
    pub pyroscope_app_name: String,
    /// Tenant ID for multi-tenant Pyroscope (sets `X-Scope-OrgID` header)
    #[arg(long)]
    pub pyroscope_tenant_id: Option<String>,
    // Buffer Sizes with defaults
    #[arg(long, default_value_t = ProfilerConfig::default().perf_buffer_bytes, value_name = "PERF_BUFFER_BYTES",
          help="Size of each profiler perf buffer, in bytes (must be a power of 2)",
          value_parser = value_is_power_of_two)]
    pub perf_buffer_bytes: usize,
    // Print out info on eBPF map sizes
    #[arg(long, help = "Print eBPF map sizes after creation")]
    pub mapsize_info: bool,
    #[arg(
        long,
        default_value_t = ProfilerConfig::default().mapsize_rate_limits,
        help = "max number of rate limit entries"
    )]
    pub mapsize_rate_limits: u32,
    // Exclude myself from profiling
    #[arg(long, help = "Do not profile the profiler (myself)")]
    pub exclude_self: bool,
    #[arg(long, default_value_t, value_enum)]
    pub symbolizer: Symbolizer,
    #[arg(long, default_value_t, value_enum)]
    pub debug_info_backend: DebugInfoBackend,
    #[arg(
        long,
        default_value_t = ProfilerConfig::default().max_native_unwind_info_size_mb,
        help = "approximate max size in megabytes used for the BPF maps that hold unwind information"
    )]
    pub max_native_unwind_info_size_mb: i32,
    #[arg(long, help = "enable parking_lot's deadlock detector")]
    #[cfg(feature = "deadlock-detector")]
    pub enable_deadlock_detector: bool,
    #[arg(long, default_value = ProfilerConfig::default().cache_dir_base.into_os_string())]
    pub cache_dir_base: PathBuf,
    #[arg(
        long,
        help = "Override the default path to the killswitch file (/tmp/lightswitch/killswitch) which prevents the profiler from starting"
    )]
    pub killswitch_path_override: Option<String>,
    #[arg(
        long,
        help = "Force the profiler to start even if the system killswitch is enabled"
    )]
    pub unsafe_start: bool,
    #[arg(long, help = "force perf buffers even if ring buffers can be used")]
    pub force_perf_buffer: bool,
    #[arg(
        long,
        default_value_t = ProfilerConfig::default().no_prealloc_bpf_hash_maps,
        help = "Do not preallocate BPF hash maps"
    )]
    pub no_prealloc_bpf_hash_maps: bool,
    #[arg(
        long,
        default_value_t = ProfilerConfig::default().preload_thread_metadata,
        help = "Read metadata for all threads when a new process is detected. This might be slow in older kernels."
    )]
    pub preload_thread_metadata: bool,
    #[arg(long, help = "Launch live flamegraph TUI")]
    #[cfg(feature = "live-tui")]
    pub live: bool,
    #[arg(
        long,
        help = "Enable Kubernetes pod-level profiling",
        requires = "node_name"
    )]
    #[cfg(feature = "kubernetes")]
    pub kubernetes: bool,
    #[arg(
        long,
        help = "Node name for Kubernetes metadata (required with --kubernetes)"
    )]
    #[cfg(feature = "kubernetes")]
    pub node_name: Option<String>,
    #[command(subcommand)]
    pub command: Option<Commands>,
}
