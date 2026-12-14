use clap::Parser;
use lightswitch::cli::{
    args::{CliArgs, Commands, LoggingLevel},
    main::{
        ensure_btf, ensure_root, panic_thread_hook, record, server, show_object_file_info,
        show_system_info, show_unwind_info, start_deadlock_detector,
    },
};
use lightswitch_metadata::metadata_provider::{
    GlobalMetadataProvider, ThreadSafeGlobalMetadataProvider,
};
use std::io::IsTerminal;
use std::{
    error::Error,
    sync::{Arc, Mutex},
};
use tracing::Level;
use tracing_subscriber::{FmtSubscriber, fmt::format::FmtSpan};

fn main() -> Result<(), Box<dyn Error>> {
    #[cfg(feature = "kubernetes")]
    {
        // kube-rs and reqwest both bring in rustls with different crypto
        // providers (ring and aws-lc-rs). When both are present, rustls cannot
        // auto-detect which to use. Explicitly install aws-lc-rs as the
        // process-wide default to match what reqwest was using before kube-rs
        // was added.
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .expect("failed to install rustls crypto provider");
    }
    panic_thread_hook();
    let args = CliArgs::parse();
    #[cfg(feature = "deadlock-detector")]
    if args.enable_deadlock_detector {
        start_deadlock_detector();
    }

    let level_filter = match args.logging {
        LoggingLevel::Trace => Level::TRACE,
        LoggingLevel::Debug => Level::DEBUG,
        LoggingLevel::Info => Level::INFO,
        LoggingLevel::Warn => Level::WARN,
        LoggingLevel::Error => Level::ERROR,
    };

    #[cfg(feature = "live-tui")]
    let live = args.live;
    #[cfg(not(feature = "live-tui"))]
    let live = false;

    if !live {
        let subscriber = FmtSubscriber::builder()
            .with_max_level(level_filter)
            .with_span_events(FmtSpan::ENTER | FmtSpan::CLOSE)
            .with_ansi(std::io::stdout().is_terminal())
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("setting default subscriber failed");
    }

    match args.command {
        // record profiles by default
        None => {
            ensure_root();
            ensure_btf(&args.btf_custom_path);
            let metadata_provider: ThreadSafeGlobalMetadataProvider =
                Arc::new(Mutex::new(GlobalMetadataProvider::default()));
            record(args, live, &metadata_provider.clone())?;
        }
        Some(Commands::ObjectInfo { path }) => {
            show_object_file_info(&path);
            return Ok(());
        }
        Some(Commands::ShowUnwind { path }) => {
            show_unwind_info(&path)?;
            return Ok(());
        }
        Some(Commands::SystemInfo) => {
            ensure_root();
            ensure_btf(&args.btf_custom_path);
            show_system_info(&args.btf_custom_path, args.libbpf_debug);
            return Ok(());
        }
        Some(Commands::Server {
            profile,
            format,
            no_open,
        }) => {
            server(profile, format, no_open)?;
        }
    }

    Ok(())
}
