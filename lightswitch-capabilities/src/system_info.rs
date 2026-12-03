use crate::bpf::features_skel::FeaturesSkelBuilder;
use crate::bpf::noprealloc_test_skel::NopreallocTestSkelBuilder;
use std::fs::read_to_string;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;
use std::thread;
use std::time::Duration;
use thiserror::Error;
use tracing::{error, warn};

use anyhow::Result;
use libbpf_rs::MapType;
use libbpf_rs::libbpf_sys;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, MapHandle};
use libc::close;
use nix::sys::utsname;
use perf_event_open_sys as sys;
use perf_event_open_sys::bindings::perf_event_attr;

const PROCFS_PATH: &str = "/proc";
const TRACEFS_PATH: &str = "/sys/kernel/debug/tracing";

#[derive(Debug, Default)]
pub struct BpfFeatures {
    pub can_load_trivial_bpf_program: bool,
    pub has_ring_buf: bool,
    pub has_tail_call: bool,
    pub has_map_of_maps: bool,
    pub has_batch_map_operations: bool,
    pub has_mmapable_bpf_array: bool,
    pub has_task_pt_regs_helper: bool,
    pub has_get_current_task_btf: bool,
    pub has_variable_inner_map: bool,
    pub has_non_prealloc_hash_maps_in_tracing: bool,

    pub has_loop: bool,
    pub has_iter_num_new: bool,
    pub has_iter_num_next: bool,
    pub has_iter_num_destroy: bool,

    pub userspace_pid_ns_level: u32,
}

#[derive(Debug)]
pub struct SystemInfo {
    pub os_release: String,
    pub procfs_mount_detected: bool,
    pub tracefs_mount_detected: bool,
    pub tracepoints_support_detected: bool,
    pub software_perfevents_support_detected: bool,
    pub available_bpf_features: BpfFeatures,
}

#[derive(Debug, Error)]
pub enum SystemInfoError {
    #[error("File could not be opened {0}")]
    ErrorOpeningFile(String),

    #[error("Failed to detect tracefs mount")]
    ErrorTracefsNotMounted,

    #[error("Id for trace event {0} could not be read, err={1}")]
    ErrorReadingTraceEventId(String, String),

    #[error("BPF feature detection failed, err={0}")]
    ErrorDetectingBpfFeatures(String),

    #[error("BSS section is none")]
    ErrorBssIsNone,
}

struct DroppableFiledescriptor {
    fd: i32,
}

impl Drop for DroppableFiledescriptor {
    fn drop(&mut self) {
        if { unsafe { close(self.fd) } } != 0 {
            warn!("Failed to close file descriptor={}", self.fd);
        }
    }
}

fn tracefs_mount_detected() -> bool {
    Path::new(TRACEFS_PATH).exists()
}

fn get_trace_sched_event_id(trace_event: &str) -> Result<u32> {
    if !tracefs_mount_detected() {
        return Err(SystemInfoError::ErrorTracefsNotMounted.into());
    }

    let event_id_path = format!("{TRACEFS_PATH}/events/sched/{trace_event}/id");
    let path = Path::new(&event_id_path);
    if !path.exists() {
        return Err(SystemInfoError::ErrorOpeningFile(event_id_path).into());
    }

    read_to_string(path)
        .map_err(|err| {
            SystemInfoError::ErrorReadingTraceEventId(trace_event.to_string(), err.to_string())
        })?
        .trim()
        .parse::<u32>()
        .map_err(|err| {
            SystemInfoError::ErrorReadingTraceEventId(trace_event.to_string(), err.to_string())
                .into()
        })
}

fn software_perfevents_detected() -> bool {
    let mut attrs: perf_event_attr = perf_event_open_sys::bindings::perf_event_attr {
        size: std::mem::size_of::<sys::bindings::perf_event_attr>() as u32,
        type_: sys::bindings::PERF_TYPE_SOFTWARE,
        config: sys::bindings::PERF_COUNT_SW_CPU_CLOCK as u64,
        ..Default::default()
    };
    attrs.__bindgen_anon_1.sample_freq = 0;
    attrs.set_disabled(1);
    attrs.set_freq(1);

    let fd = DroppableFiledescriptor {
        fd: unsafe {
            sys::perf_event_open(
                &mut attrs, -1, /* pid */
                /* cpu */ 0, -1, /* group_fd */
                0,  /* flags */
            )
        },
    };

    if fd.fd < 0 {
        error!(
            "setup_perf_event failed with error {}",
            std::io::Error::last_os_error()
        );
        return false;
    }
    true
}

fn tracepoints_detected() -> bool {
    let mut attrs = sys::bindings::perf_event_attr {
        size: std::mem::size_of::<sys::bindings::perf_event_attr>() as u32,
        type_: sys::bindings::PERF_TYPE_TRACEPOINT,
        ..sys::bindings::perf_event_attr::default()
    };

    match get_trace_sched_event_id("sched_process_exec") {
        Ok(event_id) => attrs.config = event_id as u64,
        Err(err) => {
            error!("{}", err);
            return false;
        }
    }

    let fd = DroppableFiledescriptor {
        fd: unsafe {
            sys::perf_event_open(
                &mut attrs, -1, /* pid */
                0,  /* cpu */
                -1, /* group_fd */
                0,  /* flags */
            )
        },
    };

    fd.fd >= 0
}

/// Attempts to create a mmapable BPF array.
fn has_mmapable_bpf_array() -> bool {
    let opts = libbpf_sys::bpf_map_create_opts {
        sz: size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
        map_flags: libbpf_sys::BPF_F_MMAPABLE,
        ..Default::default()
    };
    let map = MapHandle::create(
        MapType::Array,
        Some("unwind_info_test_map".to_string()),
        4,
        8,
        10_000,
        &opts,
    );

    map.is_ok()
}

/// Attempts to create an inner map of variable size.
fn has_variable_inner_map() -> bool {
    let mut inner_maps = Vec::new();
    let inner_opts = libbpf_sys::bpf_map_create_opts {
        sz: size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
        // We use inner mmapable arrays, so using the same flags here.
        map_flags: libbpf_sys::BPF_F_INNER_MAP | libbpf_sys::BPF_F_MMAPABLE,
        ..Default::default()
    };
    for max_entries in [10, 100, 10_000] {
        let ret = MapHandle::create(
            MapType::Array,
            Some(format!("inner_{max_entries}")),
            4,
            8,
            max_entries,
            &inner_opts,
        );

        match ret {
            Ok(map) => inner_maps.push(map),
            Err(e) => {
                error!("failed to create inner map with `{:?}`", e);
                return false;
            }
        }
    }

    let outer_opts = libbpf_sys::bpf_map_create_opts {
        sz: size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
        // The outer map requires an inner map to initialise its metadata.
        inner_map_fd: inner_maps
            .first()
            .expect("should not happen")
            .as_fd()
            .as_raw_fd() as u32,
        ..Default::default()
    };
    let outer = MapHandle::create(
        MapType::HashOfMaps,
        Some("outer".to_string()),
        8,
        4,
        10_000,
        &outer_opts,
    )
    .expect("create outer map");

    for (i, inner_map) in inner_maps.iter().enumerate() {
        let key = i.to_ne_bytes();
        let value = inner_map.as_fd().as_raw_fd().to_ne_bytes();
        if outer.update(&key, &value, MapFlags::ANY).is_err() {
            return false;
        }
    }

    true
}

fn has_non_prealloc_hash_maps_in_tracing(libbpf_debug: bool) -> bool {
    let mut skel_builder = NopreallocTestSkelBuilder::default();
    let mut obj = MaybeUninit::uninit();
    skel_builder.obj_builder.debug(libbpf_debug);
    let open_skel = match skel_builder.open(&mut obj) {
        Ok(s) => s,
        Err(_) => return false,
    };

    let loaded = open_skel.load();
    loaded.is_ok()
}

fn check_bpf_features(btf_custom_path: Option<String>, libbpf_debug: bool) -> Result<BpfFeatures> {
    let mut skel_builder = FeaturesSkelBuilder::default();
    let mut a = MaybeUninit::uninit();

    if let Some(btf_custom_path) = btf_custom_path {
        let _ = skel_builder.obj_builder.btf_custom_path(btf_custom_path);
    }
    skel_builder.obj_builder.debug(libbpf_debug);

    let mut open_skel = skel_builder
        .open(&mut a)
        .map_err(|e| SystemInfoError::ErrorDetectingBpfFeatures(e.to_string()))?;

    // Add the pid we get in userspace from the perspective of the pid namespace
    // that this code runs in.
    open_skel
        .maps
        .rodata_data
        .as_deref_mut()
        .expect("could not map .rodata")
        .userspace_pid = std::process::id() as i32;

    let mut bpf_features = open_skel
        .load()
        .map_err(|e| SystemInfoError::ErrorDetectingBpfFeatures(e.to_string()))?;
    bpf_features
        .attach()
        .map_err(|e| SystemInfoError::ErrorDetectingBpfFeatures(e.to_string()))?;

    thread::sleep(Duration::from_millis(1));

    let bpf_features_bss = bpf_features
        .maps
        .bss_data
        .ok_or(SystemInfoError::ErrorBssIsNone)?;

    if !bpf_features_bss.feature_check_done {
        warn!("Failed to detect available bpf features");
        return Ok(BpfFeatures {
            can_load_trivial_bpf_program: true,
            ..BpfFeatures::default()
        });
    }

    let features = BpfFeatures {
        can_load_trivial_bpf_program: true,
        has_tail_call: bpf_features_bss.has_tail_call,
        has_ring_buf: bpf_features_bss.has_ringbuf,
        has_map_of_maps: bpf_features_bss.has_map_of_maps,
        has_batch_map_operations: bpf_features_bss.has_batch_map_operations,
        has_mmapable_bpf_array: has_mmapable_bpf_array(),
        has_task_pt_regs_helper: bpf_features_bss.has_task_pt_regs_helper,
        has_get_current_task_btf: bpf_features_bss.has_get_current_task_btf,
        has_variable_inner_map: has_variable_inner_map(),
        has_non_prealloc_hash_maps_in_tracing: has_non_prealloc_hash_maps_in_tracing(libbpf_debug),
        userspace_pid_ns_level: bpf_features_bss.userspace_pid_ns_level,
        has_loop: bpf_features_bss.has_loop,
        has_iter_num_new: bpf_features_bss.has_iter_num_new,
        has_iter_num_next: bpf_features_bss.has_iter_num_next,
        has_iter_num_destroy: bpf_features_bss.has_iter_num_destroy,
    };

    Ok(features)
}

impl SystemInfo {
    pub fn new(btf_custom_path: Option<String>, libbpf_debug: bool) -> Result<SystemInfo> {
        let available_bpf_features = match check_bpf_features(btf_custom_path, libbpf_debug) {
            Ok(features) => features,
            Err(err) => {
                warn!("Failed to detect available BPF features {}", err);
                BpfFeatures::default()
            }
        };
        Ok(SystemInfo {
            os_release: utsname::uname()?.release().to_string_lossy().to_string(),
            procfs_mount_detected: Path::new(PROCFS_PATH).exists(),
            tracefs_mount_detected: tracefs_mount_detected(),
            tracepoints_support_detected: tracepoints_detected(),
            software_perfevents_support_detected: software_perfevents_detected(),
            available_bpf_features,
        })
    }

    pub fn has_minimal_requirements(&self) -> bool {
        let bpf_features = &self.available_bpf_features;
        self.tracefs_mount_detected
            && self.procfs_mount_detected
            && self.software_perfevents_support_detected
            && self.tracepoints_support_detected
            && bpf_features.can_load_trivial_bpf_program
            && bpf_features.has_tail_call
            && bpf_features.has_map_of_maps
            && bpf_features.has_mmapable_bpf_array
            && bpf_features.has_variable_inner_map
    }
}

// TODO: How can we make this an integration/system test?
// since it depends on the runtime environment.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_system_info() {
        let bpf_test_debug = std::env::var("TEST_LIBBPF_DEBUG").is_ok();
        let result = SystemInfo::new(None, bpf_test_debug);

        assert!(result.is_ok());

        let system_info = result.unwrap();
        assert!(system_info.procfs_mount_detected);
        assert!(system_info.tracefs_mount_detected);
        assert!(system_info.tracepoints_support_detected);
        assert!(system_info.software_perfevents_support_detected);

        let bpf_features = system_info.available_bpf_features;
        assert!(bpf_features.can_load_trivial_bpf_program);
        assert!(bpf_features.has_ring_buf);
        assert!(bpf_features.has_tail_call);
        assert!(bpf_features.has_map_of_maps);
        assert!(bpf_features.has_batch_map_operations);
    }
}
