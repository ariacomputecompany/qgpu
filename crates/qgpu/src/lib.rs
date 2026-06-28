use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

pub const QGPU_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GPU_EXECUTION_MODE_LOCAL_NVIDIA: &str = "local_nvidia";
pub const GPU_VENDOR_NVIDIA: &str = "nvidia";

const DEFAULT_DEV_ROOT: &str = "/dev";
const DEFAULT_PROC_ROOT: &str = "/proc";
const DEFAULT_LIBRARY_ROOTS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib64",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/wsl/lib",
];
const NVIDIA_SHARED_DEVICE_NAMES: &[&str] = &["nvidiactl", "nvidia-uvm", "nvidia-uvm-tools"];
const NVIDIA_LIBRARY_PREFIXES: &[&str] = &[
    "libcuda.so",
    "libnvidia-ml.so",
    "libnvidia-ptxjitcompiler.so",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelperGpuDevice {
    pub id: String,
    pub vendor: String,
    pub card_index: i64,
    pub device_path: String,
    pub model: Option<String>,
    pub driver_version: Option<String>,
    pub major: i64,
    pub minor: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectResult {
    pub helper_version: String,
    pub accelerator_vendor: Option<String>,
    pub execution_mode: Option<String>,
    pub runtime_compatible: bool,
    pub compatibility_message: Option<String>,
    pub devices: Vec<HelperGpuDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrepareRequest {
    pub container_id: String,
    pub requested_gpu_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeMount {
    pub host_path: String,
    pub container_path: String,
    pub readonly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrepareResult {
    pub helper_version: String,
    pub selected_gpu_ids: Vec<String>,
    pub mounts: Vec<RuntimeMount>,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestationRequest {
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestationResult {
    pub helper_version: String,
    pub helper_sha256: String,
    pub nonce: String,
    pub os: String,
    pub arch: String,
    pub detect: DetectResult,
}

#[derive(Debug, Clone)]
struct HelperPaths {
    dev_root: PathBuf,
    proc_root: PathBuf,
    library_roots: Vec<PathBuf>,
}

pub fn detect() -> DetectResult {
    let paths = helper_paths();
    let devices = discover_nvidia_devices(&paths);
    let (runtime_compatible, compatibility_message) =
        detect_runtime_compatibility(&paths, &devices);

    DetectResult {
        helper_version: QGPU_VERSION.to_string(),
        accelerator_vendor: if devices.is_empty() {
            None
        } else {
            Some(GPU_VENDOR_NVIDIA.to_string())
        },
        execution_mode: if devices.is_empty() {
            None
        } else {
            Some(GPU_EXECUTION_MODE_LOCAL_NVIDIA.to_string())
        },
        runtime_compatible,
        compatibility_message,
        devices,
    }
}

pub fn prepare(request: &PrepareRequest) -> Result<PrepareResult, String> {
    let paths = helper_paths();
    prepare_for_paths(&paths, request)
}

pub fn attest(request: &AttestationRequest) -> Result<AttestationResult, String> {
    let helper_path =
        std::env::current_exe().map_err(|e| format!("failed to resolve helper path: {}", e))?;
    let bytes = fs::read(&helper_path).map_err(|e| {
        format!(
            "failed to read helper binary {}: {}",
            helper_path.display(),
            e
        )
    })?;
    let helper_sha256 = hex::encode(Sha256::digest(bytes));

    Ok(AttestationResult {
        helper_version: QGPU_VERSION.to_string(),
        helper_sha256,
        nonce: request.nonce.clone(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        detect: detect(),
    })
}

fn helper_paths() -> HelperPaths {
    let dev_root = std::env::var_os("QGPU_DEV_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DEV_ROOT));
    let proc_root = std::env::var_os("QGPU_PROC_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PROC_ROOT));
    let library_roots = std::env::var("QGPU_LIBRARY_ROOTS")
        .ok()
        .map(|roots| {
            roots
                .split(':')
                .filter_map(|root| {
                    let trimmed = root.trim();
                    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
                })
                .collect::<Vec<_>>()
        })
        .filter(|roots| !roots.is_empty())
        .unwrap_or_else(|| DEFAULT_LIBRARY_ROOTS.iter().map(PathBuf::from).collect());

    HelperPaths {
        dev_root,
        proc_root,
        library_roots,
    }
}

fn detect_runtime_compatibility(
    paths: &HelperPaths,
    devices: &[HelperGpuDevice],
) -> (bool, Option<String>) {
    let required_paths = [
        (dev_path(paths, "nvidiactl"), "nvidia control device"),
        (dev_path(paths, "nvidia-uvm"), "nvidia uvm device"),
        (
            proc_path(paths, "driver/nvidia/version"),
            "nvidia driver version file",
        ),
    ];
    let mut failures = required_paths
        .into_iter()
        .filter(|(path, _)| !path.exists())
        .map(|(path, name)| format!("{} missing at {}", name, path.display()))
        .collect::<Vec<_>>();

    let libraries = discover_nvidia_libraries(paths);
    if libraries.is_empty() {
        failures.push("no trusted NVIDIA runtime libraries found on host".to_string());
    }
    if devices.is_empty() {
        failures.push("no discoverable NVIDIA GPU devices found".to_string());
    }

    if failures.is_empty() {
        (
            true,
            Some("local NVIDIA GPU execution is available".to_string()),
        )
    } else {
        (
            false,
            Some(format!(
                "local NVIDIA GPU execution is unavailable: {}",
                failures.join("; ")
            )),
        )
    }
}

fn prepare_for_paths(
    paths: &HelperPaths,
    request: &PrepareRequest,
) -> Result<PrepareResult, String> {
    if request.requested_gpu_ids.is_empty() {
        return Err("prepare requires at least one gpu_id".to_string());
    }

    let detected = detect();
    if !detected.runtime_compatible {
        return Err(detected
            .compatibility_message
            .unwrap_or_else(|| "local NVIDIA GPU execution is unavailable".to_string()));
    }

    let selected_devices = detected
        .devices
        .into_iter()
        .filter(|device| request.requested_gpu_ids.iter().any(|id| id == &device.id))
        .collect::<Vec<_>>();
    if selected_devices.len() != request.requested_gpu_ids.len() {
        return Err("one or more requested gpu_ids are unavailable on this node".to_string());
    }

    let mut mounts = selected_devices
        .iter()
        .map(|device| {
            Ok(RuntimeMount {
                host_path: device.device_path.clone(),
                container_path: normalize_device_mount_target(&device.device_path)?,
                readonly: false,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    for shared_path in shared_nvidia_device_paths(paths) {
        mounts.push(RuntimeMount {
            host_path: shared_path.clone(),
            container_path: normalize_device_mount_target(&shared_path)?,
            readonly: false,
        });
    }

    for lib_path in discover_nvidia_libraries(paths) {
        mounts.push(RuntimeMount {
            host_path: lib_path.clone(),
            container_path: lib_path,
            readonly: true,
        });
    }

    validate_runtime_contract(paths, &selected_devices, &mounts)?;

    let selected_gpu_ids = selected_devices
        .into_iter()
        .map(|device| device.id)
        .collect::<Vec<_>>();
    let visible = selected_gpu_ids
        .iter()
        .map(|gpu_id| gpu_id.trim_start_matches("nvidia"))
        .collect::<Vec<_>>()
        .join(",");

    let mut env = BTreeMap::new();
    env.insert(
        "NVIDIA_VISIBLE_DEVICES".to_string(),
        selected_gpu_ids.join(","),
    );
    env.insert("CUDA_VISIBLE_DEVICES".to_string(), visible);
    env.insert(
        "NVIDIA_DRIVER_CAPABILITIES".to_string(),
        "compute,utility".to_string(),
    );

    Ok(PrepareResult {
        helper_version: QGPU_VERSION.to_string(),
        selected_gpu_ids,
        mounts,
        env,
    })
}

fn validate_runtime_contract(
    paths: &HelperPaths,
    selected_devices: &[HelperGpuDevice],
    mounts: &[RuntimeMount],
) -> Result<(), String> {
    let expected_device_paths = selected_devices
        .iter()
        .map(|device| normalize_device_mount_target(&device.device_path))
        .collect::<Result<Vec<_>, _>>()?;
    let expected_device_path_set = expected_device_paths
        .iter()
        .cloned()
        .collect::<std::collections::HashSet<_>>();
    let allowed_shared_paths = shared_nvidia_device_paths(paths)
        .into_iter()
        .map(|path| normalize_device_mount_target(&path))
        .collect::<Result<std::collections::HashSet<_>, _>>()?;
    let trusted_libraries = discover_nvidia_libraries(paths)
        .into_iter()
        .collect::<std::collections::HashSet<_>>();

    let mut seen_container_paths = std::collections::HashSet::new();
    for mount in mounts {
        if !mount.container_path.starts_with('/') {
            return Err(format!(
                "runtime contract contains non-absolute mount target '{}'",
                mount.container_path
            ));
        }
        if !seen_container_paths.insert(mount.container_path.clone()) {
            return Err(format!(
                "runtime contract contains duplicate mount target '{}'",
                mount.container_path
            ));
        }

        let host_path = Path::new(&mount.host_path);
        if !host_path.exists() {
            return Err(format!(
                "runtime contract contains missing mount source '{}'",
                mount.host_path
            ));
        }

        if mount.container_path.starts_with("/dev/") {
            let normalized_target = normalize_device_mount_target(&mount.host_path)?;
            if !expected_device_path_set.contains(&normalized_target)
                && !allowed_shared_paths.contains(&normalized_target)
            {
                return Err(format!(
                    "runtime contract contains unexpected GPU device mount '{}'",
                    mount.host_path
                ));
            }
            let metadata = fs::metadata(host_path).map_err(|e| {
                format!(
                    "failed to stat GPU device mount source '{}': {}",
                    mount.host_path, e
                )
            })?;
            if !metadata.file_type().is_char_device() {
                return Err(format!(
                    "GPU device mount source '{}' is not a character device",
                    mount.host_path
                ));
            }
            if mount.readonly {
                return Err(format!(
                    "GPU device mount '{}' must be read-write",
                    mount.host_path
                ));
            }
            continue;
        }

        if !trusted_libraries.contains(&mount.host_path) {
            return Err(format!(
                "runtime contract contains unexpected non-device mount '{}'",
                mount.host_path
            ));
        }
        if !mount.readonly {
            return Err(format!(
                "trusted library mount '{}' must be read-only",
                mount.host_path
            ));
        }
    }

    Ok(())
}

fn discover_nvidia_devices(paths: &HelperPaths) -> Vec<HelperGpuDevice> {
    let Ok(read_dir) = fs::read_dir(&paths.dev_root) else {
        return Vec::new();
    };

    let driver_version = fs::read_to_string(proc_path(paths, "driver/nvidia/version"))
        .ok()
        .and_then(|contents| {
            contents
                .lines()
                .find(|line| line.contains("NVRM version"))
                .map(|line| line.trim().to_string())
        });

    let mut devices = Vec::new();
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("nvidia") || NVIDIA_SHARED_DEVICE_NAMES.contains(&name.as_str()) {
            continue;
        }

        let Ok(card_index) = name["nvidia".len()..].parse::<i64>() else {
            continue;
        };

        let path = entry.path();
        let Ok(metadata) = fs::metadata(&path) else {
            continue;
        };
        if !metadata.file_type().is_char_device() {
            continue;
        }

        devices.push(HelperGpuDevice {
            id: name.clone(),
            vendor: GPU_VENDOR_NVIDIA.to_string(),
            card_index,
            device_path: path.to_string_lossy().to_string(),
            model: discover_nvidia_model(paths, card_index),
            driver_version: driver_version.clone(),
            major: ((metadata.rdev() >> 8) & 0xfff) as i64,
            minor: (metadata.rdev() & 0xff) as i64,
        });
    }

    devices.sort_by_key(|device| device.card_index);
    devices
}

fn discover_nvidia_model(paths: &HelperPaths, card_index: i64) -> Option<String> {
    let entries = fs::read_dir(proc_path(paths, "driver/nvidia/gpus")).ok()?;
    for entry in entries.flatten() {
        let info_path = entry.path().join("information");
        let contents = fs::read_to_string(info_path).ok()?;
        let mut model = None;
        let mut minor = None;
        for line in contents.lines() {
            if let Some(value) = line.strip_prefix("Model:") {
                model = Some(value.trim().to_string());
            }
            if let Some(value) = line.strip_prefix("Device Minor:") {
                minor = value.trim().parse::<i64>().ok();
            }
        }
        if minor == Some(card_index) {
            return model;
        }
    }
    None
}

fn shared_nvidia_device_paths(paths: &HelperPaths) -> Vec<String> {
    NVIDIA_SHARED_DEVICE_NAMES
        .iter()
        .map(|name| dev_path(paths, name))
        .filter(|path| path.exists())
        .map(|path| path.to_string_lossy().to_string())
        .collect()
}

fn discover_nvidia_libraries(paths: &HelperPaths) -> Vec<String> {
    let mut found = BTreeMap::new();
    for root in &paths.library_roots {
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|f| f.to_str()) else {
                continue;
            };
            if NVIDIA_LIBRARY_PREFIXES
                .iter()
                .any(|prefix| file_name.starts_with(prefix))
            {
                found.insert(path.to_string_lossy().to_string(), ());
            }
        }
    }

    found.into_keys().collect()
}

fn normalize_device_mount_target(host_path: &str) -> Result<String, String> {
    let file_name = Path::new(host_path)
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| format!("invalid GPU device path '{}'", host_path))?;
    Ok(format!("/dev/{}", file_name))
}

fn dev_path(paths: &HelperPaths, relative: &str) -> PathBuf {
    paths.dev_root.join(relative)
}

fn proc_path(paths: &HelperPaths, relative: &str) -> PathBuf {
    paths.proc_root.join(relative)
}

#[cfg(test)]
mod tests {
    use super::{
        attest, detect, helper_paths, prepare, AttestationRequest, DetectResult, PrepareRequest,
        GPU_EXECUTION_MODE_LOCAL_NVIDIA, GPU_VENDOR_NVIDIA,
    };
    use once_cell::sync::Lazy;
    use std::fs;
    use std::path::Path;
    use std::sync::Mutex;
    use tempfile::TempDir;

    static HELPER_ENV_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    fn with_fake_nvidia_layout<T>(f: impl FnOnce(&TempDir) -> T) -> T {
        let _guard = HELPER_ENV_LOCK.lock().unwrap();
        let temp_dir = TempDir::new().unwrap();
        let dev_dir = temp_dir.path().join("dev");
        let proc_dir = temp_dir.path().join("proc/driver/nvidia/gpus/0000:01:00.0");
        let lib_dir = temp_dir.path().join("libs");

        fs::create_dir_all(&dev_dir).unwrap();
        fs::create_dir_all(&proc_dir).unwrap();
        fs::create_dir_all(&lib_dir).unwrap();
        fs::create_dir_all(temp_dir.path().join("proc/driver/nvidia")).unwrap();

        fs::write(
            temp_dir.path().join("proc/driver/nvidia/version"),
            "NVRM version: NVIDIA UNIX aarch64 Kernel Module  550.54.15\n",
        )
        .unwrap();
        fs::write(
            proc_dir.join("information"),
            "Model: Fake A100\nDevice Minor: 0\n",
        )
        .unwrap();

        create_fake_device(&dev_dir.join("nvidia0"));
        create_fake_device(&dev_dir.join("nvidiactl"));
        create_fake_device(&dev_dir.join("nvidia-uvm"));
        fs::write(lib_dir.join("libcuda.so.1"), "fake").unwrap();
        fs::write(lib_dir.join("libnvidia-ml.so.1"), "fake").unwrap();
        fs::write(lib_dir.join("libnvidia-ptxjitcompiler.so.1"), "fake").unwrap();

        let original_dev_root = std::env::var_os("QGPU_DEV_ROOT");
        let original_proc_root = std::env::var_os("QGPU_PROC_ROOT");
        let original_library_roots = std::env::var_os("QGPU_LIBRARY_ROOTS");

        std::env::set_var("QGPU_DEV_ROOT", &dev_dir);
        std::env::set_var("QGPU_PROC_ROOT", temp_dir.path().join("proc"));
        std::env::set_var("QGPU_LIBRARY_ROOTS", &lib_dir);

        let result = f(&temp_dir);

        restore_env("QGPU_DEV_ROOT", original_dev_root);
        restore_env("QGPU_PROC_ROOT", original_proc_root);
        restore_env("QGPU_LIBRARY_ROOTS", original_library_roots);

        result
    }

    fn restore_env(key: &str, value: Option<std::ffi::OsString>) {
        if let Some(value) = value {
            std::env::set_var(key, value);
        } else {
            std::env::remove_var(key);
        }
    }

    fn create_fake_device(path: &Path) {
        std::os::unix::fs::symlink("/dev/null", path).unwrap();
    }

    #[test]
    fn detect_reports_compatible_fake_host() {
        with_fake_nvidia_layout(|_| {
            let detected: DetectResult = detect();
            assert_eq!(
                detected.accelerator_vendor.as_deref(),
                Some(GPU_VENDOR_NVIDIA)
            );
            assert_eq!(
                detected.execution_mode.as_deref(),
                Some(GPU_EXECUTION_MODE_LOCAL_NVIDIA)
            );
            assert!(detected.runtime_compatible);
            assert_eq!(detected.devices.len(), 1);
            assert_eq!(detected.devices[0].id, "nvidia0");
        });
    }

    #[test]
    fn prepare_rejects_unavailable_gpu_ids() {
        with_fake_nvidia_layout(|_| {
            let request = PrepareRequest {
                container_id: "c1".to_string(),
                requested_gpu_ids: vec!["definitely-missing".to_string()],
            };
            let result = prepare(&request);
            assert!(result.is_err());
        });
    }

    #[test]
    fn prepare_returns_valid_runtime_contract() {
        with_fake_nvidia_layout(|_| {
            let prepared = prepare(&PrepareRequest {
                container_id: "c1".to_string(),
                requested_gpu_ids: vec!["nvidia0".to_string()],
            })
            .unwrap();
            assert_eq!(prepared.selected_gpu_ids, vec!["nvidia0".to_string()]);
            assert!(prepared
                .mounts
                .iter()
                .any(|mount| mount.container_path == "/dev/nvidia0" && !mount.readonly));
            assert_eq!(
                prepared.env.get("CUDA_VISIBLE_DEVICES").map(String::as_str),
                Some("0")
            );
            let paths = helper_paths();
            assert!(paths.dev_root.ends_with("dev"));
        });
    }

    #[test]
    fn attest_includes_nonce_and_detect_payload() {
        with_fake_nvidia_layout(|_| {
            let attestation = attest(&AttestationRequest {
                nonce: "nonce-123".to_string(),
            })
            .unwrap();
            assert_eq!(attestation.nonce, "nonce-123");
            assert!(attestation.detect.runtime_compatible);
            assert!(!attestation.helper_sha256.is_empty());
        });
    }
}
