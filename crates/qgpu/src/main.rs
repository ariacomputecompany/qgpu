use clap::{Parser, Subcommand};
use qgpu::{attest, detect, prepare, AttestationRequest, QGPU_VERSION};
use serde::Serialize;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process;
use std::process::Command as ProcessCommand;

#[derive(Parser, Debug)]
#[command(name = "qgpu")]
#[command(about = "Local NVIDIA GPU client for Quilt")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Detect,
    Doctor,
    List,
    Inspect {
        gpu_id: String,
    },
    Prepare {
        container_id: String,
        #[arg(long = "gpu-id")]
        gpu_ids: Vec<String>,
    },
    Exec {
        container_id: String,
        #[arg(long = "gpu-id")]
        gpu_ids: Vec<String>,
        #[arg(long = "cwd")]
        working_directory: Option<String>,
        #[arg(long = "env", value_parser = parse_env_var)]
        environment: Vec<(String, String)>,
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    Attest {
        #[arg(long)]
        nonce: String,
    },
    Version,
}

#[derive(Debug, Serialize)]
struct DoctorCheck {
    name: String,
    ok: bool,
    message: String,
}

#[derive(Debug, Serialize)]
struct DoctorResult {
    helper_version: String,
    checks: Vec<DoctorCheck>,
    runtime_compatible: bool,
    summary: String,
}

#[derive(Debug, Serialize)]
struct ExecResult {
    helper_version: String,
    selected_gpu_ids: Vec<String>,
    exit_code: i32,
}

fn helper_dev_root() -> PathBuf {
    std::env::var_os("QGPU_DEV_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/dev"))
}

fn helper_proc_root() -> PathBuf {
    std::env::var_os("QGPU_PROC_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/proc"))
}

fn helper_library_roots() -> Vec<PathBuf> {
    std::env::var("QGPU_LIBRARY_ROOTS")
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
        .unwrap_or_else(|| {
            vec![
                PathBuf::from("/usr/lib/x86_64-linux-gnu"),
                PathBuf::from("/usr/lib64"),
                PathBuf::from("/lib/x86_64-linux-gnu"),
                PathBuf::from("/usr/lib/wsl/lib"),
            ]
        })
}

fn doctor_result() -> DoctorResult {
    let detected = detect();
    let dev_root = helper_dev_root();
    let proc_root = helper_proc_root();
    let libraries = helper_library_roots();
    let required_library_prefixes = [
        "libcuda.so",
        "libnvidia-ml.so",
        "libnvidia-ptxjitcompiler.so",
    ];

    let mut checks = vec![
        device_check(dev_root.join("nvidiactl"), "nvidia control device"),
        device_check(dev_root.join("nvidia-uvm"), "nvidia uvm device"),
        file_check(
            proc_root.join("driver/nvidia/version"),
            "nvidia driver version file",
        ),
    ];

    let library_count = libraries
        .iter()
        .filter_map(|root| std::fs::read_dir(root).ok())
        .flat_map(|entries| entries.flatten())
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .map(|name| {
                    required_library_prefixes
                        .iter()
                        .any(|prefix| name.starts_with(prefix))
                })
                .unwrap_or(false)
        })
        .count();
    checks.push(DoctorCheck {
        name: "nvidia required libraries".to_string(),
        ok: library_count > 0,
        message: if library_count > 0 {
            format!("found {} trusted NVIDIA runtime libraries", library_count)
        } else {
            "no trusted NVIDIA runtime libraries found on host".to_string()
        },
    });
    checks.push(DoctorCheck {
        name: "discoverable gpu devices".to_string(),
        ok: !detected.devices.is_empty(),
        message: if detected.devices.is_empty() {
            "no discoverable NVIDIA GPU devices found".to_string()
        } else {
            format!(
                "found {} discoverable NVIDIA GPU device(s)",
                detected.devices.len()
            )
        },
    });

    DoctorResult {
        helper_version: QGPU_VERSION.to_string(),
        checks,
        runtime_compatible: detected.runtime_compatible,
        summary: detected
            .compatibility_message
            .unwrap_or_else(|| "local NVIDIA GPU execution is unavailable".to_string()),
    }
}

fn device_check(path: PathBuf, name: &str) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        ok: path.exists(),
        message: if path.exists() {
            format!("{} present at {}", name, path.display())
        } else {
            format!("{} missing at {}", name, path.display())
        },
    }
}

fn file_check(path: PathBuf, name: &str) -> DoctorCheck {
    DoctorCheck {
        name: name.to_string(),
        ok: path.is_file(),
        message: if path.is_file() {
            format!("{} present at {}", name, path.display())
        } else {
            format!("{} missing at {}", name, path.display())
        },
    }
}

fn parse_env_var(value: &str) -> Result<(String, String), String> {
    let (key, val) = value
        .split_once('=')
        .ok_or_else(|| format!("invalid env '{}': expected KEY=VALUE", value))?;
    let key = key.trim();
    if key.is_empty() {
        return Err("env key cannot be empty".to_string());
    }
    Ok((key.to_string(), val.to_string()))
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| format!("json serialization failed: {}", e))?;
    println!("{}", json);
    Ok(())
}

fn main() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Command::Detect => print_json(&detect()),
        Command::Doctor => print_json(&doctor_result()),
        Command::List => print_json(&detect().devices),
        Command::Inspect { gpu_id } => {
            let device = detect()
                .devices
                .into_iter()
                .find(|device| device.id == gpu_id)
                .ok_or_else(|| format!("gpu '{}' not found", gpu_id))?;
            print_json(&device)
        }
        Command::Prepare {
            container_id,
            gpu_ids,
        } => {
            let prepared = prepare(&qgpu::PrepareRequest {
                container_id,
                requested_gpu_ids: gpu_ids,
            })?;
            print_json(&prepared)
        }
        Command::Exec {
            container_id,
            gpu_ids,
            working_directory,
            environment,
            command,
        } => {
            let prepared = prepare(&qgpu::PrepareRequest {
                container_id,
                requested_gpu_ids: gpu_ids.clone(),
            })?;
            let mut child = ProcessCommand::new(&command[0]);
            if command.len() > 1 {
                child.args(&command[1..]);
            }
            if let Some(working_directory) = working_directory {
                child.current_dir(working_directory);
            }
            child.envs(
                prepared
                    .env
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str())),
            );
            child.envs(
                environment
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str())),
            );
            let status = child
                .status()
                .map_err(|e| format!("failed to execute '{}': {}", command[0], e))?;
            let exec_result = ExecResult {
                helper_version: QGPU_VERSION.to_string(),
                selected_gpu_ids: prepared.selected_gpu_ids,
                exit_code: status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
            };
            print_json(&exec_result)?;
            process::exit(exec_result.exit_code);
        }
        Command::Attest { nonce } => print_json(&attest(&AttestationRequest { nonce })?),
        Command::Version => {
            println!("{}", QGPU_VERSION);
            Ok(())
        }
    }
}
