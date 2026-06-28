use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const CONNECT_REQUEST_TTL_SECS: i64 = 10 * 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub version: String,
    pub target: String,
    pub os: String,
    pub arch: String,
    pub artifact_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub download_path: Option<String>,
    #[serde(default)]
    pub attestation: serde_json::Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseQuery {
    pub os: Option<String>,
    pub arch: Option<String>,
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectInitRequest {
    pub os: Option<String>,
    pub arch: Option<String>,
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectInitResponse {
    pub connect_request_id: String,
    pub nonce: String,
    pub expires_at: i64,
    pub release: ReleaseManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QgpuDevice {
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
pub struct DetectPayload {
    pub qgpu_version: String,
    pub accelerator_vendor: Option<String>,
    pub execution_mode: Option<String>,
    pub runtime_compatible: bool,
    pub compatibility_message: Option<String>,
    pub devices: Vec<QgpuDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestationPayload {
    pub qgpu_version: String,
    pub qgpu_sha256: String,
    pub nonce: String,
    pub os: String,
    pub arch: String,
    pub detect: DetectPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectCompleteRequest {
    pub connect_request_id: String,
    pub node_name: Option<String>,
    pub attestation: AttestationPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionStatus {
    pub user_key: String,
    pub node_id: String,
    pub node_name: String,
    pub qgpu_version: String,
    pub qgpu_sha256: String,
    pub connected_at: i64,
    pub updated_at: i64,
    pub execution_mode: Option<String>,
    pub accelerator_vendor: Option<String>,
    pub devices: Vec<QgpuDevice>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverError {
    ReleaseUnavailable(String),
    ConnectRequestNotFound,
    ConnectRequestExpired,
    ConnectRequestAlreadyCompleted,
    AttestationMismatch,
    RuntimeIncompatible(String),
    NoDevicesReported,
}

struct PendingConnect {
    user_key: String,
    nonce: String,
    release: ReleaseManifest,
    expires_at: i64,
    completed: bool,
}

pub struct ReceiverService {
    release: ReleaseManifest,
    counter: AtomicU64,
    requests: Mutex<HashMap<String, PendingConnect>>,
    bindings: Mutex<HashMap<String, ConnectionStatus>>,
}

impl ReceiverService {
    pub fn new(release: ReleaseManifest) -> Self {
        Self {
            release,
            counter: AtomicU64::new(1),
            requests: Mutex::new(HashMap::new()),
            bindings: Mutex::new(HashMap::new()),
        }
    }

    pub fn resolve_release(&self, query: &ReleaseQuery) -> Result<ReleaseManifest, ReceiverError> {
        let release = &self.release;
        if let Some(target) = query.target.as_deref() {
            if release.target != target {
                return Err(ReceiverError::ReleaseUnavailable(format!(
                    "qgpu target '{}' is unavailable",
                    target
                )));
            }
        }
        if let Some(os) = query.os.as_deref() {
            if release.os != os {
                return Err(ReceiverError::ReleaseUnavailable(format!(
                    "qgpu os '{}' is unavailable",
                    os
                )));
            }
        }
        if let Some(arch) = query.arch.as_deref() {
            if release.arch != arch {
                return Err(ReceiverError::ReleaseUnavailable(format!(
                    "qgpu arch '{}' is unavailable",
                    arch
                )));
            }
        }
        Ok(release.clone())
    }

    pub fn init_connect(
        &self,
        user_key: &str,
        request: ConnectInitRequest,
        now: i64,
    ) -> Result<ConnectInitResponse, ReceiverError> {
        let release = self.resolve_release(&ReleaseQuery {
            os: request.os,
            arch: request.arch,
            target: request.target,
        })?;
        let connect_request_id = self.next_id("req");
        let nonce = self.next_id("nonce");
        let expires_at = now + CONNECT_REQUEST_TTL_SECS;
        self.requests.lock().expect("requests lock").insert(
            connect_request_id.clone(),
            PendingConnect {
                user_key: user_key.to_string(),
                nonce: nonce.clone(),
                release: release.clone(),
                expires_at,
                completed: false,
            },
        );
        Ok(ConnectInitResponse {
            connect_request_id,
            nonce,
            expires_at,
            release,
        })
    }

    pub fn complete_connect(
        &self,
        user_key: &str,
        request: ConnectCompleteRequest,
        now: i64,
    ) -> Result<ConnectionStatus, ReceiverError> {
        let mut requests = self.requests.lock().expect("requests lock");
        let pending = requests
            .get_mut(&request.connect_request_id)
            .ok_or(ReceiverError::ConnectRequestNotFound)?;

        if pending.user_key != user_key {
            return Err(ReceiverError::ConnectRequestNotFound);
        }
        if pending.completed {
            return Err(ReceiverError::ConnectRequestAlreadyCompleted);
        }
        if pending.expires_at < now {
            return Err(ReceiverError::ConnectRequestExpired);
        }

        let attestation = &request.attestation;
        if pending.nonce != attestation.nonce
            || pending.release.version != attestation.qgpu_version
            || pending.release.sha256 != attestation.qgpu_sha256
            || pending.release.os != attestation.os
            || pending.release.arch != attestation.arch
        {
            return Err(ReceiverError::AttestationMismatch);
        }
        if !attestation.detect.runtime_compatible {
            return Err(ReceiverError::RuntimeIncompatible(
                attestation
                    .detect
                    .compatibility_message
                    .clone()
                    .unwrap_or_else(|| "local NVIDIA runtime is not compatible".to_string()),
            ));
        }
        if attestation.detect.devices.is_empty() {
            return Err(ReceiverError::NoDevicesReported);
        }

        pending.completed = true;
        let status = ConnectionStatus {
            user_key: user_key.to_string(),
            node_id: self.next_id("node"),
            node_name: request
                .node_name
                .unwrap_or_else(|| format!("qgpu-{}", user_key)),
            qgpu_version: attestation.qgpu_version.clone(),
            qgpu_sha256: attestation.qgpu_sha256.clone(),
            connected_at: now,
            updated_at: now,
            execution_mode: attestation.detect.execution_mode.clone(),
            accelerator_vendor: attestation.detect.accelerator_vendor.clone(),
            devices: attestation.detect.devices.clone(),
        };
        self.bindings
            .lock()
            .expect("bindings lock")
            .insert(user_key.to_string(), status.clone());
        Ok(status)
    }

    pub fn current_connection(&self, user_key: &str) -> Option<ConnectionStatus> {
        self.bindings
            .lock()
            .expect("bindings lock")
            .get(user_key)
            .cloned()
    }

    pub fn disconnect(&self, user_key: &str) -> bool {
        self.bindings
            .lock()
            .expect("bindings lock")
            .remove(user_key)
            .is_some()
    }

    fn next_id(&self, prefix: &str) -> String {
        format!(
            "{}_{}",
            prefix,
            self.counter.fetch_add(1, Ordering::Relaxed)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release() -> ReleaseManifest {
        ReleaseManifest {
            version: "0.1.0".to_string(),
            target: "x86_64-unknown-linux-musl".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            artifact_name: "qgpu-x86_64-unknown-linux-musl".to_string(),
            sha256: "abc123".to_string(),
            size_bytes: 42,
            download_path: Some(
                "/api/gpu/helper/releases/0.1.0/qgpu-x86_64-unknown-linux-musl".to_string(),
            ),
            attestation: serde_json::json!({"kind":"sha256-manifest"}),
        }
    }

    fn device() -> QgpuDevice {
        QgpuDevice {
            id: "nvidia0".to_string(),
            vendor: "nvidia".to_string(),
            card_index: 0,
            device_path: "/dev/nvidia0".to_string(),
            model: Some("RTX".to_string()),
            driver_version: Some("550".to_string()),
            major: 195,
            minor: 0,
        }
    }

    #[test]
    fn init_and_complete_connect_flow() {
        let service = ReceiverService::new(release());
        let init = service
            .init_connect(
                "user-1",
                ConnectInitRequest {
                    os: Some("linux".to_string()),
                    arch: Some("x86_64".to_string()),
                    target: Some("x86_64-unknown-linux-musl".to_string()),
                },
                100,
            )
            .expect("init connect");

        let status = service
            .complete_connect(
                "user-1",
                ConnectCompleteRequest {
                    connect_request_id: init.connect_request_id,
                    node_name: Some("local-gpu-user-1".to_string()),
                    attestation: AttestationPayload {
                        qgpu_version: "0.1.0".to_string(),
                        qgpu_sha256: "abc123".to_string(),
                        nonce: init.nonce,
                        os: "linux".to_string(),
                        arch: "x86_64".to_string(),
                        detect: DetectPayload {
                            qgpu_version: "0.1.0".to_string(),
                            accelerator_vendor: Some("nvidia".to_string()),
                            execution_mode: Some("local_nvidia".to_string()),
                            runtime_compatible: true,
                            compatibility_message: None,
                            devices: vec![device()],
                        },
                    },
                },
                120,
            )
            .expect("complete connect");

        assert_eq!(status.node_name, "local-gpu-user-1");
        assert_eq!(status.devices.len(), 1);
        assert!(service.current_connection("user-1").is_some());
    }

    #[test]
    fn rejects_incompatible_runtime() {
        let service = ReceiverService::new(release());
        let init = service
            .init_connect(
                "user-1",
                ConnectInitRequest {
                    os: None,
                    arch: None,
                    target: None,
                },
                100,
            )
            .expect("init connect");

        let result = service.complete_connect(
            "user-1",
            ConnectCompleteRequest {
                connect_request_id: init.connect_request_id,
                node_name: None,
                attestation: AttestationPayload {
                    qgpu_version: "0.1.0".to_string(),
                    qgpu_sha256: "abc123".to_string(),
                    nonce: init.nonce,
                    os: "linux".to_string(),
                    arch: "x86_64".to_string(),
                    detect: DetectPayload {
                        qgpu_version: "0.1.0".to_string(),
                        accelerator_vendor: Some("nvidia".to_string()),
                        execution_mode: Some("local_nvidia".to_string()),
                        runtime_compatible: false,
                        compatibility_message: Some("driver missing".to_string()),
                        devices: vec![device()],
                    },
                },
            },
            120,
        );

        assert_eq!(
            result,
            Err(ReceiverError::RuntimeIncompatible(
                "driver missing".to_string()
            ))
        );
    }
}
