use grass_module_api::{Manifest, ModuleError, ModuleInput, ModuleOutput, ModuleStatus};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Execution {
    pub output: Option<ModuleOutput>,
    pub status: ModuleStatus,
    pub errors: Vec<ModuleError>,
    pub duration_ms: u128,
}

pub fn run_module(
    manifest: &Manifest,
    module_dir: &Path,
    input: &ModuleInput,
    timeout_ms: u64,
    max_output_bytes: usize,
) -> Execution {
    let started = Instant::now();
    let mut errors = Vec::new();

    let module_dir = module_dir
        .canonicalize()
        .unwrap_or_else(|_| module_dir.to_path_buf());
    let entrypoint = module_dir.join(&manifest.entrypoint);
    let mut child = match Command::new(&entrypoint)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(&module_dir)
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            errors.push(ModuleError {
                code: "SPAWN_FAILED".to_string(),
                message: format!("failed to spawn {}: {e}", entrypoint.display()),
                path: Some(entrypoint.display().to_string()),
                recoverable: false,
            });
            return Execution {
                output: None,
                status: ModuleStatus::Error,
                errors,
                duration_ms: started.elapsed().as_millis(),
            };
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let payload = match serde_json::to_vec(input) {
            Ok(p) => p,
            Err(e) => {
                errors.push(ModuleError {
                    code: "INPUT_SERIALIZE_FAILED".to_string(),
                    message: e.to_string(),
                    path: None,
                    recoverable: false,
                });
                let _ = child.kill();
                let _ = child.wait();
                return Execution {
                    output: None,
                    status: ModuleStatus::Error,
                    errors,
                    duration_ms: started.elapsed().as_millis(),
                };
            }
        };
        if let Err(e) = stdin.write_all(&payload) {
            errors.push(ModuleError {
                code: "STDIN_WRITE_FAILED".to_string(),
                message: e.to_string(),
                path: None,
                recoverable: false,
            });
        }
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_handle = thread::spawn(move || read_limited(stdout, max_output_bytes));
    let stderr_handle = thread::spawn(move || read_limited(stderr, max_output_bytes));

    let timeout = Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                errors.push(ModuleError {
                    code: "WAIT_FAILED".to_string(),
                    message: e.to_string(),
                    path: None,
                    recoverable: false,
                });
                break None;
            }
        }
    };

    if timed_out {
        errors.push(ModuleError {
            code: "TIMEOUT".to_string(),
            message: format!("module exceeded timeout {timeout_ms} ms"),
            path: None,
            recoverable: false,
        });
    }

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    if stdout_bytes.len() > max_output_bytes {
        errors.push(ModuleError {
            code: "OUTPUT_LIMIT".to_string(),
            message: "stdout exceeded limit".to_string(),
            path: None,
            recoverable: false,
        });
    }

    let stderr_text = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
    if !stderr_text.is_empty() {
        errors.push(ModuleError {
            code: "STDERR".to_string(),
            message: stderr_text,
            path: None,
            recoverable: true,
        });
    }

    if timed_out {
        return Execution {
            output: None,
            status: ModuleStatus::Error,
            errors,
            duration_ms: started.elapsed().as_millis(),
        };
    }

    if let Some(status) = exit_status {
        if !status.success() {
            errors.push(ModuleError {
                code: "EXIT_NONZERO".to_string(),
                message: format!("module exited with {status}"),
                path: None,
                recoverable: false,
            });
        }
    }

    let output = match serde_json::from_slice::<ModuleOutput>(&stdout_bytes) {
        Ok(out) => {
            if out.contract_version != grass_module_api::CONTRACT_VERSION {
                errors.push(ModuleError {
                    code: "OUTPUT_CONTRACT_VERSION".to_string(),
                    message: format!(
                        "unsupported contract_version: {}",
                        out.contract_version
                    ),
                    path: None,
                    recoverable: false,
                });
                None
            } else if out.module_id != manifest.id {
                errors.push(ModuleError {
                    code: "OUTPUT_MODULE_ID_MISMATCH".to_string(),
                    message: format!(
                        "output module_id '{}' does not match manifest '{}'",
                        out.module_id, manifest.id
                    ),
                    path: None,
                    recoverable: false,
                });
                None
            } else {
                Some(out)
            }
        }
        Err(e) => {
            errors.push(ModuleError {
                code: "OUTPUT_INVALID_JSON".to_string(),
                message: e.to_string(),
                path: None,
                recoverable: false,
            });
            None
        }
    };

    let status = if errors.iter().any(|e| !e.recoverable) && output.is_none() {
        ModuleStatus::Error
    } else if let Some(ref out) = output {
        out.status.clone()
    } else {
        ModuleStatus::Error
    };

    Execution {
        output,
        status,
        errors,
        duration_ms: started.elapsed().as_millis(),
    }
}

fn read_limited<R: Read>(reader: Option<R>, max: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut reader) = reader {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() < max {
                        let take = std::cmp::min(n, max - buf.len());
                        buf.extend_from_slice(&chunk[..take]);
                    }
                }
                Err(_) => break,
            }
        }
    }
    buf
}


