use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub struct Brain {
    brain_obj: Py<PyAny>,
}

#[derive(Debug, Clone)]
pub struct PredictionResult {
    pub label: String,
    pub confidence: f64,
    pub anomaly_score: i32,
    pub behavioral_error: f64,
    pub triggered_rule_ids: Vec<String>,
    pub detection_method: String,
    pub classification_state: String,
    pub observed_evidence: String,
    pub recommended_response: String,
}

#[derive(Debug, Clone)]
pub struct AgentDecision {
    pub should_block: bool,
    pub confidence: f64,
    pub reason: String,
    pub is_zero_day: bool,
    pub detection_method: String,
    pub triggered_rule_ids: Vec<String>,
    pub classification_state: String,
    pub recommended_response: String,
}

/// Detect whether the current Linux process runs with elevated privileges
/// (`AT_SECURE` auxv flag, SUID/SGID mismatch, root EUID, or non-empty Linux
/// capability masks such as `CAP_NET_RAW` / `CAP_NET_ADMIN`) without any `unsafe` FFI.
pub fn is_privileged_execution() -> bool {
    #[cfg(target_os = "linux")]
    {
        // 1. Parse kernel ELF auxiliary vector (/proc/self/auxv) for AT_SECURE (key = 23)
        if let Ok(auxv) = std::fs::read("/proc/self/auxv") {
            let step = std::mem::size_of::<usize>() * 2;
            let word = std::mem::size_of::<usize>();
            let mut idx = 0;
            while idx + step <= auxv.len() {
                let key =
                    usize::from_ne_bytes(auxv[idx..idx + word].try_into().unwrap_or_default());
                let val = usize::from_ne_bytes(
                    auxv[idx + word..idx + step].try_into().unwrap_or_default(),
                );
                if key == 0 {
                    break;
                }
                if key == 23 && val != 0 {
                    return true;
                }
                idx += step;
            }
        }

        // 2. Inspect /proc/self/status for non-zero UID mismatch, EUID==0, or Linux capabilities
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let uids: Vec<&str> = rest.split_whitespace().collect();
                    if uids.len() >= 2 && (uids[0] != uids[1] || uids[1] == "0") {
                        return true;
                    }
                } else if let Some(rest) = line.strip_prefix("Gid:") {
                    let gids: Vec<&str> = rest.split_whitespace().collect();
                    if gids.len() >= 2 && gids[0] != gids[1] {
                        return true;
                    }
                } else if let Some(rest) = line.strip_prefix("CapPrm:") {
                    let hex = rest.trim().trim_start_matches('0');
                    if !hex.is_empty() {
                        return true;
                    }
                } else if let Some(rest) = line.strip_prefix("CapEff:") {
                    let hex = rest.trim().trim_start_matches('0');
                    if !hex.is_empty() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[cfg(unix)]
fn current_euid() -> Option<u32> {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let uids: Vec<&str> = rest.split_whitespace().collect();
                if uids.len() >= 2 {
                    return uids[1].parse::<u32>().ok();
                }
            }
        }
    }
    None
}

/// Validate directory ownership & write permissions so untrusted writable paths
/// (especially `/tmp` or group/world-writable locations) are never loaded into embedded Python.
pub fn validate_trusted_dir_permissions(path: &Path, privileged: bool) -> Result<(), String> {
    if !path.exists() || !path.is_dir() {
        return Err(format!(
            "Path '{}' does not exist or is not a directory.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("Cannot stat '{}': {}", path.display(), e))?;
        let mode = meta.mode() & 0o777;
        // Reject world-writable directories in all modes
        if (mode & 0o002) != 0 {
            return Err(format!(
                "Refusing world-writable Python/model directory '{}' (mode {:04o}).",
                path.display(),
                mode
            ));
        }
        if privileged {
            // In privileged mode (root / CAP_NET_RAW / AT_SECURE), reject group-writable
            // directories and untrusted non-root/non-self owners.
            if (mode & 0o022) != 0 {
                return Err(format!(
                    "CRITICAL: Privileged runtime refuses writable directory '{}' (mode {:04o}; expected go-w).",
                    path.display(),
                    mode
                ));
            }
            let owner = meta.uid();
            let self_uid = current_euid().unwrap_or(u32::MAX);
            if owner != 0 && owner != self_uid {
                return Err(format!(
                    "CRITICAL: Privileged runtime refuses directory '{}' owned by untrusted UID {}.",
                    path.display(),
                    owner
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, privileged);
    }
    Ok(())
}

/// Inspect whether `candidate` is a valid Python virtual environment root for the current OS,
/// and return its validated `site-packages` directory.
fn inspect_venv_root(
    root: &Path,
    major: u32,
    minor: u32,
    privileged: bool,
) -> Result<Option<PathBuf>, String> {
    if !root.exists() || !root.is_dir() {
        return Ok(None);
    }

    #[cfg(unix)]
    let has_native_python = root.join("bin/python3").exists() || root.join("bin/python").exists();
    #[cfg(windows)]
    let has_native_python = root.join("Scripts/python.exe").exists();

    if !has_native_python {
        return Ok(None);
    }

    validate_trusted_dir_permissions(root, privileged)?;

    let cfg_path = root.join("pyvenv.cfg");
    if let Ok(cfg_text) = std::fs::read_to_string(&cfg_path) {
        for line in cfg_text.lines() {
            if let Some(rest) = line.trim().strip_prefix("version") {
                if let Some((_, val)) = rest.split_once('=') {
                    let ver = val.trim();
                    let parts: Vec<&str> = ver.split('.').collect();
                    if parts.len() >= 2 {
                        if let (Ok(vmaj), Ok(vmin)) =
                            (parts[0].parse::<u32>(), parts[1].parse::<u32>())
                        {
                            if vmaj != major || vmin != minor {
                                return Err(format!(
                                    "Python ABI mismatch: embedded runtime is Python {}.{}, but virtual environment '{}' uses Python {}.{}. Rebuild n3xa against Python {}.{}.",
                                    major, minor, root.display(), vmaj, vmin, major, minor
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    let site_pkgs = root.join(format!("lib/python{}.{}/site-packages", major, minor));
    #[cfg(windows)]
    let site_pkgs = root.join("Lib/site-packages");

    if site_pkgs.exists() {
        validate_trusted_dir_permissions(&site_pkgs, privileged)?;
        Ok(Some(site_pkgs))
    } else {
        let lib_dir = root.join("lib");
        if lib_dir.exists() {
            return Err(format!(
                "Virtual environment '{}' does not contain site-packages for embedded Python {}.{}.",
                root.display(),
                major,
                minor
            ));
        }
        Ok(None)
    }
}

/// Resolve trusted virtual environment `site-packages` directories.
/// When running with elevated privileges (`AT_SECURE`, `CAP_NET_RAW`, `root`),
/// user-controlled env overrides (`N3XA_VENV`, `VIRTUAL_ENV`, `PYO3_PYTHON`) are ignored.
fn resolve_venv_site_packages(
    major: u32,
    minor: u32,
    privileged: bool,
) -> Result<Vec<PathBuf>, String> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    if !privileged {
        if let Ok(v) = std::env::var("N3XA_VENV") {
            if !v.trim().is_empty() {
                candidates.push(PathBuf::from(v));
            }
        }
        if let Ok(v) = std::env::var("VIRTUAL_ENV") {
            if !v.trim().is_empty() {
                candidates.push(PathBuf::from(v));
            }
        }
        if let Ok(py_exe) = std::env::var("PYO3_PYTHON") {
            let p = PathBuf::from(py_exe);
            if let Some(bin_dir) = p.parent() {
                if let Some(venv_root) = bin_dir.parent() {
                    candidates.push(venv_root.to_path_buf());
                }
            }
        }
    }

    // Binary-relative trusted virtual environments always prioritized when privileged
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                candidates.push(dir.join(".venv"));
                candidates.push(dir.join("venv"));
                cur = dir.parent();
            } else {
                break;
            }
        }
    }

    if !privileged {
        candidates.push(PathBuf::from(".venv"));
        candidates.push(PathBuf::from("../.venv"));
        candidates.push(PathBuf::from("venv"));
        candidates.push(PathBuf::from("../venv"));
    }

    let mut site_dirs = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for cand in candidates {
        let canonical = fs_canonical_or_raw(&cand);
        if !seen.insert(canonical) {
            continue;
        }
        if let Some(sp) = inspect_venv_root(&cand, major, minor, privileged)? {
            site_dirs.push(sp);
            break;
        }
    }
    Ok(site_dirs)
}

fn fs_canonical_or_raw(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Resolve trusted N3XA `python/` module directories.
/// Ignores `N3XA_PYTHON_DIR` when running under elevated privileges (`AT_SECURE` / `CAP_NET_RAW`).
fn resolve_python_dirs(privileged: bool) -> Result<Vec<PathBuf>, String> {
    let mut dirs = Vec::new();
    if !privileged {
        if let Ok(custom_dir) = std::env::var("N3XA_PYTHON_DIR") {
            if !custom_dir.trim().is_empty() {
                dirs.push(PathBuf::from(custom_dir));
            }
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                dirs.push(dir.join("python"));
                dirs.push(dir.join("n3xa-core/python"));
                cur = dir.parent();
            } else {
                break;
            }
        }
    }

    if !privileged {
        dirs.push(PathBuf::from("python"));
        dirs.push(PathBuf::from("n3xa-core/python"));
    }

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for d in dirs {
        if d.exists() && d.is_dir() {
            let canon = fs_canonical_or_raw(&d);
            validate_trusted_dir_permissions(&canon, privileged)?;
            let brain_file = canon.join("brain.py");
            if brain_file.exists() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(meta) = std::fs::metadata(&brain_file) {
                        if (meta.mode() & 0o002) != 0 || (privileged && (meta.mode() & 0o022) != 0)
                        {
                            return Err(format!(
                                "CRITICAL: Refusing writable brain.py file '{}' (mode {:04o}).",
                                brain_file.display(),
                                meta.mode() & 0o777
                            ));
                        }
                    }
                }
            }
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
    }
    Ok(out)
}

impl Brain {
    pub fn new() -> PyResult<Self> {
        let privileged = is_privileged_execution();
        if privileged {
            // Strip untrusted override environment variables inside process before Python init
            for var in [
                "PYTHONPATH",
                "PYTHONHOME",
                "N3XA_PYTHON_DIR",
                "N3XA_VENV",
                "VIRTUAL_ENV",
                "PYO3_PYTHON",
                "N3XA_MODEL_DIR",
                "N3XA_ALLOW_FALLBACK",
                "N3XA_RULES_FILE",
            ] {
                if std::env::var_os(var).is_some() {
                    eprintln!(
                        "[🛡️] Privileged execution context: ignoring untrusted environment variable '{}'.",
                        var
                    );
                    std::env::remove_var(var);
                }
            }
        }

        static PY_EMBED_INIT: std::sync::Once = std::sync::Once::new();
        PY_EMBED_INIT.call_once(|| {
            crate::register_embedded_python_module();
            Python::initialize();
        });

        Python::attach(|py| {
            let sys = py.import("sys")?;
            let ver_info = sys.getattr("version_info")?;
            let major: u32 = ver_info.getattr("major")?.extract()?;
            let minor: u32 = ver_info.getattr("minor")?.extract()?;

            let path_obj = sys.getattr("path")?;
            let path = path_obj.cast::<PyList>()?;

            // Remove CWD / relative entries from embedded sys.path to prevent local shadowing
            let existing: Vec<String> = path
                .iter()
                .filter_map(|item| item.extract::<String>().ok())
                .collect();
            let _ = path.call_method0("clear");
            for entry in existing {
                let p = entry.trim();
                if p.is_empty() || p == "." {
                    continue;
                }
                let pb = Path::new(p);
                if privileged && pb.exists() && validate_trusted_dir_permissions(pb, true).is_err()
                {
                    continue;
                }
                let _ = path.append(p);
            }

            let site_dirs = resolve_venv_site_packages(major, minor, privileged)
                .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
            if !site_dirs.is_empty() {
                let site = py.import("site")?;
                for sp in &site_dirs {
                    let sp_str = sp.to_string_lossy().to_string();
                    site.call_method1("addsitedir", (&sp_str,))?;
                    path.insert(0, &sp_str)?;
                }
            }

            let py_dirs = resolve_python_dirs(privileged)
                .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
            if py_dirs.is_empty() {
                return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
                    "Could not locate trusted N3XA python/ directory containing brain.py.",
                ));
            }
            for d in py_dirs.iter().rev() {
                path.insert(0, d.to_string_lossy().to_string())?;
            }

            let brain_module = py.import("brain")?;
            let brain_class = brain_module.getattr("N3xaBrain")?;
            let brain_obj = brain_class.call0()?;

            Ok(Brain {
                brain_obj: brain_obj.unbind(),
            })
        })
    }

    pub fn reload_rules(&self, rules_path: Option<&str>) -> PyResult<()> {
        Python::attach(|py| {
            self.brain_obj
                .call_method1(py, "reload_rules", (rules_path,))?;
            Ok(())
        })
    }

    pub fn predict(
        &self,
        features: HashMap<String, f64>,
        src_ip: &str,
    ) -> PyResult<PredictionResult> {
        Python::attach(|py| {
            let feat_dict = PyDict::new(py);
            for (k, v) in features {
                feat_dict.set_item(k, v)?;
            }

            let raw_res = self
                .brain_obj
                .call_method1(py, "predict", (feat_dict, src_ip))?;
            let bound = raw_res.into_bound(py);
            let result = bound.cast::<PyDict>()?;

            let label: String = result
                .get_item("label")?
                .ok_or_else(|| {
                    pyo3::exceptions::PyKeyError::new_err("Missing 'label' in predict result")
                })?
                .extract()?;
            let confidence: f64 = result
                .get_item("confidence")?
                .ok_or_else(|| {
                    pyo3::exceptions::PyKeyError::new_err("Missing 'confidence' in predict result")
                })?
                .extract()?;
            let anomaly_score: i32 = result
                .get_item("anomaly_score")?
                .ok_or_else(|| {
                    pyo3::exceptions::PyKeyError::new_err(
                        "Missing 'anomaly_score' in predict result",
                    )
                })?
                .extract()?;
            let behavioral_error: f64 = result
                .get_item("behavioral_error")?
                .ok_or_else(|| {
                    pyo3::exceptions::PyKeyError::new_err(
                        "Missing 'behavioral_error' in predict result",
                    )
                })?
                .extract()?;
            let triggered_rule_ids: Vec<String> = result
                .get_item("triggered_rule_ids")?
                .and_then(|v| v.extract().ok())
                .unwrap_or_default();
            let detection_method: String = result
                .get_item("detection_method")?
                .and_then(|v| v.extract().ok())
                .unwrap_or_else(|| "hybrid_rule_plus_ml".to_string());
            let classification_state: String = result
                .get_item("classification_state")?
                .and_then(|v| v.extract().ok())
                .unwrap_or_else(|| "BENIGN".to_string());
            let observed_evidence: String = result
                .get_item("observed_evidence")?
                .and_then(|v| v.extract().ok())
                .unwrap_or_default();
            let recommended_response: String = result
                .get_item("recommended_response")?
                .and_then(|v| v.extract().ok())
                .unwrap_or_else(|| "allow".to_string());

            Ok(PredictionResult {
                label,
                confidence,
                anomaly_score,
                behavioral_error,
                triggered_rule_ids,
                detection_method,
                classification_state,
                observed_evidence,
                recommended_response,
            })
        })
    }

    // Preserves the expanded explainable PyO3 call cleanly across Rust/Python boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn agent_evaluate(
        &self,
        ml_label: &str,
        ml_confidence: f64,
        anomaly_score: i32,
        behavioral_error: f64,
        zta_score: f64,
        vqs_confidence: f64,
        src_ip: &str,
        dst_ip: &str,
        dst_port: u16,
        triggered_rule_ids: &[String],
        detection_method: &str,
        classification_state: &str,
        observed_evidence: &str,
        recommended_response: &str,
    ) -> PyResult<AgentDecision> {
        Python::attach(|py| {
            let metrics = PyDict::new(py);
            metrics.set_item("ml_label", ml_label)?;
            metrics.set_item("ml_confidence", ml_confidence)?;
            metrics.set_item("anomaly_score", anomaly_score)?;
            metrics.set_item("behavioral_error", behavioral_error)?;
            metrics.set_item("zta_score", zta_score)?;
            metrics.set_item("vqs_confidence", vqs_confidence)?;
            metrics.set_item("src_ip", src_ip)?;
            metrics.set_item("dst_ip", dst_ip)?;
            metrics.set_item("dst_port", dst_port)?;
            metrics.set_item("triggered_rule_ids", triggered_rule_ids)?;
            metrics.set_item("detection_method", detection_method)?;
            metrics.set_item("classification_state", classification_state)?;
            metrics.set_item("observed_evidence", observed_evidence)?;
            metrics.set_item("recommended_response", recommended_response)?;

            let raw_res = self
                .brain_obj
                .call_method1(py, "agent_evaluate", (metrics,))?;
            let bound = raw_res.into_bound(py);
            let result = bound.cast::<PyDict>()?;

            let should_block: bool = result
                .get_item("should_block")?
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err("Missing 'should_block'"))?
                .extract()?;
            let confidence: f64 = result
                .get_item("confidence")?
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err("Missing 'confidence'"))?
                .extract()?;
            let reason: String = result
                .get_item("reason")?
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err("Missing 'reason'"))?
                .extract()?;
            let is_zero_day: bool = result
                .get_item("is_zero_day")?
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err("Missing 'is_zero_day'"))?
                .extract()?;
            let ret_method: String = result
                .get_item("detection_method")?
                .and_then(|v| v.extract().ok())
                .unwrap_or_else(|| detection_method.to_string());
            let ret_rules: Vec<String> = result
                .get_item("triggered_rule_ids")?
                .and_then(|v| v.extract().ok())
                .unwrap_or_else(|| triggered_rule_ids.to_vec());
            let ret_state: String = result
                .get_item("classification_state")?
                .and_then(|v| v.extract().ok())
                .unwrap_or_else(|| classification_state.to_string());
            let ret_resp: String = result
                .get_item("recommended_response")?
                .and_then(|v| v.extract().ok())
                .unwrap_or_else(|| recommended_response.to_string());

            Ok(AgentDecision {
                should_block,
                confidence,
                reason,
                is_zero_day,
                detection_method: ret_method,
                triggered_rule_ids: ret_rules,
                classification_state: ret_state,
                recommended_response: ret_resp,
            })
        })
    }

    /// Run admin session features through the Isolation Forest only (no XGBoost).
    pub fn predict_admin_session(
        &self,
        features: HashMap<String, f64>,
        session_id: &str,
    ) -> PyResult<PredictionResult> {
        Python::attach(|py| {
            let feat_dict = PyDict::new(py);
            for (k, v) in features {
                feat_dict.set_item(k, v)?;
            }

            let raw_res = self.brain_obj.call_method1(
                py,
                "predict_admin_session",
                (feat_dict, session_id),
            )?;
            let bound = raw_res.into_bound(py);
            let result = bound.cast::<PyDict>()?;

            let label: String = result
                .get_item("label")?
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err("Missing 'label'"))?
                .extract()?;
            let confidence: f64 = result
                .get_item("confidence")?
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err("Missing 'confidence'"))?
                .extract()?;
            let anomaly_score: i32 = result
                .get_item("anomaly_score")?
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err("Missing 'anomaly_score'"))?
                .extract()?;
            let behavioral_error: f64 = result
                .get_item("behavioral_error")?
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err("Missing 'behavioral_error'"))?
                .extract()?;

            Ok(PredictionResult {
                label,
                confidence,
                anomaly_score,
                behavioral_error,
                triggered_rule_ids: vec!["ML-IF-ADMIN-SESSION".to_string()],
                detection_method: "ml_admin_session_if".to_string(),
                classification_state: if anomaly_score == -1 {
                    "MALICIOUS".to_string()
                } else {
                    "BENIGN".to_string()
                },
                observed_evidence: format!("admin_session={}", session_id),
                recommended_response: if anomaly_score == -1 {
                    "alert".to_string()
                } else {
                    "allow".to_string()
                },
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn test_world_writable_directory_rejected_aud_v101_003() {
        use std::os::unix::fs::PermissionsExt;
        let dir = format!("target/test_world_writable_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(validate_trusted_dir_permissions(Path::new(&dir), false).is_err());

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(validate_trusted_dir_permissions(Path::new(&dir), true).is_err());
        assert!(validate_trusted_dir_permissions(Path::new(&dir), false).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
