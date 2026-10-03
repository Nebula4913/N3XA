use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::collections::HashMap;

pub struct Brain {
    brain_obj: PyObject,
}

#[derive(Debug, Clone)]
pub struct PredictionResult {
    pub label: String,
    pub confidence: f64,
    pub anomaly_score: i32,
    pub behavioral_error: f64,
}

impl Brain {
    pub fn new() -> PyResult<Self> {
        pyo3::prepare_freethreaded_python();

        Python::with_gil(|py| {
            let sys = py.import("sys")?;
            let path: &pyo3::types::PyList = sys.getattr("path")?.downcast()?;

            // Secure module path resolution: prioritize explicit trusted Python directory
            if let Ok(custom_dir) = std::env::var("N3XA_PYTHON_DIR") {
                path.insert(0, custom_dir)?;
            }
            path.insert(0, "python")?;
            path.insert(0, "n3xa-core/python")?;

            let brain_module = py.import("brain")?;
            let brain_class = brain_module.getattr("N3xaBrain")?;
            let brain_obj = brain_class.call0()?;

            Ok(Brain {
                brain_obj: brain_obj.into(),
            })
        })
    }

    pub fn predict(&self, features: HashMap<String, f64>, src_ip: &str) -> PyResult<PredictionResult> {
        Python::with_gil(|py| {
            let feat_dict = PyDict::new(py);
            for (k, v) in features {
                feat_dict.set_item(k, v)?;
            }

            let result: &PyDict = self.brain_obj
                .call_method1(py, "predict", (feat_dict, src_ip))?
                .into_ref(py)
                .downcast()?;

            let label: String = result.get_item("label")?.unwrap().extract()?;
            let confidence: f64 = result.get_item("confidence")?.unwrap().extract()?;
            let anomaly_score: i32 = result.get_item("anomaly_score")?.unwrap().extract()?;
            let behavioral_error: f64 = result.get_item("behavioral_error")?.unwrap().extract()?;

            Ok(PredictionResult {
                label,
                confidence,
                anomaly_score,
                behavioral_error,
            })
        })
    }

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
    ) -> PyResult<AgentDecision> {
        Python::with_gil(|py| {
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

            let result: &PyDict = self.brain_obj
                .call_method1(py, "agent_evaluate", (metrics,))?
                .into_ref(py)
                .downcast()?;

            let should_block: bool = result.get_item("should_block")?.unwrap().extract()?;
            let confidence: f64 = result.get_item("confidence")?.unwrap().extract()?;
            let reason: String = result.get_item("reason")?.unwrap().extract()?;
            let is_zero_day: bool = result.get_item("is_zero_day")?.unwrap().extract()?;

            Ok(AgentDecision {
                should_block,
                confidence,
                reason,
                is_zero_day,
            })
        })
    }

    /// Run admin session features through the Isolation Forest only (no XGBoost).
    /// Maps the same 5-feature vector used for network traffic to admin behavior.
    pub fn predict_admin_session(&self, features: HashMap<String, f64>, session_id: &str) -> PyResult<PredictionResult> {
        Python::with_gil(|py| {
            let feat_dict = PyDict::new(py);
            for (k, v) in features {
                feat_dict.set_item(k, v)?;
            }

            let result: &PyDict = self.brain_obj
                .call_method1(py, "predict_admin_session", (feat_dict, session_id))?
                .into_ref(py)
                .downcast()?;

            let label: String = result.get_item("label")?.unwrap().extract()?;
            let confidence: f64 = result.get_item("confidence")?.unwrap().extract()?;
            let anomaly_score: i32 = result.get_item("anomaly_score")?.unwrap().extract()?;
            let behavioral_error: f64 = result.get_item("behavioral_error")?.unwrap().extract()?;

            Ok(PredictionResult {
                label,
                confidence,
                anomaly_score,
                behavioral_error,
            })
        })
    }
}

#[derive(Debug, Clone)]
pub struct AgentDecision {
    pub should_block: bool,
    pub confidence: f64,
    pub reason: String,
    pub is_zero_day: bool,
}
