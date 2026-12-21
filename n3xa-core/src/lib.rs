use pyo3::prelude::*;

pub mod admin_session;
pub mod auth;
pub mod bio_isolation;
pub mod brain;
pub mod capture;
pub mod decision;
pub mod flow;
pub mod ledger;
pub mod mitre;
pub mod rules;
pub mod safe_log;
pub mod security_acl;
pub mod server;
pub mod vqs;
pub mod zta;

#[pymodule]
fn n3xa_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<flow::FlowManager>()?;
    m.add_class::<flow::Flow>()?;
    m.add_class::<zta::ZtaScorer>()?;
    m.add_class::<bio_isolation::BioIsolation>()?;
    m.add_class::<vqs::VariationalQuantumSimulator>()?;
    m.add_class::<ledger::MerkleTreeLedger>()?;
    m.add_function(pyo3::wrap_pyfunction!(rules::verify_signed_ruleset_py, m)?)?;
    Ok(())
}

/// Register the in-process `n3xa_core` Python extension module before `Python::initialize()`.
pub fn register_embedded_python_module() {
    pyo3::append_to_inittab!(n3xa_core);
}

#[cfg(test)]
pub static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    #[test]
    fn it_works() {
        assert_eq!(2 + 2, 4);
    }
}
