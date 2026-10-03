use pyo3::prelude::*;

pub mod flow;
pub mod zta;
pub mod bio_isolation;
pub mod vqs;
pub mod ledger;
pub mod mitre;
pub mod decision;
pub mod brain;
pub mod capture;
pub mod server;
pub mod auth;
pub mod admin_session;

#[pymodule]
fn n3xa_core(_py: Python, m: &PyModule) -> PyResult<()> {
    m.add_class::<flow::FlowManager>()?;
    m.add_class::<flow::Flow>()?;
    m.add_class::<zta::ZtaScorer>()?;
    m.add_class::<bio_isolation::BioIsolation>()?;
    m.add_class::<vqs::VariationalQuantumSimulator>()?;
    m.add_class::<ledger::MerkleTreeLedger>()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        assert_eq!(2 + 2, 4);
    }
}
