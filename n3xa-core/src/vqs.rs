use pyo3::prelude::*;
use std::f64::consts::PI;

#[pyclass]
pub struct VariationalQuantumSimulator {}

#[pymethods]
impl VariationalQuantumSimulator {
    #[new]
    pub fn new() -> Self {
        VariationalQuantumSimulator {}
    }

    pub fn generate_confidence(&self, duration: f64, packet_rate: f64, ml_score: f64) -> f64 {
        // Reject non-finite inputs (NaN, Inf) safely without panicking
        if !duration.is_finite() || !packet_rate.is_finite() || !ml_score.is_finite() {
            eprintln!(
                "[⚠️] VQS: Non-finite inputs detected (duration: {}, packet_rate: {}, ml_score: {}). Safely returning 0.0",
                duration, packet_rate, ml_score
            );
            return 0.0;
        }

        let duration = duration.max(0.0);
        let packet_rate = packet_rate.max(0.0);
        let ml_score = ml_score.clamp(0.0, 1.0);

        let mut state = [1.0, 0.0, 0.0, 0.0];

        let mut theta_1 = (duration % 100.0) / 100.0 * PI;
        let mut theta_2 = (packet_rate % 1000.0) / 1000.0 * PI;

        if ml_score > 0.05 {
            // Apply quantum excitation phase based on threat probability
            theta_1 += ml_score * PI * 0.5;
            theta_2 += ml_score * PI * 0.5;
        }

        let cos1 = (theta_1 / 2.0).cos();
        let sin1 = (theta_1 / 2.0).sin();
        let new_0 = state[0] * cos1 - state[2] * sin1;
        let new_2 = state[0] * sin1 + state[2] * cos1;
        state[0] = new_0;
        state[2] = new_2;

        let cos2 = (theta_2 / 2.0).cos();
        let sin2 = (theta_2 / 2.0).sin();
        let new_0_again = state[0] * cos2 - state[1] * sin2;
        let new_1 = state[0] * sin2 + state[1] * cos2;
        state[0] = new_0_again;
        state[1] = new_1;

        // Entangle using CNOT
        state.swap(2, 3);

        let prob_11 = state[3].powi(2);

        // Blend quantum measurement with classical ML score for Confidence (80/20 split)
        let confidence = (ml_score * 0.8) + (prob_11 * 0.2);

        if !confidence.is_finite() {
            return 0.0;
        }

        confidence.clamp(0.0, 1.0)
    }
}

impl Default for VariationalQuantumSimulator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vqs_normal_finite_range() {
        let vqs = VariationalQuantumSimulator::new();
        let conf = vqs.generate_confidence(12.5, 45.0, 0.85);
        assert!(conf.is_finite());
        assert!((0.0..=1.0).contains(&conf));
    }

    #[test]
    fn test_vqs_nan_inputs_sec18() {
        let vqs = VariationalQuantumSimulator::new();
        assert_eq!(vqs.generate_confidence(f64::NAN, 100.0, 0.5), 0.0);
        assert_eq!(vqs.generate_confidence(10.0, f64::NAN, 0.5), 0.0);
        assert_eq!(vqs.generate_confidence(10.0, 100.0, f64::NAN), 0.0);
        assert_eq!(vqs.generate_confidence(f64::NAN, f64::NAN, f64::NAN), 0.0);
    }

    #[test]
    fn test_vqs_infinity_inputs_sec18() {
        let vqs = VariationalQuantumSimulator::new();
        assert_eq!(vqs.generate_confidence(f64::INFINITY, 100.0, 0.5), 0.0);
        assert_eq!(vqs.generate_confidence(10.0, f64::INFINITY, 0.5), 0.0);
        assert_eq!(vqs.generate_confidence(10.0, 100.0, f64::INFINITY), 0.0);
        assert_eq!(vqs.generate_confidence(f64::NEG_INFINITY, 100.0, 0.5), 0.0);
        assert_eq!(vqs.generate_confidence(10.0, f64::NEG_INFINITY, 0.5), 0.0);
        assert_eq!(vqs.generate_confidence(10.0, 100.0, f64::NEG_INFINITY), 0.0);
    }

    #[test]
    fn test_vqs_negative_and_out_of_bounds_inputs() {
        let vqs = VariationalQuantumSimulator::new();
        let conf = vqs.generate_confidence(-50.0, -100.0, -0.5);
        assert!(conf.is_finite());
        assert!((0.0..=1.0).contains(&conf));

        let conf_high = vqs.generate_confidence(10.0, 100.0, 5.0);
        assert!(conf_high.is_finite());
        assert!((0.0..=1.0).contains(&conf_high));
    }
}
