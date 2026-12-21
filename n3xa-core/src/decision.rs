// NIST CVSS v3.1 Parameter Options
#[derive(Debug, Clone, Copy)]
pub enum AttackVector {
    Network,
    Adjacent,
    Local,
    Physical,
}

#[derive(Debug, Clone, Copy)]
pub enum AttackComplexity {
    Low,
    High,
}

#[derive(Debug, Clone, Copy)]
pub enum PrivilegesRequired {
    None,
    Low,
    High,
}

#[derive(Debug, Clone, Copy)]
pub enum UserInteraction {
    None,
    Required,
}

#[derive(Debug, Clone, Copy)]
pub enum Scope {
    Unchanged,
    Changed,
}

#[derive(Debug, Clone, Copy)]
pub enum ImpactLevel {
    None,
    Low,
    High,
}

pub struct CvssMetrics {
    pub av: AttackVector,
    pub ac: AttackComplexity,
    pub pr: PrivilegesRequired,
    pub ui: UserInteraction,
    pub scope: Scope,
    pub conf: ImpactLevel,
    pub integ: ImpactLevel,
    pub avail: ImpactLevel,
}

fn roundup1(value: f64) -> f64 {
    let multiplied = value * 10.0;
    let ceiled = multiplied.ceil();
    ceiled / 10.0
}

pub fn calculate_cvss_base_score(metrics: &CvssMetrics) -> f64 {
    let av_val = match metrics.av {
        AttackVector::Network => 0.85,
        AttackVector::Adjacent => 0.62,
        AttackVector::Local => 0.55,
        AttackVector::Physical => 0.20,
    };
    let ac_val = match metrics.ac {
        AttackComplexity::Low => 0.77,
        AttackComplexity::High => 0.44,
    };
    let pr_val = match metrics.pr {
        PrivilegesRequired::None => 0.85,
        PrivilegesRequired::Low => {
            if let Scope::Changed = metrics.scope {
                0.68
            } else {
                0.62
            }
        }
        PrivilegesRequired::High => {
            if let Scope::Changed = metrics.scope {
                0.50
            } else {
                0.27
            }
        }
    };
    let ui_val = match metrics.ui {
        UserInteraction::None => 0.85,
        UserInteraction::Required => 0.62,
    };
    let c_val = match metrics.conf {
        ImpactLevel::None => 0.0,
        ImpactLevel::Low => 0.22,
        ImpactLevel::High => 0.56,
    };
    let i_val = match metrics.integ {
        ImpactLevel::None => 0.0,
        ImpactLevel::Low => 0.22,
        ImpactLevel::High => 0.56,
    };
    let a_val = match metrics.avail {
        ImpactLevel::None => 0.0,
        ImpactLevel::Low => 0.22,
        ImpactLevel::High => 0.56,
    };

    let exploitability = 8.22 * av_val * ac_val * pr_val * ui_val;
    let isc_base = 1.0 - (1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val);

    let impact = match metrics.scope {
        Scope::Unchanged => 6.42 * isc_base,
        Scope::Changed => 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02f64).powi(15),
    };

    if isc_base <= 0.0 {
        0.0
    } else {
        match metrics.scope {
            Scope::Unchanged => {
                let score = impact + exploitability;
                roundup1(if score < 10.0 { score } else { 10.0 })
            }
            Scope::Changed => {
                let score = 1.08 * (impact + exploitability);
                roundup1(if score < 10.0 { score } else { 10.0 })
            }
        }
    }
}

pub struct DecisionEngine;

pub struct DecisionResult {
    pub confidence: f64,
    pub is_zero_day: bool,
    pub reason: String,
}

impl DecisionEngine {
    pub fn new() -> Self {
        DecisionEngine
    }

    pub fn evaluate(
        &self,
        w_xgb: f64,
        w_iso: i32,
        w_lstm: f64,
        src_ip: &str,
        attack_label: &str,
    ) -> DecisionResult {
        let is_anomaly = w_iso == -1 || w_lstm > 0.5;
        let is_zero_day = attack_label == "BENIGN" && is_anomaly;
        let xgb_certainty = if w_xgb.is_finite() && w_xgb > 0.0 {
            w_xgb.clamp(0.4, 1.0)
        } else {
            0.85
        };

        if attack_label != "BENIGN" {
            let metrics = if attack_label.contains("Web Attack") {
                CvssMetrics {
                    av: AttackVector::Network,
                    ac: AttackComplexity::High,
                    pr: PrivilegesRequired::High,
                    ui: UserInteraction::Required,
                    scope: Scope::Unchanged,
                    conf: ImpactLevel::Low,
                    integ: ImpactLevel::Low,
                    avail: ImpactLevel::None,
                }
            } else if attack_label.contains("DoS") || attack_label.contains("DDoS") {
                CvssMetrics {
                    av: AttackVector::Network,
                    ac: AttackComplexity::Low,
                    pr: PrivilegesRequired::None,
                    ui: UserInteraction::None,
                    scope: Scope::Unchanged,
                    conf: ImpactLevel::None,
                    integ: ImpactLevel::None,
                    avail: ImpactLevel::Low,
                }
            } else if attack_label == "Port Scan" || attack_label == "PortScan" {
                CvssMetrics {
                    av: AttackVector::Network,
                    ac: AttackComplexity::Low,
                    pr: PrivilegesRequired::None,
                    ui: UserInteraction::None,
                    scope: Scope::Unchanged,
                    conf: ImpactLevel::Low,
                    integ: ImpactLevel::Low,
                    avail: ImpactLevel::Low,
                }
            } else {
                CvssMetrics {
                    av: AttackVector::Network,
                    ac: AttackComplexity::Low,
                    pr: PrivilegesRequired::None,
                    ui: UserInteraction::None,
                    scope: Scope::Changed,
                    conf: ImpactLevel::High,
                    integ: ImpactLevel::High,
                    avail: ImpactLevel::High,
                }
            };

            let cvss_score = calculate_cvss_base_score(&metrics);
            // Weight CVSS severity by classifier certainty while keeping high-confidence threats decisive
            let certainty_factor = 0.75 + 0.25 * xgb_certainty;
            let confidence = (cvss_score * 10.0 * certainty_factor).clamp(0.0, 100.0);
            let reason = format!(
                "Signature threat '{}' detected from {} (NIST CVSS Score: {:.1}, Classifier: {:.1}%, Threat Level: {:.1}%)",
                attack_label, src_ip, cvss_score, xgb_certainty * 100.0, confidence
            );

            DecisionResult {
                confidence,
                is_zero_day,
                reason,
            }
        } else if is_anomaly {
            let severity = if w_lstm > 0.5 { w_lstm } else { 0.6 };

            let metrics = if severity > 0.8 {
                CvssMetrics {
                    av: AttackVector::Network,
                    ac: AttackComplexity::Low,
                    pr: PrivilegesRequired::None,
                    ui: UserInteraction::None,
                    scope: Scope::Changed,
                    conf: ImpactLevel::High,
                    integ: ImpactLevel::High,
                    avail: ImpactLevel::High,
                }
            } else if severity > 0.5 {
                CvssMetrics {
                    av: AttackVector::Network,
                    ac: AttackComplexity::Low,
                    pr: PrivilegesRequired::None,
                    ui: UserInteraction::None,
                    scope: Scope::Unchanged,
                    conf: ImpactLevel::Low,
                    integ: ImpactLevel::Low,
                    avail: ImpactLevel::Low,
                }
            } else {
                CvssMetrics {
                    av: AttackVector::Network,
                    ac: AttackComplexity::High,
                    pr: PrivilegesRequired::None,
                    ui: UserInteraction::None,
                    scope: Scope::Unchanged,
                    conf: ImpactLevel::Low,
                    integ: ImpactLevel::None,
                    avail: ImpactLevel::None,
                }
            };

            let cvss_score = calculate_cvss_base_score(&metrics);
            let confidence = cvss_score * 10.0;
            let reason = format!(
                "Zero-Day behavioral anomaly from {} (NIST CVSS Score: {:.1}, Threat Level: {:.1}%)",
                src_ip, cvss_score, confidence
            );

            DecisionResult {
                confidence,
                is_zero_day,
                reason,
            }
        } else {
            DecisionResult {
                confidence: 0.0,
                is_zero_day: false,
                reason: format!("Traffic from {} evaluated as normal", src_ip),
            }
        }
    }
}

impl Default for DecisionEngine {
    fn default() -> Self {
        Self::new()
    }
}
