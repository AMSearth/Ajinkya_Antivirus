use av_core::{AvError, Result, RiskFactor, ThreatVerdict};
use av_pe::{PeFeatures, FEATURE_COUNT};
use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::Tensor;
use std::path::Path;

pub struct MlClassifier {
    _env: ort::environment::Environment,
    session: Session,
}

#[derive(Debug, Clone)]
pub struct MlPrediction {
    pub probability: f32,
    pub verdict: ThreatVerdict,
    pub risk_factors: Vec<RiskFactor>,
}

impl MlClassifier {
    pub fn from_model_path(model_path: &Path) -> Result<Self> {
        let env = ort::init()
            .build()
            .map_err(|e| AvError::Ml(e.to_string()))?;
        let session = Session::builder(&env)
            .map_err(|e| AvError::Ml(e.to_string()))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| AvError::Ml(e.to_string()))?
            .with_intra_threads(2)
            .map_err(|e| AvError::Ml(e.to_string()))?
            .commit_from_file(model_path)
            .map_err(|e| AvError::Ml(format!("Failed to load ONNX model {}: {e}", model_path.display())))?;

        Ok(Self { _env: env, session })
    }

    pub fn predict(
        &mut self,
        features: &PeFeatures,
        suspicious_threshold: f32,
        malicious_threshold: f32,
    ) -> Result<MlPrediction> {
        let input_tensor = Tensor::from_array((vec![1usize, FEATURE_COUNT], features.vector.to_vec()))
            .map_err(|e| AvError::Ml(e.to_string()))?;

        let outputs = self
            .session
            .run(ort::inputs![input_tensor])
            .map_err(|e| AvError::Ml(e.to_string()))?;

        // LightGBM ONNX with zipmap=False outputs [label, probabilities(N, 2)]
        let prob = if outputs.len() >= 2 {
            let (_shape, data) = outputs[1]
                .try_extract_tensor::<f32>()
                .map_err(|e| AvError::Ml(e.to_string()))?;
            // Index 1 is P(malicious)
            data.get(1).copied().unwrap_or(0.0).clamp(0.0, 1.0)
        } else {
            let (_shape, data) = outputs[0]
                .try_extract_tensor::<i64>()
                .map_err(|e| AvError::Ml(e.to_string()))?;
            if data.first().copied().unwrap_or(0) == 1 {
                0.95
            } else {
                0.05
            }
        };

        let verdict = if prob >= malicious_threshold {
            ThreatVerdict::Malicious
        } else if prob >= suspicious_threshold {
            ThreatVerdict::Suspicious
        } else {
            ThreatVerdict::Clean
        };

        Ok(MlPrediction {
            probability: prob,
            verdict,
            risk_factors: features.explain_risks(),
        })
    }
}
