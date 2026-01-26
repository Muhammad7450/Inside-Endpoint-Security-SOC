"""
AI inference service: loads LSTM + Autoencoder checkpoints, runs inference on log sequences,
produces risk score (0–100), severity, and explainable reasons. Used by REST and WebSocket handlers.
"""

from __future__ import annotations

import os
import sys
from typing import List, Dict, Any, Optional, Tuple

import numpy as np
import torch

# Ensure app root (backend parent or /app) in path for ai_models
ROOT = os.path.dirname(os.path.abspath(__file__))
APP_ROOT = os.path.dirname(ROOT) if os.path.basename(ROOT) == "backend" else ROOT
if APP_ROOT not in sys.path:
    sys.path.insert(0, APP_ROOT)

from config import get_settings
from schemas import LogEvent, RiskResult, Severity

try:
    from ai_models.feature_encoder import events_to_sequence
    from ai_models.models import BehaviorLSTM, BehaviorGRU, AnomalyAutoencoder
    from ai_models.config import RAW_FEATURE_DIM, SEQ_LEN, LSTM_CKPT, AE_CKPT
except Exception:
    events_to_sequence = None
    BehaviorLSTM = BehaviorGRU = AnomalyAutoencoder = None
    RAW_FEATURE_DIM = 172
    SEQ_LEN = 32
    LSTM_CKPT = "lstm_behavior.pt"
    AE_CKPT = "autoencoder_anomaly.pt"


def _evt_from_schema(e: LogEvent) -> Dict[str, Any]:
    return {
        "timestamp": e.timestamp,
        "hour": e.hour,
        "command": e.command or e.cmd,
        "file_path": e.file_path or e.path,
        "bytes_uploaded": e.bytes_uploaded or e.upload_bytes,
        "bytes_downloaded": e.bytes_downloaded or e.download_bytes,
        "privilege_escalation": e.privilege_escalation,
        "root_access": e.root_access,
    }


def _explain(
    risk: float,
    lstm_logit: Optional[float],
    ae_error: Optional[float],
    events: List[Dict],
) -> List[str]:
    """Generate explainable reasons for risk score."""
    reasons = []
    if risk >= 70:
        reasons.append("High deviation from learned normal behavior (LSTM + Autoencoder).")
    elif risk >= 40:
        reasons.append("Moderate behavioral anomaly detected.")
    if ae_error is not None and ae_error > 0.5:
        reasons.append("Unusual sequence pattern (elevated reconstruction error).")
    if lstm_logit is not None and lstm_logit > 0.5:
        reasons.append("Sequence classifier indicates threat-like behavior.")
    # Heuristics from last few events
    for e in events[-5:]:
        if e.get("privilege_escalation"):
            reasons.append("Privilege escalation attempt observed.")
            break
        if (e.get("bytes_uploaded") or 0) > 10_000_000:
            reasons.append("Large upload volume (potential exfiltration).")
            break
    # Login hour
    hours = [x.get("hour") for x in events if x.get("hour") is not None]
    if hours and (min(hours) < 6 or max(hours) > 22):
        reasons.append("Activity outside typical work hours.")
    if not reasons:
        reasons.append("Low-risk baseline; no significant anomalies.")
    return reasons


def _score_to_severity(score: float) -> Severity:
    if score >= 70:
        return Severity.CRITICAL
    if score >= 40:
        return Severity.MEDIUM
    return Severity.LOW


class InferenceEngine:
    def __init__(self, model_path: Optional[str] = None):
        self.model_path = model_path or get_settings().model_path
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.lstm: Optional[torch.nn.Module] = None
        self.ae: Optional[torch.nn.Module] = None
        self._load()

    def _load(self) -> None:
        lstm_path = os.path.join(self.model_path, LSTM_CKPT)
        ae_path = os.path.join(self.model_path, AE_CKPT)
        if os.path.isfile(lstm_path) and BehaviorLSTM is not None:
            ckpt = torch.load(lstm_path, map_location=self.device, weights_only=True)
            cfg = ckpt.get("config", {})
            use_gru = cfg.get("use_gru", False)
            self.lstm = (BehaviorGRU if use_gru else BehaviorLSTM)()
            self.lstm.load_state_dict(ckpt["model_state"])
            self.lstm.to(self.device)
            self.lstm.eval()
        if os.path.isfile(ae_path) and AnomalyAutoencoder is not None:
            ckpt = torch.load(ae_path, map_location=self.device, weights_only=True)
            self.ae = AnomalyAutoencoder()
            self.ae.load_state_dict(ckpt["model_state"])
            self.ae.to(self.device)
            self.ae.eval()

    def run(
        self,
        events: List[LogEvent],
    ) -> RiskResult:
        """Run inference on a sequence of log events; return risk score, severity, reasons."""
        if not events:
            return RiskResult(
                risk_score=0.0,
                severity=Severity.LOW,
                is_threat=False,
                reasons=["No events to analyze."],
            )
        raw = [_evt_from_schema(e) for e in events]
        if events_to_sequence is None:
            return RiskResult(
                risk_score=0.0,
                severity=Severity.LOW,
                is_threat=False,
                reasons=["AI models not available; install ai_models and train."],
            )
        seq = events_to_sequence(raw, SEQ_LEN)
        x = torch.from_numpy(seq).float().unsqueeze(0).to(self.device)  # (1, T, F)

        lstm_logit: Optional[float] = None
        ae_error: Optional[float] = None
        model_scores: Dict[str, float] = {}

        with torch.no_grad():
            if self.lstm is not None:
                logit, _, _ = self.lstm(x)
                lstm_logit = torch.sigmoid(logit).item()
                model_scores["lstm"] = lstm_logit
            if self.ae is not None:
                recon, _ = self.ae(x)
                err = torch.nn.functional.mse_loss(recon, x).item()
                ae_error = err
                model_scores["ae_reconstruction_error"] = err
                # Map error to 0–1-ish score; scale by reasonable factor
                ae_score = min(1.0, err * 2.0)
                model_scores["ae_anomaly"] = ae_score

        # Combined risk 0–100: blend LSTM prob and AE anomaly
        if lstm_logit is not None and ae_error is not None:
            risk = 100.0 * (0.6 * lstm_logit + 0.4 * min(1.0, ae_error * 2.0))
        elif lstm_logit is not None:
            risk = 100.0 * lstm_logit
        elif ae_error is not None:
            risk = 100.0 * min(1.0, ae_error * 2.0)
        else:
            risk = 0.0
        risk = max(0.0, min(100.0, risk))

        # Boost risk based on heuristics (privilege escalation, large uploads, off-hours)
        heuristic_boost = 0.0
        for e in raw[-5:]:
            if e.get("privilege_escalation") or e.get("root_access"):
                heuristic_boost += 25.0
                break
        for e in raw[-5:]:
            if (e.get("bytes_uploaded") or 0) > 10_000_000:
                heuristic_boost += 20.0
                break
        hours = [x.get("hour") for x in raw if x.get("hour") is not None]
        if hours and (min(hours) < 6 or max(hours) > 22):
            heuristic_boost += 10.0
        
        risk = min(100.0, risk + heuristic_boost)
        
        severity = _score_to_severity(risk)
        reasons = _explain(risk, lstm_logit, ae_error, raw)
        return RiskResult(
            risk_score=round(risk, 2),
            severity=severity,
            is_threat=risk >= 40,
            reasons=reasons,
            model_scores=model_scores if model_scores else None,
        )


_engine: Optional[InferenceEngine] = None


def get_inference_engine() -> InferenceEngine:
    global _engine
    if _engine is None:
        _engine = InferenceEngine()
    return _engine
