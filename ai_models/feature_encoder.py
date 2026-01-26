"""
Feature encoding for insider threat models.
Maps raw log events to fixed-size vectors: login buckets, command IDs, file IDs,
network buckets, privilege flags. Used by both training and inference.
"""

import hashlib
import numpy as np
from typing import List, Dict, Any, Optional

try:
    from ai_models.config import (
        NUM_LOGIN_BUCKETS,
        NUM_CMD_IDS,
        NUM_FILE_IDS,
        NUM_NET_BUCKETS,
        NUM_PRIV_FLAGS,
        RAW_FEATURE_DIM,
        SEQ_LEN,
    )
except Exception:
    NUM_LOGIN_BUCKETS = 24
    NUM_CMD_IDS = 64
    NUM_FILE_IDS = 64
    NUM_NET_BUCKETS = 16
    NUM_PRIV_FLAGS = 4
    RAW_FEATURE_DIM = 24 + 64 + 64 + 16 + 4
    SEQ_LEN = 32


def _hash_bucket(s: str, n: int) -> int:
    h = int(hashlib.sha256(s.encode()).hexdigest(), 16)
    return h % n


def _hour_bucket(ts: Optional[str], hour: Optional[int]) -> int:
    if hour is not None and 0 <= hour < 24:
        return hour
    # fallback: fake midnight
    return 0


def _priv_flag(evt: Dict[str, Any]) -> int:
    cmd = (evt.get("command") or evt.get("cmd") or "").lower()
    if "sudo" in cmd or evt.get("privilege_escalation"):
        return 1
    if "su " in cmd or "su\n" in cmd:
        return 2
    if evt.get("root_access"):
        return 3
    return 0


def event_to_vector(evt: Dict[str, Any]) -> np.ndarray:
    """
    Single log event -> raw feature vector of size RAW_FEATURE_DIM.
    """
    vec = np.zeros(RAW_FEATURE_DIM, dtype=np.float32)
    o = 0

    # Login bucket (hour)
    hour = evt.get("hour")
    if hour is None and evt.get("timestamp"):
        try:
            from datetime import datetime
            ts = evt["timestamp"]
            if isinstance(ts, str) and "T" in ts:
                hour = datetime.fromisoformat(ts.replace("Z", "+00:00")).hour
            else:
                hour = 0
        except Exception:
            hour = 0
    hb = _hour_bucket(evt.get("timestamp"), hour)
    vec[o + hb] = 1.0
    o += NUM_LOGIN_BUCKETS

    # Command ID
    cmd = evt.get("command") or evt.get("cmd") or "unknown"
    cid = _hash_bucket(str(cmd), NUM_CMD_IDS)
    vec[o + cid] = 1.0
    o += NUM_CMD_IDS

    # File access pattern
    fp = evt.get("file_path") or evt.get("path") or "none"
    fid = _hash_bucket(str(fp), NUM_FILE_IDS)
    vec[o + fid] = 1.0
    o += NUM_FILE_IDS

    # Network: upload/download buckets (normalized 0..1 then bucketed)
    up = max(0, float(evt.get("bytes_uploaded") or evt.get("upload_bytes") or 0))
    down = max(0, float(evt.get("bytes_downloaded") or evt.get("download_bytes") or 0))
    total = up + down
    if total > 0:
        up_ratio = up / (up + down)
    else:
        up_ratio = 0.5
    # Simple bucket: 0..1 -> 0..NUM_NET_BUCKETS-1
    nb = min(NUM_NET_BUCKETS - 1, int(up_ratio * NUM_NET_BUCKETS))
    vec[o + nb] = 1.0
    o += NUM_NET_BUCKETS

    # Privilege
    pf = _priv_flag(evt)
    vec[o + pf] = 1.0
    o += NUM_PRIV_FLAGS

    return vec


def events_to_sequence(events: List[Dict[str, Any]], seq_len: int = SEQ_LEN) -> np.ndarray:
    """
    List of log events -> (seq_len, RAW_FEATURE_DIM). Right-aligned (last event = last step).
    """
    vecs = [event_to_vector(e) for e in events]
    if len(vecs) > seq_len:
        vecs = vecs[-seq_len:]
    pad = seq_len - len(vecs)
    if pad > 0:
        vecs = [np.zeros(RAW_FEATURE_DIM, dtype=np.float32)] * pad + vecs
    return np.stack(vecs, axis=0)


def normalize_sequence(seq: np.ndarray) -> np.ndarray:
    """Optional normalization; currently identity."""
    return seq.astype(np.float32)
