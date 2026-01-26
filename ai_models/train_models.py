"""
Train LSTM (or GRU) and Autoencoder for insider threat detection.
Uses synthetic "normal" behavior; in production, train on real benign logs.
Saves checkpoints to ai_models/checkpoints/ for backend inference.
"""

import os
import json
import argparse
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

# Add project root for imports
import sys
_current_dir = os.path.dirname(os.path.abspath(__file__))
_project_root = os.path.dirname(_current_dir)  # Go up one level from ai_models/
sys.path.insert(0, _project_root)

from ai_models.config import (
    SEQ_LEN,
    RAW_FEATURE_DIM,
    BATCH_SIZE,
    EPOCHS,
    LEARNING_RATE,
    CHECKPOINT_DIR,
    LSTM_CKPT,
    AE_CKPT,
)
from ai_models.models import BehaviorLSTM, BehaviorGRU, AnomalyAutoencoder
from ai_models.feature_encoder import events_to_sequence, event_to_vector


def _synthetic_normal_events(n_samples: int, seq_len: int) -> np.ndarray:
    """Generate synthetic normal behavior sequences for training."""
    np.random.seed(42)
    X = []
    for _ in range(n_samples):
        events = []
        hour = np.random.randint(8, 18)  # work hours
        for _ in range(seq_len):
            evt = {
                "hour": (hour + np.random.randint(-1, 2)) % 24,
                "command": f"cmd_{np.random.randint(0, 20)}",
                "file_path": f"/home/user/file_{np.random.randint(0, 30)}",
                "bytes_uploaded": np.random.randint(0, 1000),
                "bytes_downloaded": np.random.randint(0, 5000),
                "privilege_escalation": False,
            }
            events.append(evt)
        seq = events_to_sequence(events, seq_len)
        X.append(seq)
    return np.stack(X, axis=0).astype(np.float32)


def train_lstm(
    device: torch.device,
    out_dir: str,
    use_gru: bool = False,
) -> str:
    """Train LSTM/GRU for behavior scoring. We use negative log-likelihood on 'normal' class (target 0)."""
    X = _synthetic_normal_events(2000, SEQ_LEN)
    dataset = TensorDataset(torch.from_numpy(X))
    loader = DataLoader(dataset, batch_size=BATCH_SIZE, shuffle=True, drop_last=True)

    model = BehaviorGRU() if use_gru else BehaviorLSTM()
    model = model.to(device)
    opt = torch.optim.Adam(model.parameters(), lr=LEARNING_RATE)
    # Binary: normal=0, threat=1. We train on normal only -> model should output low logit.
    criterion = nn.BCEWithLogitsLoss()

    for ep in range(EPOCHS):
        model.train()
        total_loss = 0.0
        for (x,) in loader:
            x = x.to(device)
            opt.zero_grad()
            logit, _, _ = model(x)
            target = torch.zeros_like(logit, device=device)  # normal
            loss = criterion(logit, target)
            loss.backward()
            opt.step()
            total_loss += loss.item()
        if (ep + 1) % 10 == 0:
            print(f"LSTM/GRU epoch {ep+1}/{EPOCHS} loss={total_loss/len(loader):.4f}")

    ckpt_path = os.path.join(out_dir, "gru_behavior.pt" if use_gru else LSTM_CKPT)
    torch.save({
        "model_state": model.state_dict(),
        "config": {"use_gru": use_gru, "input_dim": RAW_FEATURE_DIM, "seq_len": SEQ_LEN},
    }, ckpt_path)
    print(f"Saved {ckpt_path}")
    return ckpt_path


def train_autoencoder(device: torch.device, out_dir: str) -> str:
    """Train Autoencoder on normal sequences. Reconstruction error → anomaly score."""
    X = _synthetic_normal_events(2000, SEQ_LEN)
    dataset = TensorDataset(torch.from_numpy(X))
    loader = DataLoader(dataset, batch_size=BATCH_SIZE, shuffle=True, drop_last=True)

    model = AnomalyAutoencoder()
    model = model.to(device)
    opt = torch.optim.Adam(model.parameters(), lr=LEARNING_RATE)

    for ep in range(EPOCHS):
        model.train()
        total_loss = 0.0
        for (x,) in loader:
            x = x.to(device)
            opt.zero_grad()
            recon, _ = model(x)
            loss = nn.functional.mse_loss(recon, x)
            loss.backward()
            opt.step()
            total_loss += loss.item()
        if (ep + 1) % 10 == 0:
            print(f"AE epoch {ep+1}/{EPOCHS} loss={total_loss/len(loader):.6f}")

    ckpt_path = os.path.join(out_dir, AE_CKPT)
    torch.save({
        "model_state": model.state_dict(),
        "config": {"input_dim": RAW_FEATURE_DIM, "seq_len": SEQ_LEN},
    }, ckpt_path)
    print(f"Saved {ckpt_path}")
    return ckpt_path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default=CHECKPOINT_DIR)
    parser.add_argument("--use-gru", action="store_true")
    parser.add_argument("--device", default="cuda" if torch.cuda.is_available() else "cpu")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    device = torch.device(args.device)

    train_lstm(device, args.out_dir, use_gru=args.use_gru)
    train_autoencoder(device, args.out_dir)
    print("Training complete. Use checkpoints with backend inference.")


if __name__ == "__main__":
    main()
