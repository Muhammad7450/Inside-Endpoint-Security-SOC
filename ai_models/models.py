"""
Deep Learning Models for Insider Threat Detection
=================================================
- LSTM/GRU: Sequential user behavior (login, commands, file access, network, privilege).
- Autoencoder: Anomaly detection; learns normal behavior, high reconstruction error = threat.
- Optional: Lightweight transformer-style attention over sequences for explainability.

All models consume fixed-length sequences of feature vectors and output risk-related signals.
"""

import math
import torch
import torch.nn as nn
from typing import Tuple, Optional

# Import config; allow override via env
try:
    from ai_models.config import (
        RAW_FEATURE_DIM,
        EMBED_DIM,
        LSTM_HIDDEN,
        LSTM_LAYERS,
        AE_ENCODING_DIM,
        AE_HIDDEN,
    )
except Exception:
    RAW_FEATURE_DIM = 172
    EMBED_DIM = 64
    LSTM_HIDDEN = 128
    LSTM_LAYERS = 2
    AE_ENCODING_DIM = 32
    AE_HIDDEN = [128, 64]


class BehaviorLSTM(nn.Module):
    """
    LSTM for sequential user behavior. Input: (batch, seq_len, raw_feat_dim).
    Output: risk logit and hidden state for explainability (last step, optional attention).
    """

    def __init__(
        self,
        input_dim: int = RAW_FEATURE_DIM,
        hidden: int = LSTM_HIDDEN,
        num_layers: int = LSTM_LAYERS,
        dropout: float = 0.2,
    ):
        super().__init__()
        self.proj = nn.Linear(input_dim, EMBED_DIM)
        self.lstm = nn.LSTM(
            EMBED_DIM,
            hidden,
            num_layers,
            batch_first=True,
            dropout=dropout if num_layers > 1 else 0.0,
        )
        self.fc = nn.Sequential(
            nn.Linear(hidden, hidden // 2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden // 2, 1),
        )
        self.hidden_dim = hidden
        self.num_layers = num_layers

    def forward(
        self, x: torch.Tensor
    ) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        # x: (B, T, F)
        B, T, _ = x.shape
        h = self.proj(x)
        out, (hn, _) = self.lstm(h)
        # out: (B, T, H), hn: (num_layers, B, H)
        last_h = out[:, -1, :]
        logit = self.fc(last_h).squeeze(-1)
        return logit, out, hn


class BehaviorGRU(nn.Module):
    """
    GRU alternative to LSTM. Often faster; similar capacity for sequence modeling.
    """

    def __init__(
        self,
        input_dim: int = RAW_FEATURE_DIM,
        hidden: int = LSTM_HIDDEN,
        num_layers: int = LSTM_LAYERS,
        dropout: float = 0.2,
    ):
        super().__init__()
        self.proj = nn.Linear(input_dim, EMBED_DIM)
        self.gru = nn.GRU(
            EMBED_DIM,
            hidden,
            num_layers,
            batch_first=True,
            dropout=dropout if num_layers > 1 else 0.0,
        )
        self.fc = nn.Sequential(
            nn.Linear(hidden, hidden // 2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden // 2, 1),
        )
        self.hidden_dim = hidden

    def forward(
        self, x: torch.Tensor
    ) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        h = self.proj(x)
        out, hn = self.gru(h)
        last_h = out[:, -1, :]
        logit = self.fc(last_h).squeeze(-1)
        return logit, out, hn


class AnomalyAutoencoder(nn.Module):
    """
    Autoencoder for anomaly detection. Encodes sequences to a bottleneck;
    high reconstruction error indicates deviation from learned "normal" behavior.
    """

    def __init__(
        self,
        input_dim: int = RAW_FEATURE_DIM,
        encoding_dim: int = AE_ENCODING_DIM,
        hidden: list = AE_HIDDEN,
    ):
        super().__init__()
        dims = [input_dim] + hidden + [encoding_dim]
        enc_layers = []
        for i in range(len(dims) - 1):
            enc_layers.append(nn.Linear(dims[i], dims[i + 1]))
            enc_layers.append(nn.ReLU())
            if dims[i + 1] > 1:
                enc_layers.append(nn.BatchNorm1d(dims[i + 1]))
        self.encoder = nn.Sequential(*enc_layers)

        dec_dims = [encoding_dim] + list(reversed(hidden)) + [input_dim]
        dec_layers = []
        for i in range(len(dec_dims) - 1):
            dec_layers.append(nn.Linear(dec_dims[i], dec_dims[i + 1]))
            if i < len(dec_dims) - 2:
                dec_layers.append(nn.ReLU())
        self.decoder = nn.Sequential(*dec_layers)

        self.encoding_dim = encoding_dim

    def encode(self, x: torch.Tensor) -> torch.Tensor:
        # Flatten (B, T, F) -> (B, T*F) for FC AE; or use per-timestep encoder.
        # We use per-timestep: (B, T, F) -> (B*T, F), encode -> (B*T, E), then (B, T, E)
        B, T, F = x.shape
        flat = x.view(B * T, F)
        z = self.encoder(flat)
        return z.view(B, T, -1)

    def decode(self, z: torch.Tensor) -> torch.Tensor:
        B, T, E = z.shape
        flat = z.view(B * T, E)
        recon = self.decoder(flat)
        return recon.view(B, T, -1)

    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        z = self.encode(x)
        recon = self.decode(z)
        return recon, z


class SequenceTransformerBlock(nn.Module):
    """
    Lightweight transformer block for sequence modeling. Used for optional
    transformer-based behavior analysis and attention-based explainability.
    """

    def __init__(
        self,
        d_model: int = EMBED_DIM,
        nhead: int = 4,
        dim_feedforward: int = 256,
        dropout: float = 0.1,
    ):
        super().__init__()
        self.self_attn = nn.MultiheadAttention(d_model, nhead, dropout=dropout, batch_first=True)
        self.ff = nn.Sequential(
            nn.Linear(d_model, dim_feedforward),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(dim_feedforward, d_model),
        )
        self.norm1 = nn.LayerNorm(d_model)
        self.norm2 = nn.LayerNorm(d_model)
        self.dropout = nn.Dropout(dropout)

    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        # x: (B, T, D)
        attn_out, attn_weights = self.self_attn(x, x, x)
        x = self.norm1(x + self.dropout(attn_out))
        x = self.norm2(x + self.dropout(self.ff(x)))
        return x, attn_weights


class TransformerBehaviorModel(nn.Module):
    """
    Optional transformer-based behavior model. Uses stacked transformer blocks
    and CLS-style output for risk prediction. Attention weights support explainability.
    """

    def __init__(
        self,
        input_dim: int = RAW_FEATURE_DIM,
        d_model: int = EMBED_DIM,
        nhead: int = 4,
        num_layers: int = 2,
        dim_feedforward: int = 256,
        dropout: float = 0.1,
    ):
        super().__init__()
        self.proj = nn.Linear(input_dim, d_model)
        self.pos = nn.Parameter(torch.randn(1, 64, d_model) * 0.02)
        self.blocks = nn.ModuleList([
            SequenceTransformerBlock(d_model, nhead, dim_feedforward, dropout)
            for _ in range(num_layers)
        ])
        self.fc = nn.Sequential(
            nn.Linear(d_model, d_model // 2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(d_model // 2, 1),
        )
        self.d_model = d_model

    def forward(
        self, x: torch.Tensor
    ) -> Tuple[torch.Tensor, torch.Tensor, Optional[torch.Tensor]]:
        B, T, _ = x.shape
        h = self.proj(x) + self.pos[:, :T, :]
        attn_weights_list = []
        for blk in self.blocks:
            h, aw = blk(h)
            attn_weights_list.append(aw)
        last = h[:, -1, :]
        logit = self.fc(last).squeeze(-1)
        attn = attn_weights_list[-1] if attn_weights_list else None
        return logit, h, attn
