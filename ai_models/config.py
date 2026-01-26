"""
Configuration for deep learning models.
Feature dimensions align with log schema: login, commands, file_access, network, privilege.
"""

# Sequence length (time steps) for LSTM/GRU
SEQ_LEN = 32

# Feature dimensions (one-hot / scaled)
NUM_LOGIN_BUCKETS = 24   # hour of day
NUM_CMD_IDS = 64        # hashed command vocabulary
NUM_FILE_IDS = 64       # file access patterns
NUM_NET_BUCKETS = 16    # upload/download buckets
NUM_PRIV_FLAGS = 4      # none, sudo, su, other

# Combined input size per time step
RAW_FEATURE_DIM = NUM_LOGIN_BUCKETS + NUM_CMD_IDS + NUM_FILE_IDS + NUM_NET_BUCKETS + NUM_PRIV_FLAGS  # 172

# Embedded / compressed dim for models
EMBED_DIM = 64
LSTM_HIDDEN = 128
LSTM_LAYERS = 2
AE_ENCODING_DIM = 32
AE_HIDDEN = [128, 64]

# Training
BATCH_SIZE = 64
EPOCHS = 50
LEARNING_RATE = 1e-3

# Paths
CHECKPOINT_DIR = "checkpoints"
LSTM_CKPT = "lstm_behavior.pt"
AE_CKPT = "autoencoder_anomaly.pt"
