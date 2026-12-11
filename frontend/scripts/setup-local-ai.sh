#!/usr/bin/env bash
# Reproducible USD 0 Local AI Risk Sentinel Setup (QA008-06 / RUN009)
# Certified model: Qwen2.5-1.5B-Instruct-Q4_K_M (Apache-2.0)
# Official source: https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF
# Verified SHA-256: 6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e
#
# Never commits 1.12 GB model weights to Git. Binds strictly to 127.0.0.1 loopback.
set -euo pipefail

INSTALL_DIR="${AI_TOOLS_DIR:-$HOME/devex-hackathon-2026/.tools/llama-cpp}"
BIN_DIR="$INSTALL_DIR/bin"
MODEL_DIR="$INSTALL_DIR/models"
MODEL_FILE="$MODEL_DIR/qwen2.5-1.5b-instruct-q4_k_m.gguf"
EXPECTED_SHA256="6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"
MODEL_URL="https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf"
HOST="127.0.0.1"
PORT="${AI_LOCAL_PORT:-8088}"
MODE="${1:-verify}"

mkdir -p "$BIN_DIR" "$MODEL_DIR"

verify_checksum() {
  if [ ! -f "$MODEL_FILE" ]; then
    echo "[ERROR] Model file missing: $MODEL_FILE" >&2
    return 1
  fi
  local actual
  actual="$(sha256sum "$MODEL_FILE" | awk '{print $1}')"
  if [ "$actual" != "$EXPECTED_SHA256" ]; then
    echo "[ERROR] SHA-256 mismatch for $MODEL_FILE!" >&2
    echo "  Expected: $EXPECTED_SHA256" >&2
    echo "  Actual:   $actual" >&2
    return 1
  fi
  echo "[OK] Model SHA-256 verified: $actual"
}

download_model() {
  if [ -f "$MODEL_FILE" ] && verify_checksum; then
    echo "[OK] Certified model already present and verified."
    return 0
  fi
  echo "[INFO] Downloading Qwen2.5-1.5B-Instruct-Q4_K_M (~1.12 GB, Apache-2.0) from Hugging Face..."
  curl -fL --retry 3 -o "$MODEL_FILE" "$MODEL_URL"
  verify_checksum
}

health_check() {
  curl -fsS "http://${HOST}:${PORT}/v1/models" | head -c 400
  echo ""
}

smoke_inference() {
  echo "[INFO] Running structured JSON smoke inference against http://${HOST}:${PORT}/v1/chat/completions..."
  curl -fsS "http://${HOST}:${PORT}/v1/chat/completions" \
    -H "Content-Type: application/json" \
    -d '{
      "model": "qwen2.5-1.5b-instruct-q4_k_m",
      "temperature": 0.1,
      "max_tokens": 120,
      "messages": [
        {"role": "system", "content": "Return strict JSON with keys status and note."},
        {"role": "user", "content": "Confirm local AI Risk Sentinel readiness."}
      ]
    }'
  echo ""
}

case "$MODE" in
  download)
    download_model
    ;;
  verify)
    if [ ! -x "$BIN_DIR/llama-server" ]; then
      echo "[ERROR] llama-server binary not found in $BIN_DIR. Install llama.cpp release b13146+ (Linux x64)." >&2
      exit 1
    fi
    LD_LIBRARY_PATH="$BIN_DIR:${LD_LIBRARY_PATH:-}" "$BIN_DIR/llama-server" --version | head -n 3
    verify_checksum
    ;;
  start)
    verify_checksum
    echo "[INFO] Starting llama-server strictly on loopback http://${HOST}:${PORT} ..."
    exec env LD_LIBRARY_PATH="$BIN_DIR:${LD_LIBRARY_PATH:-}" \
      "$BIN_DIR/llama-server" \
      --host "$HOST" \
      --port "$PORT" \
      --model "$MODEL_FILE" \
      --alias "qwen2.5-1.5b-instruct-q4_k_m" \
      --ctx-size 4096 \
      --threads "${AI_THREADS:-4}"
    ;;
  health)
    health_check
    ;;
  smoke)
    health_check
    smoke_inference
    ;;
  *)
    echo "Usage: $0 {download|verify|start|health|smoke}" >&2
    exit 2
    ;;
esac
