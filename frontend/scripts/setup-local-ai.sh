#!/usr/bin/env bash
# ==============================================================================
# Reproducible USD 0 Local AI Risk Sentinel Setup (QA008-06 / QA009-05)
# ------------------------------------------------------------------------------
# Certified Runtime:
#   - Source:  https://github.com/ggml-org/llama.cpp
#   - Release: b13146 (commit ade310008, version 1.1.1-dev)
#   - Asset:   llama-b13146-bin-ubuntu-x64.tar.gz
#   - SHA-256: 804a500dba2cd0096970128fa826a8ba9b60c614ec190407d6ca520183aa9dda
# Certified Model:
#   - Model:   Qwen2.5-1.5B-Instruct-Q4_K_M (Apache-2.0)
#   - Source:  https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF
#   - SHA-256: 6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e
#
# System dependencies:
#   - Binary install (Linux x86_64): bash, curl, tar, sha256sum, libstdc++6, libgomp1
#   - Source build fallback: git, cmake (>=3.18), g++ or clang++, make/ninja
#
# Security & Hygiene:
#   - Configurable directory strictly outside the Git repository (AI_TOOLS_DIR).
#   - Never commits binaries or 1.12 GB model weights to Git.
#   - Binds strictly to loopback 127.0.0.1 (never 0.0.0.0).
#   - USD 0.00 cost; no paid API key or GPU required.
# ==============================================================================
set -euo pipefail

INSTALL_DIR="${AI_TOOLS_DIR:-$HOME/devex-hackathon-2026/.tools/llama-cpp}"
BIN_DIR="$INSTALL_DIR/bin"
MODEL_DIR="$INSTALL_DIR/models"
PID_FILE="$INSTALL_DIR/llama-server.pid"
LOG_FILE="$INSTALL_DIR/llama-server.log"

LLAMA_REPO_URL="https://github.com/ggml-org/llama.cpp.git"
LLAMA_TAG="b13146"
LLAMA_COMMIT="ade310008"
LLAMA_ARCHIVE_NAME="llama-${LLAMA_TAG}-bin-ubuntu-x64.tar.gz"
LLAMA_ARCHIVE_URL="https://github.com/ggml-org/llama.cpp/releases/download/${LLAMA_TAG}/${LLAMA_ARCHIVE_NAME}"
LLAMA_ARCHIVE_SHA256="804a500dba2cd0096970128fa826a8ba9b60c614ec190407d6ca520183aa9dda"

MODEL_FILE="$MODEL_DIR/qwen2.5-1.5b-instruct-q4_k_m.gguf"
EXPECTED_MODEL_SHA256="6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"
MODEL_URL="https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf"

HOST="127.0.0.1"
PORT="${AI_LOCAL_PORT:-8088}"
AI_THREADS="${AI_THREADS:-4}"
AI_THREADS_BATCH="${AI_THREADS_BATCH:-6}"
AI_CTX_SIZE="${AI_CTX_SIZE:-2048}"
MODE="${1:-verify}"

mkdir -p "$BIN_DIR" "$MODEL_DIR"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[ERROR] Required system dependency missing: $1" >&2
    exit 1
  fi
}

verify_file_sha256() {
  local file="$1"
  local expected="$2"
  local label="$3"
  if [ ! -f "$file" ]; then
    echo "[ERROR] ${label} missing: $file" >&2
    return 1
  fi
  local actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [ "$actual" != "$expected" ]; then
    echo "[ERROR] SHA-256 mismatch for ${label} ($file)!" >&2
    echo "  Expected: $expected" >&2
    echo "  Actual:   $actual" >&2
    return 1
  fi
  echo "[OK] ${label} SHA-256 verified: $actual"
}

verify_model_checksum() {
  verify_file_sha256 "$MODEL_FILE" "$EXPECTED_MODEL_SHA256" "Model GGUF"
}

ensure_libgomp() {
  if [ -f "$BIN_DIR/libgomp.so.1" ]; then
    return 0
  fi
  if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q "libgomp\.so\.1"; then
    return 0
  fi
  echo "[INFO] System libgomp.so.1 not found; provisioning user-space copy from official Ubuntu package libgomp1 (no sudo required)..."
  if command -v apt-get >/dev/null 2>&1 && command -v dpkg-deb >/dev/null 2>&1; then
    local gomp_tmp
    gomp_tmp="$(mktemp -d)"
    if (cd "$gomp_tmp" && apt-get download libgomp1 >/dev/null 2>&1); then
      local deb_file
      deb_file="$(find "$gomp_tmp" -maxdepth 1 -name 'libgomp1_*.deb' | head -n 1)"
      if [ -n "$deb_file" ]; then
        dpkg-deb -x "$deb_file" "$gomp_tmp/extract"
        find "$gomp_tmp/extract" -name 'libgomp.so.1*' -exec cp -a {} "$BIN_DIR"/ \;
        rm -rf "$gomp_tmp"
        if [ -f "$BIN_DIR/libgomp.so.1" ]; then
          echo "[OK] Provisioned libgomp.so.1 into $BIN_DIR without root privileges."
          return 0
        fi
      fi
    fi
    rm -rf "$gomp_tmp"
  fi
  echo "[ERROR] Missing shared library libgomp.so.1. Install via 'sudo apt-get install -y libgomp1' and retry." >&2
  return 1
}

install_runtime_binary() {
  require_cmd curl
  require_cmd tar
  require_cmd sha256sum

  local arch
  arch="$(uname -m)"
  if [ "$arch" != "x86_64" ]; then
    echo "[WARN] Architecture is $arch (binary release targets Linux x86_64). Run '$0 build-runtime' to compile from commit $LLAMA_COMMIT." >&2
    exit 1
  fi

  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' RETURN

  local archive_path="$tmp_dir/$LLAMA_ARCHIVE_NAME"
  echo "[INFO] Downloading official llama.cpp release ${LLAMA_TAG} (${LLAMA_ARCHIVE_NAME})..."
  curl -fL --retry 3 -o "$archive_path" "$LLAMA_ARCHIVE_URL"
  verify_file_sha256 "$archive_path" "$LLAMA_ARCHIVE_SHA256" "llama.cpp ${LLAMA_TAG} tarball"

  echo "[INFO] Extracting llama.cpp runtime into $BIN_DIR..."
  tar -xzf "$archive_path" -C "$tmp_dir"
  local server_path
  server_path="$(find "$tmp_dir" -type f -name "llama-server" | head -n 1)"
  if [ -z "$server_path" ]; then
    echo "[ERROR] llama-server binary not found inside extracted archive." >&2
    exit 1
  fi
  local extracted_dir
  extracted_dir="$(dirname "$server_path")"
  cp -a "$extracted_dir"/. "$BIN_DIR"/
  chmod +x "$BIN_DIR/llama-server"
  ensure_libgomp

  echo "[OK] Installed llama-server into $BIN_DIR:"
  LD_LIBRARY_PATH="$BIN_DIR:${LD_LIBRARY_PATH:-}" "$BIN_DIR/llama-server" --version | head -n 3
}

build_runtime_source() {
  require_cmd git
  require_cmd cmake
  local src_dir="$INSTALL_DIR/src"
  echo "[INFO] Cloning official llama.cpp and pinning commit ${LLAMA_COMMIT} (${LLAMA_TAG})..."
  rm -rf "$src_dir"
  git clone --filter=blob:none "$LLAMA_REPO_URL" "$src_dir"
  git -C "$src_dir" checkout "$LLAMA_COMMIT"
  cmake -S "$src_dir" -B "$src_dir/build" -DCMAKE_BUILD_TYPE=Release -DGGML_NATIVE=OFF -DLLAMA_BUILD_SERVER=ON
  cmake --build "$src_dir/build" --target llama-server -j "${AI_THREADS}"
  cp -a "$src_dir/build/bin"/. "$BIN_DIR"/
  chmod +x "$BIN_DIR/llama-server"
  LD_LIBRARY_PATH="$BIN_DIR:${LD_LIBRARY_PATH:-}" "$BIN_DIR/llama-server" --version | head -n 3
}

download_model() {
  require_cmd curl
  require_cmd sha256sum
  if [ -f "$MODEL_FILE" ] && verify_model_checksum; then
    echo "[OK] Certified model already present and verified at $MODEL_FILE."
    return 0
  fi
  if [ -n "${AI_MODEL_CACHE_FILE:-}" ] && [ -f "${AI_MODEL_CACHE_FILE}" ]; then
    echo "[INFO] Copying certified model from AI_MODEL_CACHE_FILE and verifying SHA-256..."
    cp "${AI_MODEL_CACHE_FILE}" "$MODEL_FILE"
    verify_model_checksum
    return 0
  fi
  echo "[INFO] Downloading Qwen2.5-1.5B-Instruct-Q4_K_M (~1.12 GB, Apache-2.0) from Hugging Face..."
  curl -fL --retry 3 -o "$MODEL_FILE" "$MODEL_URL"
  verify_model_checksum
}

verify_all() {
  require_cmd curl
  require_cmd sha256sum
  if [ ! -x "$BIN_DIR/llama-server" ]; then
    echo "[ERROR] llama-server binary not found in $BIN_DIR. Run '$0 install' or '$0 install-runtime'." >&2
    exit 1
  fi
  local ver
  ver="$(LD_LIBRARY_PATH="$BIN_DIR:${LD_LIBRARY_PATH:-}" "$BIN_DIR/llama-server" --version 2>&1 | head -n 3)"
  echo "$ver"
  verify_model_checksum
  echo "[OK] Local AI Risk Sentinel runtime & model verified in $INSTALL_DIR"
}

health_check() {
  require_cmd curl
  curl -fsS "http://${HOST}:${PORT}/v1/models" | head -c 400
  echo ""
}

smoke_inference() {
  require_cmd curl
  echo "[INFO] Running structured JSON smoke inference against http://${HOST}:${PORT}/v1/chat/completions..."
  curl -fsS "http://${HOST}:${PORT}/v1/chat/completions" \
    -H "Content-Type: application/json" \
    -d '{
      "model": "qwen2.5-1.5b-instruct-q4_k_m",
      "temperature": 0.0,
      "max_tokens": 96,
      "cache_prompt": true,
      "messages": [
        {"role": "system", "content": "Return compact strict JSON with keys status and note."},
        {"role": "user", "content": "Confirm local AI Risk Sentinel readiness."}
      ],
      "response_format": {
        "type": "json_schema",
        "json_schema": {
          "name": "smoke_check",
          "strict": true,
          "schema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["status", "note"],
            "properties": {
              "status": {"type": "string"},
              "note": {"type": "string"}
            }
          }
        }
      }
    }'
  echo ""
}

stop_daemon() {
  if [ -f "$PID_FILE" ]; then
    local pid
    pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      echo "[INFO] Stopping llama-server (PID $pid)..."
      kill "$pid" 2>/dev/null || true
      for _ in $(seq 1 20); do
        if ! kill -0 "$pid" 2>/dev/null; then
          break
        fi
        sleep 0.25
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -9 "$pid" 2>/dev/null || true
      fi
      echo "[OK] llama-server stopped cleanly."
    else
      echo "[INFO] No running llama-server found for PID file $PID_FILE."
    fi
    rm -f "$PID_FILE"
  else
    echo "[INFO] PID file $PID_FILE not present."
  fi
}

start_daemon() {
  verify_all
  stop_daemon >/dev/null 2>&1 || true
  echo "[INFO] Starting llama-server daemon on loopback http://${HOST}:${PORT} (threads=${AI_THREADS}, batch=${AI_THREADS_BATCH}, ctx=${AI_CTX_SIZE})..."
  LD_LIBRARY_PATH="$BIN_DIR:${LD_LIBRARY_PATH:-}" \
    nohup "$BIN_DIR/llama-server" \
    --host "$HOST" \
    --port "$PORT" \
    --model "$MODEL_FILE" \
    --alias "qwen2.5-1.5b-instruct-q4_k_m" \
    --ctx-size "$AI_CTX_SIZE" \
    --threads "$AI_THREADS" \
    --threads-batch "$AI_THREADS_BATCH" \
    --parallel 1 \
    --cache-reuse 64 \
    >"$LOG_FILE" 2>&1 &
  local pid=$!
  echo "$pid" > "$PID_FILE"
  for _ in $(seq 1 60); do
    if curl -fsS "http://${HOST}:${PORT}/v1/models" >/dev/null 2>&1; then
      echo "[OK] llama-server ready (PID $pid) at http://${HOST}:${PORT}"
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "[ERROR] llama-server exited prematurely. Check $LOG_FILE" >&2
      tail -n 20 "$LOG_FILE" >&2 || true
      rm -f "$PID_FILE"
      exit 1
    fi
    sleep 0.5
  done
  echo "[ERROR] Timed out waiting for llama-server readiness on http://${HOST}:${PORT}" >&2
  stop_daemon
  exit 1
}

case "$MODE" in
  install)
    install_runtime_binary
    download_model
    verify_all
    ;;
  install-runtime)
    install_runtime_binary
    ;;
  build-runtime)
    build_runtime_source
    ;;
  download|download-model)
    download_model
    ;;
  verify)
    verify_all
    ;;
  start)
    verify_all
    echo "[INFO] Starting llama-server strictly on loopback http://${HOST}:${PORT} ..."
    exec env LD_LIBRARY_PATH="$BIN_DIR:${LD_LIBRARY_PATH:-}" \
      "$BIN_DIR/llama-server" \
      --host "$HOST" \
      --port "$PORT" \
      --model "$MODEL_FILE" \
      --alias "qwen2.5-1.5b-instruct-q4_k_m" \
      --ctx-size "$AI_CTX_SIZE" \
      --threads "$AI_THREADS" \
      --threads-batch "$AI_THREADS_BATCH" \
      --parallel 1 \
      --cache-reuse 64
    ;;
  start-daemon)
    start_daemon
    ;;
  stop)
    stop_daemon
    ;;
  health)
    health_check
    ;;
  smoke)
    health_check
    smoke_inference
    ;;
  *)
    echo "Usage: $0 {install|install-runtime|build-runtime|download|verify|start|start-daemon|stop|health|smoke}" >&2
    exit 2
    ;;
esac
