#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/target/deploy"
mkdir -p "${OUT_DIR}"

if command -v cargo-build-sbf >/dev/null 2>&1; then
  echo "Building with cargo-build-sbf..."
  NO_DNA=1 cargo build-sbf --manifest-path "${ROOT_DIR}/programs/remittance_stablecoin/Cargo.toml" --sbf-out-dir "${OUT_DIR}"
else
  PLATFORM_TOOLS="${HOME}/.cache/solana/v1.57/platform-tools"
  if [[ ! -x "${PLATFORM_TOOLS}/rust/bin/cargo" ]]; then
    echo "Neither cargo-build-sbf nor ${PLATFORM_TOOLS}/rust/bin/cargo found." >&2
    exit 1
  fi
  echo "Building with Solana platform-tools SBPF compiler (sbpf-solana-solana)..."
  RUSTC="${PLATFORM_TOOLS}/rust/bin/rustc" \
  CC="${PLATFORM_TOOLS}/llvm/bin/clang" \
  AR="${PLATFORM_TOOLS}/llvm/bin/llvm-ar" \
  CARGO_TARGET_SBPF_SOLANA_SOLANA_LINKER="${PLATFORM_TOOLS}/llvm/bin/lld" \
    "${PLATFORM_TOOLS}/rust/bin/cargo" build \
      --manifest-path "${ROOT_DIR}/programs/remittance_stablecoin/Cargo.toml" \
      --target sbpf-solana-solana \
      --release \
      --offline
  cp "${ROOT_DIR}/target/sbpf-solana-solana/release/remittance_stablecoin.so" "${OUT_DIR}/remittance_stablecoin.so"
fi

ls -lh "${OUT_DIR}/remittance_stablecoin.so"
