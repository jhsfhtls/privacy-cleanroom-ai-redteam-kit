#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${REPO_ROOT}/.venv"

if [ ! -d "${VENV_DIR}" ]; then
  python3 -m venv "${VENV_DIR}"
fi

"${VENV_DIR}/bin/python" -m pip install --upgrade pip
"${VENV_DIR}/bin/python" -m pip install -e "${REPO_ROOT}[dev]"

STATE_ROOT="${HOME}/.pcr-kit"
mkdir -p "${STATE_ROOT}/ledger" "${STATE_ROOT}/fixtures"

"${VENV_DIR}/bin/pcr" --help >/dev/null
echo "Bootstrap complete. State directory: ${STATE_ROOT}"
