#!/bin/bash

# Pre-commit hook script
# Runs ruff, ruff format --check, mypy (also as on Linux), and pytest.
# Usage: run from anywhere in the repository, or install as the git pre-commit hook
# (scripts/install-hooks.sh). Set UV to the uv command to use (default: uv), for
# example UV="uvx --from uv uv".

set -uo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color
BOLD='\033[1m'

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"
read -r -a UV_CMD <<<"${UV:-uv}"
LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT

echo -e "${BOLD}${BLUE}========================================${NC}"
echo -e "${BOLD}${BLUE}  ATP Python SDK Pre-Commit Validation${NC}"
echo -e "${BOLD}${BLUE}========================================${NC}\n"

PYTHON_SUCCESS=true

# Runs a check quietly; on failure prints its output.
check() {
    local label="$1"
    shift
    echo -e "${BLUE}→ ${label}...${NC}"
    if "$@" >"$LOG" 2>&1; then
        echo -e "${GREEN}✓ ${label} passed${NC}"
        return 0
    fi
    echo -e "${RED}✗ ${label} failed${NC}"
    sed 's/^/    /' "$LOG"
    return 1
}

# ============================================
# Python
# ============================================
echo -e "${BOLD}${BLUE}Python${NC}"
echo -e "${BLUE}────────────────────────────────────────${NC}\n"

if ! command -v "${UV_CMD[0]}" >/dev/null 2>&1; then
    echo -e "${RED}✗ ${UV_CMD[0]} not found. Install uv, or set UV to its command.${NC}"
    PYTHON_SUCCESS=false
else
    # The serve extra too: mypy checks atp.construct.cli's optional uvicorn import.
    RUN=("${UV_CMD[@]}" run --extra dev --extra serve)
    check "ruff check" "${RUN[@]}" ruff check src tests scripts examples ||
        PYTHON_SUCCESS=false
    check "ruff format --check" "${RUN[@]}" ruff format --check src tests scripts examples ||
        PYTHON_SUCCESS=false
    check "mypy" "${RUN[@]}" mypy src || PYTHON_SUCCESS=false
    # CI runs on Linux: a name that exists only on this system passes the check
    # above and fails there (os.chflags did).
    check "mypy (as on Linux)" "${RUN[@]}" mypy src --platform linux || PYTHON_SUCCESS=false
    check "pytest" "${RUN[@]}" pytest -q -x || PYTHON_SUCCESS=false
fi

if [ "$PYTHON_SUCCESS" = true ]; then
    echo -e "\n${GREEN}${BOLD}✓ Python validation successful!${NC}\n"
else
    echo -e "\n${RED}${BOLD}✗ Python validation failed!${NC}\n"
fi

# ============================================
# Summary
# ============================================
echo -e "${BOLD}${BLUE}========================================${NC}"
echo -e "${BOLD}${BLUE}  Validation Summary${NC}"
echo -e "${BOLD}${BLUE}========================================${NC}\n"

if [ "$PYTHON_SUCCESS" = true ]; then
    echo -e "${GREEN}✓ Python: PASSED${NC}"
else
    echo -e "${RED}✗ Python: FAILED${NC}"
fi

echo ""

if [ "$PYTHON_SUCCESS" = true ]; then
    echo -e "${GREEN}${BOLD}All validations passed. Ready to commit.${NC}\n"
    exit 0
else
    echo -e "${RED}${BOLD}Validation failed. Fix the issues before committing.${NC}\n"
    exit 1
fi
