#!/bin/bash

# Pre-commit hook script
# Runs ruff, ruff format --check, mypy, and pytest; when the staged changes touch the
# CloudFormation templates' sources, also synthesizes the templates and runs cfn-lint.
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

# Sources of the templates: a staged change to any of these runs cfn-lint.
TEMPLATE_PATHS='^(deploy/aws/|src/atp/construct/|scripts/release_templates\.py$|scripts/lint_templates\.sh$)'

echo -e "${BOLD}${BLUE}========================================${NC}"
echo -e "${BOLD}${BLUE}  ATP Python SDK Pre-Commit Validation${NC}"
echo -e "${BOLD}${BLUE}========================================${NC}\n"

PYTHON_SUCCESS=true
TEMPLATES_STATUS="skipped"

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
echo -e "${BOLD}${BLUE}[1/2] Python${NC}"
echo -e "${BLUE}────────────────────────────────────────${NC}\n"

if ! command -v "${UV_CMD[0]}" >/dev/null 2>&1; then
    echo -e "${RED}✗ ${UV_CMD[0]} not found. Install uv, or set UV to its command.${NC}"
    PYTHON_SUCCESS=false
else
    # The serve extra too: mypy checks atp.construct.cli's optional uvicorn import.
    RUN=("${UV_CMD[@]}" run --extra dev --extra serve)
    check "ruff check" "${RUN[@]}" ruff check src tests scripts deploy examples ||
        PYTHON_SUCCESS=false
    check "ruff format --check" "${RUN[@]}" ruff format --check src tests scripts deploy examples ||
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
# CloudFormation templates
# ============================================
echo -e "${BOLD}${BLUE}[2/2] CloudFormation templates${NC}"
echo -e "${BLUE}────────────────────────────────────────${NC}\n"

if ! git diff --cached --name-only | grep -Eq "$TEMPLATE_PATHS"; then
    echo -e "${YELLOW}⊘ No staged changes to deploy/aws, src/atp/construct, or the release script: cfn-lint skipped${NC}\n"
elif ! command -v node >/dev/null 2>&1 || ! command -v "${UV_CMD[0]}" >/dev/null 2>&1; then
    echo -e "${YELLOW}⊘ The CDK toolchain is not installed (Node.js and uv): cfn-lint skipped; CI runs it${NC}\n"
else
    # The template tests need the CDK libraries and are skipped without them, so
    # the plain pytest run above does not cover them: run them here, with them.
    if check "Synthesis and cfn-lint" env UV="${UV:-uv}" scripts/lint_templates.sh &&
        check "Template tests" "${UV_CMD[@]}" run --extra dev --with-requirements deploy/aws/requirements.txt python -m pytest -q tests/deploy; then
        TEMPLATES_STATUS="passed"
        echo -e "\n${GREEN}${BOLD}✓ Template validation successful!${NC}\n"
    else
        TEMPLATES_STATUS="failed"
        echo -e "\n${RED}${BOLD}✗ Template validation failed!${NC}\n"
    fi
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

case "$TEMPLATES_STATUS" in
    passed) echo -e "${GREEN}✓ Templates: PASSED${NC}" ;;
    failed) echo -e "${RED}✗ Templates: FAILED${NC}" ;;
    *) echo -e "${YELLOW}⊘ Templates: SKIPPED${NC}" ;;
esac

echo ""

if [ "$PYTHON_SUCCESS" = true ] && [ "$TEMPLATES_STATUS" != "failed" ]; then
    echo -e "${GREEN}${BOLD}All validations passed. Ready to commit.${NC}\n"
    exit 0
else
    echo -e "${RED}${BOLD}Validation failed. Fix the issues before committing.${NC}\n"
    exit 1
fi
