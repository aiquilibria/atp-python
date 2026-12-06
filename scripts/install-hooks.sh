#!/bin/bash

# Install the git pre-commit hook of the ATP Python SDK: a .git/hooks/pre-commit that
# runs scripts/pre-commit.sh (ruff, ruff format --check, mypy, pytest, and cfn-lint
# when the staged changes touch the templates' sources).

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color
BOLD='\033[1m'

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo -e "${BOLD}${BLUE}========================================${NC}"
echo -e "${BOLD}${BLUE}  ATP Python SDK Git Hooks Installation${NC}"
echo -e "${BOLD}${BLUE}========================================${NC}\n"

# The hooks directory git uses (also inside a worktree, or with core.hooksPath set).
if ! HOOKS_DIR="$(git -C "$PROJECT_ROOT" rev-parse --path-format=absolute --git-path hooks 2>/dev/null)"; then
    echo -e "${RED}✗ Not a git repository. Run 'git init' first.${NC}"
    exit 1
fi
mkdir -p "$HOOKS_DIR"

echo -e "${BLUE}→ Installing pre-commit hook...${NC}"

PRE_COMMIT_HOOK="$HOOKS_DIR/pre-commit"
if [ -e "$PRE_COMMIT_HOOK" ] && ! grep -q "scripts/pre-commit.sh" "$PRE_COMMIT_HOOK"; then
    mv "$PRE_COMMIT_HOOK" "$PRE_COMMIT_HOOK.backup"
    echo -e "${YELLOW}⚠ An existing pre-commit hook was moved to pre-commit.backup${NC}"
fi

cat >"$PRE_COMMIT_HOOK" <<'EOF'
#!/bin/bash

# Run the pre-commit validation script of the working tree being committed.
ROOT="$(git rev-parse --show-toplevel)"

if [ -f "$ROOT/scripts/pre-commit.sh" ]; then
    exec bash "$ROOT/scripts/pre-commit.sh"
else
    echo "Error: pre-commit.sh not found at $ROOT/scripts"
    exit 1
fi
EOF

chmod +x "$PRE_COMMIT_HOOK" "$PROJECT_ROOT/scripts/pre-commit.sh" "$PROJECT_ROOT/scripts/lint_templates.sh"

echo -e "${GREEN}✓ Pre-commit hook installed at $PRE_COMMIT_HOOK${NC}"

# Summary
echo -e "\n${BOLD}${BLUE}========================================${NC}"
echo -e "${BOLD}${BLUE}  Installation Complete${NC}"
echo -e "${BOLD}${BLUE}========================================${NC}\n"

echo -e "${BOLD}What happens now:${NC}"
echo -e "  • Before each commit, the pre-commit hook runs:"
echo -e "    - ruff check, ruff format --check, mypy, pytest"
echo -e "    - when staged changes touch deploy/aws, src/atp/construct, or the release"
echo -e "      script: template synthesis and cfn-lint (skipped without Node.js)"
echo -e "  • Commits are blocked if any check fails\n"

echo -e "${BOLD}Manual validation:${NC}"
echo -e "  ${BLUE}./scripts/pre-commit.sh${NC}  (set UV=\"uvx --from uv uv\" for a newer uv)\n"

echo -e "${BOLD}Skip hooks (use sparingly):${NC}"
echo -e "  git commit --no-verify\n"
