#!/bin/bash

# Lint the CloudFormation templates with cfn-lint.
#
# Usage:
#   scripts/lint_templates.sh                 synthesize and lint every template: the three
#                                             hosted templates (scripts/release_templates.py)
#                                             and the self-deploy stack (deploy/aws/app.py)
#   scripts/lint_templates.sh FILE...         lint these templates only (the release workflow
#                                             lints the templates it uploads)
#
# Synthesis needs Node.js (the CDK libraries run on it); the CDK libraries come from
# deploy/aws/requirements.txt through uv. Set UV to the uv command to use (default: uv),
# for example UV="uvx --from uv uv". Any cfn-lint error or warning fails the run; a
# warning is exempted only per rule, on the resource, with its reason (see app.py).

set -euo pipefail

# Pinned: a new cfn-lint release can add rules, so upgrades are deliberate.
CFN_LINT_VERSION="1.61.0"

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
read -r -a UV_CMD <<<"${UV:-uv}"

if [ "$#" -gt 0 ]; then
    templates=("$@")
else
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT

    echo "Synthesizing the hosted templates..."
    "${UV_CMD[@]}" run --no-project --with-requirements "$PROJECT_ROOT/deploy/aws/requirements.txt" \
        python "$PROJECT_ROOT/scripts/release_templates.py" --out "$work/hosted" >/dev/null

    echo "Synthesizing the self-deploy stack..."
    context="$("${UV_CMD[@]}" run --no-project python -c \
        'import json, sys; print(json.dumps(json.load(open(sys.argv[1]))["context"]))' \
        "$PROJECT_ROOT/deploy/aws/cdk.json")"
    (
        cd "$PROJECT_ROOT/deploy/aws"
        CDK_CONTEXT_JSON="$context" CDK_OUTDIR="$work/self" \
            "${UV_CMD[@]}" run --no-project --with-requirements requirements.txt python app.py
    ) >/dev/null

    templates=("$work"/hosted/*/atp-org.template.json "$work"/hosted/*/atp-user.template.json
        "$work"/hosted/*/atp-construct.template.json "$work"/self/*.template.json)
fi

for template in "${templates[@]}"; do
    [ -f "$template" ] || { echo "No template at $template" >&2; exit 1; }
done

echo "cfn-lint $CFN_LINT_VERSION on ${#templates[@]} templates..."
"${UV_CMD[@]}" tool run "cfn-lint==$CFN_LINT_VERSION" -- "${templates[@]}"
echo "cfn-lint: no findings"
