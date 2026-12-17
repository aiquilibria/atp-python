"""
Synthesize the CloudFormation templates of hosted Constructs for a release
(template contract v5, ``deploy/aws/HOSTED.md``).

Writes ``<out>/<version>/``:

- ``atp-org.template.json``: the organization template, whose ``ImageUri`` parameter
  (the Proof archive's function) defaults to ``--image-uri`` too;
- ``atp-user.template.json``: the user template (a member's signing key);
- ``atp-construct.template.json``: the Construct template, whose ``ImageUri``
  parameter defaults to ``--image-uri`` (the release's runtime image, by digest);
- ``manifest.json``: the release, its image, and the SHA-256 of each template.

The templates are checked to need neither CDK assets nor a bootstrap stack. Run
with the CDK libraries of ``deploy/aws/requirements.txt`` (and Node.js, which they
use) importable, for example:

    uv run --with-requirements deploy/aws/requirements.txt python scripts/release_templates.py \\
        --version 0.3.0 \\
        --image-uri 123456789012.dkr.ecr.eu-central-1.amazonaws.com/atp-construct-runtime@sha256:…
"""

import argparse
import hashlib
import json
import re
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy" / "aws"))

VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-.]?(?:a|b|rc|dev)\d+)?$")


def project_version() -> str:
    with (ROOT / "pyproject.toml").open("rb") as f:
        return str(tomllib.load(f)["project"]["version"])


def _dump(template: dict[str, Any]) -> bytes:
    return (json.dumps(template, indent=1, sort_keys=True) + "\n").encode("utf-8")


def release(version: str, image_uri: str | None, out: Path) -> Path:
    """Synthesize and write the release's templates and manifest; returns their directory."""
    import hosted

    if not VERSION.match(version):
        raise ValueError(f"version {version!r} is not a release version (for example 0.3.0)")
    with tempfile.TemporaryDirectory() as cdk_out:
        templates = hosted.synthesize(version, image_uri, cdk_out)
    target = out / version
    target.mkdir(parents=True, exist_ok=True)
    digests = {}
    for name, template in templates.items():
        data = _dump(template)
        (target / name).write_bytes(data)
        digests[name] = hashlib.sha256(data).hexdigest()
    manifest = {
        "template_contract": hosted.TEMPLATE_CONTRACT,
        "version": version,
        "image_uri": image_uri,
        "image_digest": image_uri.rsplit("@", 1)[1] if image_uri else None,
        "templates": {
            "organization": hosted.ORG_TEMPLATE,
            "user": hosted.USER_TEMPLATE,
            "construct": hosted.CONSTRUCT_TEMPLATE,
        },
        "sha256": digests,
    }
    (target / "manifest.json").write_bytes(_dump(manifest))
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0].strip())
    parser.add_argument("--version", default=None, help="Release (default: pyproject.toml)")
    parser.add_argument(
        "--image-uri",
        default=None,
        help="Runtime image by digest, the ImageUri default (none: ImageUri is required)",
    )
    parser.add_argument("--out", type=Path, default=ROOT / "dist" / "templates")
    args = parser.parse_args(argv)
    version = (args.version or project_version()).removeprefix("v")
    target = release(version, args.image_uri, args.out)
    for path in sorted(target.iterdir()):
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
