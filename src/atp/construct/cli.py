"""
``atp-construct`` — create and run a Construct with keys its operator holds.

======================  ==================================================================
``init``                generate an ML-DSA-65 key (a private JWK file, mode 0600) or name
                        a KMS key, and write the config file and a grants file skeleton
``register``            register the Construct (type ``construct``) with its key, a
                        ``key_proof``, and its ``url`` (spec §4.5); records the system
                        id and DID
``rotate-key``          add a key and retire the current one (``POST /systems/{id}/keys``,
                        spec §4.6)
``serve``               run the Construct on the local backend under uvicorn
                        (extra ``serve``)
``deploy-info``         print the steps that deploy the Construct to AWS (``deploy/aws``)
``status``              show the registration, the keys, and recent Tasks at the Exchange
======================  ==================================================================

The Exchange API key is read from ``ATP_API_KEY`` (or ``--api-key``) and is never
written to the config file. The config file (default ``atp-construct.json``, or
``ATP_CONSTRUCT_CONFIG``) is JSON::

    {
      "version": 1,
      "exchange_url": "https://exchange.example.com",
      "name": "gateway",
      "url": "https://gateway.example.com/",
      "backend": "local",
      "key": {"kind": "file", "kid": "k1", "path": "keys/k1.jwk.json"},
      "grants": "grants.json",
      "state_dir": ".atp-construct",
      "proof_ttl_seconds": 7776000,
      "challenge_probability": 0.1,
      "registration": {"system_id": …, "system_uri": …, "did": …, "registered_at": …},
      "previous_keys": [{"kind": "file", "kid": …, "path": …, "valid_until": …}],
      "lenient_hosts": ["gateway-compat.example.com"],
      "archive_url": "https://acme.aiquilibria.net/archive",
      "archive_did": "did:web:acme.aiquilibria.net:archive",
      "max_local_servers": 8,
      "local_server_grace_seconds": 5
    }

``url`` is REQUIRED to register (spec §4.5): the endpoint at which the Construct's
Challenges are answered, its public URL; ``register`` and ``serve`` refuse a config
without one (set it with ``init --url`` or ``register --url``).

``lenient_hosts`` (optional; ``ATP_CONSTRUCT_LENIENT_HOSTS``, comma-separated, takes
precedence) names the hostnames of a lenient address: requests arriving there (by their
``Host`` header) are served only to tokens issued with ``lenient: true``. ``serve``
itself accepts only post-quantum key exchange; the lenient hostname needs a TLS
terminator in front that also accepts classical key exchange. Caveat: on the lenient
address, a client that does not offer ML-KEM sends its token, requests, and responses
under classical key exchange, and recorded traffic could be decrypted later by a
quantum-capable adversary; records are unaffected (ML-DSA signatures and commits).

``archive_url`` and ``archive_did`` (optional, both or neither; ``ATP_CONSTRUCT_ARCHIVE_URL``
and ``ATP_CONSTRUCT_ARCHIVE_DID`` take precedence) name a Proof archive: ``serve`` then
uploads every Proof to it before committing (``atp.construct.archive``; "store, then
commit"), and a call whose Proof cannot be uploaded fails without a commit.
``max_local_servers`` and ``local_server_grace_seconds`` (optional) bound the local
servers of the grants file (``stdio`` and ``local`` entries, ``atp.construct.stdio``):
how many processes are held at once, and how long one is given after ``SIGTERM``.
``serve`` runs local servers; ``deploy-info`` refuses a grants file that has one.

``key`` is ``{"kind": "kms", "kid": "kms-1", "arn": …}`` for a key in AWS KMS (extra
``aws``). Relative paths are resolved against the directory of the config file. The
grants file format is described in ``atp.construct.grants``.
"""

import argparse
import asyncio
import json
import os
import re
import shlex
import ssl
import stat
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Any

from atp.construct.app import ConstructApp, asgi
from atp.construct.archive import HttpProofArchive
from atp.construct.grants import GrantsError, GrantsFile, load_grants, skeleton
from atp.construct.runtime import Construct, Settings
from atp.core.client import ATPClient
from atp.core.config import ATPConfig
from atp.core.exceptions import ATPError
from atp.core.hashing import canonical_timestamp
from atp.core.identity import RegisteredKey
from atp.core.keys import ML_DSA_65, Signer, SigningKey, VerifyingKey, validate_kid
from atp.core.tls_server import uvicorn_server
from atp.core.transport import TransportSecurityError

PROG = "atp-construct"
LENIENT_HOSTS_ENV = "ATP_CONSTRUCT_LENIENT_HOSTS"
ARCHIVE_URL_ENV = "ATP_CONSTRUCT_ARCHIVE_URL"
ARCHIVE_DID_ENV = "ATP_CONSTRUCT_ARCHIVE_DID"
CONFIG_VERSION = 1
DEFAULT_CONFIG = "atp-construct.json"
CONFIG_ENV = "ATP_CONSTRUCT_CONFIG"
API_KEY_ENV = "ATP_API_KEY"
DEFAULT_PROOF_TTL = 90 * 86400
DEFAULT_CHALLENGE_PROBABILITY = 0.1
DEFAULT_RETIRE_AFTER = 3600
KMS_KID = "kms-1"  # the kid deploy/aws registers its KMS key under
PARAMETER_PREFIX = "/atp/construct/"  # deploy/aws: Parameter Store path of the credentials
CDK_VERSION = "2.1149.0"
REPOSITORY = "https://github.com/aiquilibria/atp-python"
BACKENDS = ("local", "aws")


class CLIError(Exception):
    """A failure reported to the operator as one line, exit status 1."""


# ---------------------------------------------------------------------------
# Config file
# ---------------------------------------------------------------------------


@dataclass
class ConstructConfig:
    """The config file of ``atp-construct`` (see the module docstring)."""

    path: Path
    exchange_url: str
    name: str
    key: dict[str, Any]
    backend: str = "local"
    url: str | None = None
    grants: str = "grants.json"
    state_dir: str = ".atp-construct"
    proof_ttl_seconds: int = DEFAULT_PROOF_TTL
    challenge_probability: float = DEFAULT_CHALLENGE_PROBABILITY
    registration: dict[str, Any] | None = None
    previous_keys: list[dict[str, Any]] = field(default_factory=list)
    lenient_hosts: list[str] = field(default_factory=list)
    archive_url: str | None = None
    archive_did: str | None = None
    max_local_servers: int | None = None
    local_server_grace_seconds: float | None = None

    def resolve(self, value: str) -> Path:
        """A path of the config file, relative to its directory."""
        path = Path(value).expanduser()
        return path if path.is_absolute() else self.path.parent / path

    @property
    def system_id(self) -> str | None:
        return (self.registration or {}).get("system_id")

    def to_json(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "version": CONFIG_VERSION,
            "exchange_url": self.exchange_url,
            "name": self.name,
            "url": self.url,
            "backend": self.backend,
            "key": self.key,
            "grants": self.grants,
            "state_dir": self.state_dir,
            "proof_ttl_seconds": self.proof_ttl_seconds,
            "challenge_probability": self.challenge_probability,
            "registration": self.registration,
            "previous_keys": self.previous_keys,
        }
        if self.lenient_hosts:
            data["lenient_hosts"] = self.lenient_hosts
        for name in (
            "archive_url",
            "archive_did",
            "max_local_servers",
            "local_server_grace_seconds",
        ):
            if getattr(self, name) is not None:
                data[name] = getattr(self, name)
        return data

    def save(self) -> None:
        """Write the config file atomically."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(self.to_json(), indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)

    @classmethod
    def load(cls, path: Path) -> ConstructConfig:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise CLIError(
                f"{path} not found: run `{PROG} init` first (or pass --config)"
            ) from None
        except (OSError, ValueError) as e:
            raise CLIError(f"{path}: {e}") from None
        if not isinstance(data, dict) or data.get("version") != CONFIG_VERSION:
            raise CLIError(f"{path}: not an {PROG} config file of version {CONFIG_VERSION}")
        try:
            config = cls(
                path=path,
                exchange_url=_str(data, "exchange_url"),
                name=_str(data, "name"),
                key=_key_ref(data.get("key")),
                backend=data.get("backend", "local"),
                url=data.get("url"),
                grants=data.get("grants", "grants.json"),
                state_dir=data.get("state_dir", ".atp-construct"),
                proof_ttl_seconds=int(data.get("proof_ttl_seconds", DEFAULT_PROOF_TTL)),
                challenge_probability=float(
                    data.get("challenge_probability", DEFAULT_CHALLENGE_PROBABILITY)
                ),
                registration=data.get("registration"),
                previous_keys=list(data.get("previous_keys") or []),
                lenient_hosts=[str(h) for h in data.get("lenient_hosts") or []],
                archive_url=_optional_str(data, "archive_url"),
                archive_did=_optional_str(data, "archive_did"),
                max_local_servers=(
                    int(data["max_local_servers"])
                    if data.get("max_local_servers") is not None
                    else None
                ),
                local_server_grace_seconds=(
                    float(data["local_server_grace_seconds"])
                    if data.get("local_server_grace_seconds") is not None
                    else None
                ),
            )
        except (TypeError, ValueError) as e:
            raise CLIError(f"{path}: {e}") from None
        if config.backend not in BACKENDS:
            raise CLIError(f"{path}: backend is one of {', '.join(BACKENDS)}")
        return config


def _str(data: dict[str, Any], name: str) -> str:
    value = data.get(name)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} is required")
    return value


def _optional_str(data: dict[str, Any], name: str) -> str | None:
    value = data.get(name)
    if value is not None and (not isinstance(value, str) or not value):
        raise ValueError(f"{name} is a string")
    return value


def _key_ref(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("kind") not in ("file", "kms"):
        raise ValueError('key is {"kind": "file", "kid", "path"} or {"kind": "kms", "kid", "arn"}')
    validate_kid(value.get("kid"))
    if value["kind"] == "file" and not isinstance(value.get("path"), str):
        raise ValueError("key.path is required for a file key")
    return dict(value)


def config_path(args: argparse.Namespace) -> Path:
    return Path(args.config or os.environ.get(CONFIG_ENV) or DEFAULT_CONFIG).expanduser()


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------


def write_key_file(path: Path, key: SigningKey) -> None:
    """Write the private JWK, readable by this user only; never replaces a file."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise CLIError(f"{path} exists; a key file is never replaced") from None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(key.to_jwk(private=True), indent=2) + "\n")


def read_key_file(path: Path, kid: str | None = None) -> SigningKey:
    """Read a private JWK, refusing one that others can read."""
    try:
        mode = path.stat().st_mode
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise CLIError(f"key file {path}: {e.strerror or e}") from None
    if os.name == "posix" and mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise CLIError(f"key file {path} is readable by others: chmod 600 {shlex.quote(str(path))}")
    try:
        key = SigningKey.from_jwk(json.loads(text))
    except (ValueError, ATPError) as e:
        raise CLIError(f"key file {path}: not a private ML-DSA JWK ({e})") from None
    if kid is not None and key.kid != kid:
        raise CLIError(f"key file {path} holds kid {key.kid!r}, the config names {kid!r}")
    return key


def kms_signer(arn: str, kid: str) -> Signer:
    """A signer whose key stays in AWS KMS (extra ``aws``)."""
    try:
        from atp.construct.aws import KmsSigner
    except ImportError:
        raise CLIError("a KMS key needs the AWS backend: pip install 'atp-python[aws]'") from None
    try:
        return KmsSigner(arn, kid=kid)
    except Exception as e:  # botocore errors: credentials, permissions, key spec
        raise CLIError(f"KMS key {arn}: {e}") from None


def load_signer(config: ConstructConfig, ref: dict[str, Any] | None = None) -> Signer:
    ref = ref or config.key
    if ref["kind"] == "kms":
        if not ref.get("arn"):
            raise CLIError(
                "the config names a KMS key without its ARN: after `cdk deploy`, run "
                f"`{PROG} init --backend aws --kms-key-arn <SigningKeyArn> --force`"
            )
        return kms_signer(ref["arn"], ref["kid"])
    return read_key_file(config.resolve(ref["path"]), ref["kid"])


def public_jwk(config: ConstructConfig, ref: dict[str, Any]) -> VerifyingKey | None:
    """The public key of a file key without its private part (``None`` for KMS)."""
    if ref["kind"] != "file":
        return None
    try:
        jwk = json.loads(config.resolve(ref["path"]).read_text(encoding="utf-8"))
        return VerifyingKey.from_jwk({"kty": "AKP", "alg": jwk["alg"], "pub": jwk["pub"]})
    except (OSError, ValueError, KeyError, ATPError):
        return None


def fingerprint(key: VerifyingKey) -> str:
    return "sha256:" + sha256(key.public_bytes).hexdigest()[:32]


def next_kid(kid: str, taken: set[str]) -> str:
    """``k1`` → ``k2``, ``kms-1`` → ``kms-2``, ``key`` → ``key-2``, skipping ``taken``."""
    match = re.fullmatch(r"(.*?)(\d+)", kid)
    stem, n = (match.group(1), int(match.group(2))) if match else (kid + "-", 1)
    while True:
        n += 1
        candidate = f"{stem}{n}"
        if candidate not in taken and candidate != kid:
            return validate_kid(candidate)


# ---------------------------------------------------------------------------
# Exchange
# ---------------------------------------------------------------------------


def api_key(args: argparse.Namespace) -> str:
    value = getattr(args, "api_key", None) or os.environ.get(API_KEY_ENV)
    if not value:
        raise CLIError(
            f"an Exchange API key is needed: set {API_KEY_ENV} (from the Exchange console)"
        )
    return str(value)


def make_client(config: ConstructConfig, key: str, signer: Signer | None) -> ATPClient:
    return ATPClient(
        ATPConfig(
            api_key=key,
            exchange_url=config.exchange_url,
            signing_key=signer,
            proof_ttl_seconds=config.proof_ttl_seconds,
        )
    )


def _key_entry(key: RegisteredKey) -> dict[str, Any]:
    return {
        "kid": key.kid,
        "alg": key.alg,
        "fingerprint": fingerprint(key.key),
        "valid_from": canonical_timestamp(key.valid_from) if key.valid_from else None,
        "valid_until": canonical_timestamp(key.valid_until) if key.valid_until else None,
        "compromised_since": (
            canonical_timestamp(key.compromised_since) if key.compromised_since else None
        ),
        "valid_now": key.valid_at(datetime.now(UTC)),
    }


def _registered(history: list[RegisteredKey], signer: Signer) -> RegisteredKey | None:
    for key in history:
        if key.kid == signer.kid and key.key.public_bytes == signer.public_key.public_bytes:
            return key
    return None


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------


def cmd_init(args: argparse.Namespace) -> int:
    path = config_path(args)
    previous: ConstructConfig | None = None
    if path.exists():
        if not args.force:
            raise CLIError(f"{path} exists: pass --force to rewrite it (keys are kept)")
        try:
            previous = ConstructConfig.load(path)
        except CLIError:
            previous = None
    exchange_url = args.exchange_url or os.environ.get("ATP_EXCHANGE_URL")
    if not exchange_url:
        raise CLIError("--exchange-url is required (or set ATP_EXCHANGE_URL)")
    exchange_url = exchange_url.rstrip("/")
    backend = args.backend
    use_kms = bool(args.kms_key_arn) or backend == "aws"
    kid = validate_kid(args.kid or (KMS_KID if use_kms else "k1"))

    config = ConstructConfig(
        path=path,
        exchange_url=exchange_url,
        name=args.name,
        key={},
        backend=backend,
        url=args.url,
        grants=args.grants,
        state_dir=args.state_dir,
        proof_ttl_seconds=args.proof_ttl_seconds,
        lenient_hosts=list(args.lenient_host or []),
        challenge_probability=args.challenge_probability,
    )
    same = previous is not None and (previous.exchange_url, previous.name) == (
        exchange_url,
        args.name,
    )
    if previous is not None and same:
        config.registration = previous.registration
        config.previous_keys = previous.previous_keys

    lines: list[str] = []
    if previous is not None and same and not (args.kid or args.key_file or args.kms_key_arn):
        # Rewriting the config of the same Construct keeps its current key (after rotations).
        config.key = previous.key
        if previous.key["kind"] == "file":
            load_signer(config)
        lines.append(f"Key:     {previous.key['kid']} (kept from {path})")
    elif use_kms:
        config.key = {"kind": "kms", "kid": kid, "arn": args.kms_key_arn}
        lines += _kms_guidance(args.kms_key_arn, kid, backend)
    else:
        key_file = args.key_file or f"keys/{kid}.jwk.json"
        key_path = config.resolve(key_file)
        if key_path.exists():
            read_key_file(key_path, kid)
            lines.append(f"Key:     {key_path} (kept; kid {kid})")
        else:
            key = SigningKey.generate(alg=ML_DSA_65, kid=kid)
            write_key_file(key_path, key)
            lines.append(
                f"Key:     {key_path} (new ML-DSA-65 key, kid {kid}, "
                f"{fingerprint(key.public_key)}, mode 0600)"
            )
        config.key = {"kind": "file", "kid": kid, "path": key_file}
        lines.append("         Keep it private and backed up: it is this Construct's identity.")

    grants_path = config.resolve(config.grants)
    if grants_path.exists():
        load_grants(grants_path)
        lines.append(f"Grants:  {grants_path} (kept; valid)")
    else:
        grants_path.parent.mkdir(parents=True, exist_ok=True)
        text = (
            _toml_skeleton()
            if grants_path.suffix == ".toml"
            else json.dumps(skeleton(), indent=2) + "\n"
        )
        grants_path.write_text(text, encoding="utf-8")
        lines.append(f"Grants:  {grants_path} (skeleton: edit the capabilities it lists)")
    config.save()
    print(f"Config:  {path}")
    print("\n".join(lines))
    print()
    print("Next:")
    print(f"  export {API_KEY_ENV}=…            # an API key from the Exchange console")
    print(f"  {PROG} register")
    if backend == "local":
        print(f"  {PROG} serve")
    else:
        print(f"  {PROG} deploy-info")
    return 0


def _kms_guidance(arn: str | None, kid: str, backend: str) -> list[str]:
    lines = [f"Key:     AWS KMS {arn or '(ARN to be set after deploy)'} (kid {kid})"]
    lines += [
        "         The private key stays in KMS. The key is key spec ML_DSA_65, key usage",
        "         SIGN_VERIFY; whoever runs register and rotate-key needs kms:GetPublicKey",
        "         and kms:Sign on it (and the aws extra: pip install 'atp-python[aws]').",
    ]
    if backend == "aws":
        lines += [
            "         deploy/aws creates this key (stack output SigningKeyArn) and its",
            f"         function signs as kid {KMS_KID}. After `cdk deploy`, record it with",
            f"         `{PROG} init --backend aws --kms-key-arn <SigningKeyArn> --force`.",
        ]
    else:
        lines += [
            "         To create one: aws kms create-key --key-spec ML_DSA_65 "
            "--key-usage SIGN_VERIFY",
            "         `serve` signs through KMS on every commit; prefer a file key for local runs.",
        ]
    return lines


def _toml_skeleton() -> str:
    return (
        "version = 1\n\n"
        "[[capabilities]]\n"
        'cmd = "/contacts"\n'
        'description = "Read CRM contacts (proxied with the credential ATP_SECRET_CRM)"\n'
        'pol = [["==", ".region", "EU"]]\n'
        "max_depth = 1\n"
        "[capabilities.proxy]\n"
        'url = "https://crm.internal.example/contacts"\n'
        'method = "GET"\n'
        'secret = "crm"\n'
        'name = "readContacts"\n\n'
        "[[capabilities]]\n"
        'cmd = "/kb"\n'
        'description = "Search the knowledge base (an ATP-compliant Toolbox)"\n'
        "[capabilities.link]\n"
        'url = "https://kb.example.com/"\n'
        'did = "did:web:exchange.example.com:systems:kb1"\n'
        'transport = "http"\n'
        'tool = "search"\n'
    )


# ---------------------------------------------------------------------------
# register
# ---------------------------------------------------------------------------


async def _register(config: ConstructConfig, key: str, signer: Signer) -> dict[str, Any]:
    client = make_client(config, key, signer)
    try:
        registration = await client.register_system(
            config.name,
            system_type="construct",
            url=config.url,
            proof_ttl_seconds=config.proof_ttl_seconds,
            keys=[signer],
        )
        system = await client.get_system(registration.system_id)
        history = await client.get_key_history(registration.system_id)
    finally:
        await client.close()
    if system.type != "construct":
        raise CLIError(
            f"the name {config.name!r} is registered with type {system.type} "
            f"({registration.system_id}); choose another name"
        )
    found = _registered(history, signer)
    if found is None or not found.valid_at(datetime.now(UTC)):
        raise CLIError(
            f"registered as {registration.system_id}, but key {signer.kid} is not a currently "
            "valid key of that system: a re-registration leaves keys unchanged (spec §4.5). "
            f"Use the key it was registered with, or add this one with `{PROG} rotate-key` "
            "signed by a current key"
        )
    return {
        "system_id": registration.system_id,
        "system_uri": registration.system_uri,
        "did": registration.did,
        "registered_at": canonical_timestamp(registration.registered_at),
        "url_verified": registration.url_verified,
    }


def require_url(config: ConstructConfig) -> str:
    """The config's ``url``, which a registration MUST include (spec §4.5)."""
    if not config.url:
        raise CLIError(
            "a registration must include url (spec §4.5): the public URL at which the "
            "Construct's Challenges are answered; pass --url URL (to init or register)"
        )
    return config.url


def cmd_register(args: argparse.Namespace) -> int:
    config = ConstructConfig.load(config_path(args))
    if args.url:
        config.url = args.url
    require_url(config)
    signer = load_signer(config)
    registration = asyncio.run(_register(config, api_key(args), signer))
    recorded = config.system_id
    if recorded and recorded != registration["system_id"] and not args.force:
        raise CLIError(
            f"the Exchange returned system {registration['system_id']}, but the config records "
            f"{recorded}: check the Exchange URL and API key, or pass --force to record the new one"
        )
    again = recorded == registration["system_id"]
    url_verified = registration.pop("url_verified")
    config.registration = registration
    config.save()
    print(f"{'Already registered' if again else 'Registered'}: {config.name} (construct)")
    print(f"  system id:  {registration['system_id']}")
    print(f"  system URI: {registration['system_uri']}")
    print(f"  DID:        {registration['did']}")
    print(f"  key:        {signer.kid} {fingerprint(signer.public_key)}")
    print(f"  url:        {config.url} ({'verified' if url_verified else 'not verified'})")
    return 0


# ---------------------------------------------------------------------------
# rotate-key
# ---------------------------------------------------------------------------


def cmd_rotate_key(args: argparse.Namespace) -> int:
    config = ConstructConfig.load(config_path(args))
    if not config.system_id:
        raise CLIError(f"not registered: run `{PROG} register` first")
    key = api_key(args)
    current = load_signer(config)
    taken = {current.kid} | {str(k["kid"]) for k in config.previous_keys if k.get("kid")}
    new_kid = validate_kid(args.new_kid or next_kid(current.kid, taken))
    if new_kid in taken:
        raise CLIError(f"kid {new_kid} was used before by this Construct; choose another")
    if args.kms_key_arn:
        new_ref: dict[str, Any] = {"kind": "kms", "kid": new_kid, "arn": args.kms_key_arn}
        new_signer = kms_signer(args.kms_key_arn, new_kid)
    else:
        key_file = args.key_file or f"keys/{new_kid}.jwk.json"
        key_path = config.resolve(key_file)
        if key_path.exists():  # a previous attempt that did not finish
            new_signer = read_key_file(key_path, new_kid)
        else:
            new_signer = SigningKey.generate(alg=ML_DSA_65, kid=new_kid)
            write_key_file(key_path, new_signer)
        new_ref = {"kind": "file", "kid": new_kid, "path": key_file}
    until = None if args.keep_current else datetime.now(UTC) + timedelta(seconds=args.retire_after)

    async def change() -> bool:
        client = make_client(config, key, current)
        try:
            history = await client.get_key_history(config.system_id or "")
            if _registered(history, new_signer) is not None:
                return False  # the Exchange already holds it: a rerun after a lost reply
            if any(k.kid == new_kid for k in history):
                raise CLIError(f"kid {new_kid} is already registered with another key")
            await client.change_keys(
                add=[new_signer],
                retire={current.kid: until} if until else None,
                signed_by=current,
                system_id=config.system_id,
            )
            return True
        finally:
            await client.close()

    changed = asyncio.run(change())
    retired = dict(config.key)
    retired["valid_until"] = canonical_timestamp(until) if until else None
    config.previous_keys.append(retired)
    config.key = new_ref
    config.save()
    print(
        f"{'Added' if changed else 'Already added'}: key {new_kid} {fingerprint(new_signer.public_key)}"
    )
    if until:
        print(f"Retiring: key {current.kid}, valid until {canonical_timestamp(until)}")
    else:
        print(f"Kept: key {current.kid} stays valid (retire it later with rotate-key)")
    print(
        "Restart `serve` (or update the deployed function's key) before the old key's "
        "valid_until: signatures made with it afterward do not verify."
    )
    return 0


# ---------------------------------------------------------------------------
# serve
# ---------------------------------------------------------------------------


def build_construct(
    config: ConstructConfig,
    key: str,
    *,
    signer: Signer | None = None,
    grants: GrantsFile | None = None,
) -> Construct:
    """The Construct of ``config`` on the local backend (SQLite, files, ``ATP_SECRET_*``)."""
    from atp.construct.local import (
        EnvSecrets,
        FileObjectStore,
        LocalScheduler,
        SQLiteKeyValueStore,
    )

    signer = signer or load_signer(config)
    grants = grants or load_grants(config.resolve(config.grants))
    state = config.resolve(config.state_dir)
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    client = make_client(config, key, signer)
    local: dict[str, Any] = {}
    if config.max_local_servers is not None:
        local["max_local_servers"] = config.max_local_servers
    if config.local_server_grace_seconds is not None:
        local["local_server_grace_seconds"] = config.local_server_grace_seconds
    return Construct(
        client=client,
        signer=signer,
        kv=SQLiteKeyValueStore(state / "construct.db"),
        objects=FileObjectStore(state / "proofs"),
        secrets=EnvSecrets(),
        scheduler=LocalScheduler(),
        routes=grants.routes(),
        settings=Settings(
            challenge_probability=config.challenge_probability,
            lenient_hosts=configured_lenient_hosts(config),
            **local,
        ),
        archive=configured_archive(config, client, signer),
    )


def configured_archive(
    config: ConstructConfig, client: ATPClient, signer: Signer
) -> HttpProofArchive | None:
    """
    The Proof archive: ``ATP_CONSTRUCT_ARCHIVE_URL`` and ``ATP_CONSTRUCT_ARCHIVE_DID``
    when set, else the config's ``archive_url`` and ``archive_did``; ``None`` without
    either. One without the other is an error.
    """
    url = os.environ.get(ARCHIVE_URL_ENV) or config.archive_url
    did = os.environ.get(ARCHIVE_DID_ENV) or config.archive_did
    if not url and not did:
        return None
    if not url or not did:
        raise CLIError(
            "a Proof archive needs both archive_url and archive_did "
            f"({ARCHIVE_URL_ENV}, {ARCHIVE_DID_ENV})"
        )
    if not did.startswith("did:web:"):
        raise CLIError(f"archive_did: a did:web DID, got {did!r}")
    return HttpProofArchive(url, did, client=client, signer=signer)


def config_archive_url(config: ConstructConfig) -> str | None:
    return os.environ.get(ARCHIVE_URL_ENV) or config.archive_url


def configured_lenient_hosts(config: ConstructConfig) -> tuple[str, ...]:
    """The lenient address's hostnames: ``ATP_CONSTRUCT_LENIENT_HOSTS`` when set, else
    the config's ``lenient_hosts``."""
    env = os.environ.get(LENIENT_HOSTS_ENV)
    if env is not None:
        return tuple(h.strip() for h in env.split(",") if h.strip())
    return tuple(config.lenient_hosts)


def serve_app(construct: Construct, config: ConstructConfig) -> Any:
    """
    An ASGI application serving the Construct; on startup it registers (idempotently,
    spec §4.5), checks that the Exchange returns the system the config records, and
    commits the uses whose streams a stopped Construct left open (spec §7.8,
    ``Construct.recover_streams``) and ends the session turns it left under way
    (``Sessions.recover``); idle sessions are closed by the scheduler's events.
    """
    inner = asgi(ConstructApp(construct))

    async def application(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "lifespan":
            await inner(scope, receive, send)
            return
        while True:
            event = await receive()
            if event["type"] == "lifespan.startup":
                try:
                    registration = await construct.start(config.name, url=config.url)
                    if config.system_id and registration.system_id != config.system_id:
                        raise CLIError(
                            f"the Exchange returned system {registration.system_id}, "
                            f"the config records {config.system_id}"
                        )
                    await construct.recover_streams()
                    # This process alone serves its state directory: a turn another
                    # process left under way ends now, as interrupted (spec §7.8).
                    await construct.sessions.recover(orphaned=True)
                except Exception as e:
                    await send({"type": "lifespan.startup.failed", "message": str(e)})
                    return
                await send({"type": "lifespan.startup.complete"})
            elif event["type"] == "lifespan.shutdown":
                await construct.close()  # ends the local server processes
                await construct.drain()
                await construct.client.close()
                await send({"type": "lifespan.shutdown.complete"})
                return

    return application


def cmd_serve(args: argparse.Namespace) -> int:
    config = ConstructConfig.load(config_path(args))
    if config.backend != "local":
        raise CLIError(f"the {config.backend} backend runs in the cloud: see `{PROG} deploy-info`")
    try:
        import uvicorn  # noqa: F401  (the serve extra)
    except ImportError:
        raise CLIError(
            "serve needs an ASGI server: pip install 'atp-python[serve]' (uvicorn), or mount "
            "atp.construct.asgi(ConstructApp(construct)) on another"
        ) from None
    require_url(config)
    grants = load_grants(config.resolve(config.grants))
    if grants.lenient_agents() and not configured_lenient_hosts(config):
        labels = ", ".join(a.token.label for a in grants.lenient_agents() if a.token)
        raise CLIError(
            f"lenient token access ({labels}) needs a lenient address: set lenient_hosts in "
            f"the config file or {LENIENT_HOSTS_ENV}"
        )
    construct = build_construct(config, api_key(args), grants=grants)
    tls = bool(args.ssl_certfile)
    if not tls and args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"{PROG}: warning: serving plain HTTP on {args.host}; ATP transport is TLS 1.3 with "
            "X25519MLKEM768 (spec §7.7): pass --ssl-certfile, or terminate TLS in front",
            file=sys.stderr,
        )
    try:
        server = uvicorn_server(
            serve_app(construct, config),
            host=args.host,
            port=args.port,
            certfile=args.ssl_certfile,
            keyfile=args.ssl_keyfile,
            lenient_hosts=construct.settings.lenient_hosts,
            log_level=args.log_level,
            lifespan="on",
        )
    except (TransportSecurityError, OSError, ssl.SSLError) as e:
        raise CLIError(f"cannot serve TLS: {e}") from e
    routes = ", ".join(r.endpoint for r in construct.routes) or "none"
    scheme = "https" if tls else "http"
    print(f"Serving {config.name} at {scheme}://{args.host}:{args.port}/ (MCP endpoints: {routes})")
    if grants.local_servers():
        print(
            f"Local servers: {', '.join(grants.local_servers())} (one process per Task, in the "
            "configured folder, with only the configured environment)."
        )
    if construct.archive is not None:
        print(f"Proof archive: {config_archive_url(config)} (every Proof is stored there first).")
    if construct.settings.lenient_hosts:
        where = (
            "this process accepts classical TLS 1.3 key exchange for those names only"
            if tls
            else "its TLS terminator in front must also accept classical key exchange"
        )
        print(
            f"Lenient address: {', '.join(construct.settings.lenient_hosts)}; {where}: traffic "
            "there may be readable in future by anyone who recorded it; the records stay "
            "post-quantum signed."
        )
    server.run()
    return 0 if getattr(server, "started", True) else 1


# ---------------------------------------------------------------------------
# deploy-info
# ---------------------------------------------------------------------------


def deploy_steps(config: ConstructConfig, grants: GrantsFile, account: str, region: str) -> str:
    """The AWS deployment of ``config``, as commands to run (none is run here)."""
    if grants.local_servers():
        raise CLIError(
            f"{', '.join(grants.local_servers())}: a local server (stdio) runs on its "
            f"principal's computer with `{PROG} serve`; a deployed Construct cannot serve it"
        )
    q = shlex.quote
    routes = json.dumps(grants.route_entries(), separators=(",", ":"))
    cdk = 'PATH="$PWD/.venv/bin:$PATH" .cdk-cli/node_modules/.bin/cdk'
    context = [
        f"-c atp:exchangeUrl={q(config.exchange_url)}",
        f"-c atp:constructName={q(config.name)}",
        f"-c atp:routes={q(routes)}",
        f"-c atp:proofTtlSeconds={config.proof_ttl_seconds}",
        f"-c atp:challengeProbability={config.challenge_probability}",
    ]
    out = [
        f"# Deploy the Construct {config.name!r} to AWS (deploy/aws). Nothing here has been run.",
        "# Needs: AWS credentials for the target account, Docker, Node.js, and uv.",
        "",
        "# 1. A checkout of the SDK at this version (the CDK app and the image build from it)",
        f"git clone {REPOSITORY} && cd atp-python",
        "",
        "# 2. Build the image (cdk deploy builds and pushes it too; this checks the build)",
        "docker build --platform linux/arm64 -f deploy/aws/Dockerfile -t atp-construct .",
        "",
        "# 3. The CDK libraries and CLI, kept in deploy/aws",
        "cd deploy/aws",
        "uv venv .venv && uv pip install --python .venv/bin/python -r requirements.txt",
        f"npm install --prefix .cdk-cli aws-cdk@{CDK_VERSION}",
        "",
        "# 4. Once per account and region",
        f"{cdk} bootstrap aws://{account}/{region}",
        "",
        "# 5. Deploy (outputs: ConstructUrl, SigningKeyArn, ApiKeyParameter, StateTable, ProofBucket)",
        f"AWS_REGION={region} {cdk} deploy AtpConstruct \\\n  " + " \\\n  ".join(context),
        "",
        "# 6. The Exchange API key, and the credential of each proxied service",
        "#    (SecureString parameters, encrypted with the AWS managed key aws/ssm)",
        f"aws ssm put-parameter --name {PARAMETER_PREFIX}exchange-api-key --type SecureString "
        f'--overwrite --value "${API_KEY_ENV}"',
    ]
    for name in grants.secrets():
        out.append(
            f"aws ssm put-parameter --name {PARAMETER_PREFIX}{name} --type SecureString "
            f'--overwrite --value "$ATP_SECRET_{name.upper().replace("-", "_")}"'
        )
    out += ["", f"# 7. The key the function signs with: the stack's KMS key, kid {KMS_KID}"]
    if config.key["kind"] == "kms" and config.key.get("arn"):
        out.append(f"#    The config names KMS key {config.key['arn']} (kid {config.key['kid']}).")
        out.append("#    It must be the stack's SigningKeyArn and kid kms-1; then:")
        out.append(f"{PROG} register")
    elif config.system_id:
        out += [
            f"#    {config.system_id} is registered with key {config.key['kid']}; a",
            "#    re-registration leaves keys unchanged (spec §4.5), so add the KMS key:",
            f"{PROG} rotate-key --kms-key-arn <SigningKeyArn> --new-kid {KMS_KID}",
        ]
    else:
        out += [
            "#    Not yet registered: record the KMS key, then register with it",
            "#    (the function also registers itself on its first request):",
            f"{PROG} init --backend aws --exchange-url {q(config.exchange_url)} "
            f"--name {q(config.name)} --kms-key-arn <SigningKeyArn> --force",
            f"{PROG} register --url <ConstructUrl>",
        ]
    out += [
        "",
        "# 8. Check",
        f"{PROG} status",
        "",
        "# Transport (spec §7.7): the function's outbound requests use Debian 13's OpenSSL 3.5,",
        "# which offers X25519MLKEM768. AWS terminates inbound TLS at the function URL; check",
        "# that it negotiates X25519MLKEM768 for your callers, or put a TLS 1.3 ML-KEM-only",
        "# endpoint in front of it.",
    ]
    return "\n".join(out)


def cmd_deploy_info(args: argparse.Namespace) -> int:
    config = ConstructConfig.load(config_path(args))
    grants = load_grants(config.resolve(config.grants))
    print(deploy_steps(config, grants, args.account, args.region))
    return 0


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------


async def _status(config: ConstructConfig, key: str, limit: int) -> dict[str, Any]:
    system_id = config.system_id or ""
    client = make_client(config, key, None)
    try:
        system = await client.get_system(system_id)
        history = await client.get_key_history(system_id)
        commits = await client.get_system_commits(system_id, limit=limit)
    finally:
        await client.close()
    return {
        "system": {
            "system_id": system.system_id,
            "type": system.type,
            "name": system.name,
            "url": system.url,
            "registered_at": canonical_timestamp(system.created_at) if system.created_at else None,
            "proof_ttl_seconds": system.proof_ttl_seconds,
        },
        "keys": [_key_entry(k) for k in history],
        "tasks": [
            {
                "task_id": str(c.task_id),
                "status": c.status.value if hasattr(c.status, "value") else str(c.status),
                "created_at": canonical_timestamp(c.created_at),
                "cataloged_at": canonical_timestamp(c.cataloged_at) if c.cataloged_at else None,
                "dependencies": len(c.proof_sketch.dependencies),
            }
            for c in commits
        ],
    }


def cmd_status(args: argparse.Namespace) -> int:
    config = ConstructConfig.load(config_path(args))
    local = public_jwk(config, config.key)
    report: dict[str, Any] = {
        "config": str(config.path),
        "name": config.name,
        "exchange_url": config.exchange_url,
        "backend": config.backend,
        "key": {
            **{k: v for k, v in config.key.items() if k != "valid_until"},
            "fingerprint": fingerprint(local) if local else None,
        },
        "registration": config.registration,
    }
    if config.system_id:
        report["exchange"] = asyncio.run(_status(config, api_key(args), args.limit))
        registered = [k for k in report["exchange"]["keys"] if k["kid"] == config.key["kid"]]
        report["key"]["registered"] = bool(
            registered
            and registered[0]["valid_now"]
            and (local is None or registered[0]["fingerprint"] == report["key"]["fingerprint"])
        )
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"Construct {config.name}  ({config.backend} backend, config {config.path})")
    print(f"Exchange  {config.exchange_url}")
    where = config.key.get("path") or config.key.get("arn") or "(ARN not set)"
    print(
        f"Key       {config.key['kid']} ({config.key['kind']}: {where})"
        + (f" {report['key']['fingerprint']}" if local else "")
    )
    if not config.system_id:
        print(f"Not registered: run `{PROG} register`")
        return 0
    exchange = report["exchange"]
    system = exchange["system"]
    did = (config.registration or {}).get("did")
    print(f"System    {system['system_id']} ({system['type']}) {did}")
    print(f"URL       {system['url'] or '-'}")
    if not report["key"]["registered"]:
        print(f"Warning   key {config.key['kid']} is not a currently valid key of this system")
    print("Keys at the Exchange:")
    for k in exchange["keys"]:
        state = "valid" if k["valid_now"] else "not valid"
        if k["compromised_since"]:
            state = f"compromised since {k['compromised_since']}"
        elif k["valid_until"]:
            state += f", until {k['valid_until']}"
        mark = "*" if k["kid"] == config.key["kid"] else " "
        print(f"  {mark} {k['kid']:<12} {k['alg']}  {k['fingerprint']}  {state}")
    print(f"Recent Tasks ({len(exchange['tasks'])}):")
    if not exchange["tasks"]:
        print("  none committed yet")
    for t in exchange["tasks"]:
        print(
            f"  {t['task_id']}  {t['status']:<9}  {t['created_at']}  "
            f"dependencies {t['dependencies']}"
        )
    return 0


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--config",
        metavar="PATH",
        help=f"config file (default: ${CONFIG_ENV} or ./{DEFAULT_CONFIG})",
    )
    exchange = argparse.ArgumentParser(add_help=False)
    exchange.add_argument(
        "--api-key",
        metavar="KEY",
        help=f"Exchange API key (default: ${API_KEY_ENV}; prefer the variable)",
    )

    p = argparse.ArgumentParser(
        prog=PROG,
        description="Create and run an ATP Construct with keys you hold (ATP v0.3 §4.3, §8.5).",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {_version()}")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    init = sub.add_parser(
        "init",
        parents=[common],
        help="generate keys and write the config and grants files",
        description="Generate an ML-DSA-65 key (or name a KMS key) and write the config "
        "file and a grants file skeleton. Existing key and grants files are kept.",
    )
    init.add_argument("--exchange-url", metavar="URL", help="Exchange (default: $ATP_EXCHANGE_URL)")
    init.add_argument("--name", required=True, help="system name to register")
    init.add_argument(
        "--url",
        metavar="URL",
        help="public URL the Construct is served at, where its Challenges are answered "
        "(required to register, spec §4.5)",
    )
    init.add_argument("--backend", choices=BACKENDS, default="local", help="default: local")
    init.add_argument("--kid", help="key id (default: k1, or kms-1 for a KMS key)")
    init.add_argument(
        "--key-file", metavar="PATH", help="private key file (default: keys/<kid>.jwk.json)"
    )
    init.add_argument(
        "--kms-key-arn", metavar="ARN", help="use this AWS KMS ML_DSA_65 key instead of a file"
    )
    init.add_argument(
        "--grants", metavar="PATH", default="grants.json", help="grants file (.json or .toml)"
    )
    init.add_argument(
        "--state-dir", metavar="PATH", default=".atp-construct", help="local backend state"
    )
    init.add_argument(
        "--proof-ttl-seconds",
        type=int,
        default=DEFAULT_PROOF_TTL,
        metavar="N",
        help="Proof retention to register (default: 90 days)",
    )
    init.add_argument(
        "--challenge-probability",
        type=float,
        default=DEFAULT_CHALLENGE_PROBABILITY,
        metavar="P",
        help="chance of challenging the agent's Task at close (default: 0.1)",
    )
    init.add_argument(
        "--lenient-host",
        action="append",
        metavar="HOST",
        help="hostname of a lenient address, served only to lenient tokens (repeatable)",
    )
    init.add_argument("--force", action="store_true", help="rewrite an existing config file")
    init.set_defaults(func=cmd_init)

    register = sub.add_parser(
        "register",
        parents=[common, exchange],
        help="register the Construct with its key and key_proof",
        description="Register the Construct (type construct) with its key and a key_proof "
        "(spec §4.5), and record its system id and DID. Safe to run again.",
    )
    register.add_argument(
        "--url",
        metavar="URL",
        help="public URL, where Challenges are answered (required, spec §4.5; recorded in the config)",
    )
    register.add_argument(
        "--force", action="store_true", help="record a system id other than the one recorded"
    )
    register.set_defaults(func=cmd_register)

    rotate = sub.add_parser(
        "rotate-key",
        parents=[common, exchange],
        help="add a key and retire the current one",
        description="Add a new key and retire the current one (POST /systems/{id}/keys, "
        "spec §4.6), signed by the current key and by the new one.",
    )
    rotate.add_argument("--new-kid", metavar="KID", help="new key id (default: next of current)")
    rotate.add_argument(
        "--key-file", metavar="PATH", help="new key file (default: keys/<kid>.jwk.json)"
    )
    rotate.add_argument("--kms-key-arn", metavar="ARN", help="the new key is this KMS key")
    rotate.add_argument(
        "--retire-after",
        type=int,
        default=DEFAULT_RETIRE_AFTER,
        metavar="SECONDS",
        help="the current key stays valid this long (default: 3600)",
    )
    rotate.add_argument(
        "--keep-current", action="store_true", help="add the new key without retiring"
    )
    rotate.set_defaults(func=cmd_rotate_key)

    serve = sub.add_parser(
        "serve",
        parents=[common, exchange],
        help="run the Construct locally (needs the serve extra)",
        description="Run the Construct on the local backend under uvicorn. With "
        "--ssl-certfile it serves TLS 1.3 with X25519MLKEM768 only, refusing a client "
        "without it with the alert insufficient_security (spec §7.7; the lenient "
        "address's names also accept classical key exchange); otherwise terminate TLS "
        "in front of it.",
    )
    serve.add_argument("--host", default="127.0.0.1", help="default: 127.0.0.1")
    serve.add_argument("--port", type=int, default=8080, help="default: 8080")
    serve.add_argument("--ssl-certfile", metavar="PATH", help="TLS certificate chain (PEM)")
    serve.add_argument("--ssl-keyfile", metavar="PATH", help="TLS private key (PEM)")
    serve.add_argument(
        "--log-level", default="info", choices=("critical", "error", "warning", "info", "debug")
    )
    serve.set_defaults(func=cmd_serve)

    deploy = sub.add_parser(
        "deploy-info",
        parents=[common],
        help="print the AWS deployment steps (runs nothing)",
        description="Print the commands that deploy this Construct to AWS with deploy/aws. "
        "Nothing is run.",
    )
    deploy.add_argument("--account", default="<ACCOUNT>", help="AWS account id")
    deploy.add_argument("--region", default="<REGION>", help="AWS region")
    deploy.set_defaults(func=cmd_deploy_info)

    status = sub.add_parser(
        "status",
        parents=[common, exchange],
        help="show the registration, keys, and recent Tasks",
        description="Show the registration, the key history, and recent Tasks at the Exchange.",
    )
    status.add_argument("--limit", type=int, default=10, metavar="N", help="Tasks to show")
    status.add_argument("--json", action="store_true", help="machine-readable output")
    status.set_defaults(func=cmd_status)
    return p


def _version() -> str:
    from atp import __version__

    return __version__


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (CLIError, GrantsError, ATPError) as e:
        print(f"{PROG}: error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
