"""Import existing local CLI logins and environment tokens into the vault."""

from __future__ import annotations

import base64
import binascii
import configparser
import json
import os
import re
import subprocess
from pathlib import Path

from . import catalog
from .models import BatonError, Credential


class ImportError_(BatonError):
    """Could not import a credential from local state."""


_DEFAULT_ENV_VARS: dict[str, tuple[str, ...]] = {
    "github": ("GH_TOKEN", "GITHUB_TOKEN"),
    "gitlab": ("GITLAB_TOKEN", "GLAB_TOKEN"),
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "huggingface": ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"),
    "pypi": ("UV_PUBLISH_TOKEN", "TWINE_PASSWORD", "POETRY_PYPI_TOKEN_PYPI"),
    "cloudflare": ("CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"),
    "stripe": ("STRIPE_API_KEY", "STRIPE_SECRET_KEY"),
    "slack": ("SLACK_BOT_TOKEN", "SLACK_TOKEN"),
    "npm": ("NPM_TOKEN",),
}


def import_credential(
    provider: str,
    *,
    name: str | None = None,
    profile: str = "default",
    from_path: str | Path | None = None,
    from_env: str | None = None,
) -> Credential:
    """Detect and import an existing local credential for `provider`."""
    provider = provider.strip().lower()
    cred_name = name or provider
    if from_path is not None and from_env is not None:
        raise ImportError_("choose either --from-path or --from-env")
    path = Path(from_path).expanduser() if from_path is not None else None

    if from_env is not None:
        val = os.environ.get(from_env, "").strip()
        if not val:
            raise ImportError_(f"environment variable {from_env!r} is not set or empty")
        return catalog.build_credential(cred_name, provider, {"token": val})

    if provider == "github":
        values = _import_github(path)
    elif provider == "aws":
        values = _import_aws(path, profile)
    elif provider == "npm":
        values = _import_npm(path)
    elif provider == "kube":
        values = _import_kube(path)
    elif provider == "gcp":
        values = _import_gcp(path)
    elif provider == "docker":
        values = _import_docker(path, None if profile == "default" else profile)
    elif provider == "ssh":
        values = _import_ssh(path)
    elif provider == "huggingface":
        values = _import_huggingface(path)
    elif provider == "pypi":
        values = _import_pypi(path)
    else:
        values = _import_from_env_or_file(provider, path)

    return catalog.build_credential(cred_name, provider, values)


_AUTO_IMPORT_ORDER: tuple[str, ...] = (
    "github",
    "aws",
    "anthropic",
    "openai",
    "huggingface",
    "npm",
    "pypi",
    "kube",
    "gcp",
    "docker",
    "gitlab",
    "cloudflare",
    "stripe",
    "slack",
)


def import_all() -> list[Credential]:
    """Scan local CLI configs and environment variables and import all found credentials."""
    found: list[Credential] = []
    for provider in _AUTO_IMPORT_ORDER:
        try:
            found.append(import_credential(provider))
        except BatonError:
            continue
    return found


def _read_source(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except UnicodeDecodeError as exc:
        raise ImportError_(f"cannot read {path}: expected UTF-8 text") from exc
    except OSError as exc:
        raise ImportError_(f"cannot read {path}: {exc.strerror}") from exc


def _read_ini(path: Path) -> configparser.RawConfigParser:
    config = configparser.RawConfigParser()
    source = _read_source(path)
    if source is not None:
        try:
            config.read_string(source, source=str(path))
        except configparser.Error as exc:
            raise ImportError_(f"invalid INI configuration in {path}") from exc
    return config


def _import_github(path: Path | None) -> dict[str, str]:
    if path is None:
        try:
            proc = subprocess.run(
                ["gh", "auth", "token"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return {"token": proc.stdout.strip()}
        except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
            pass
        cfg_dir = os.environ.get("GH_CONFIG_DIR")
        hosts_path = (Path(cfg_dir) if cfg_dir else Path.home() / ".config" / "gh") / "hosts.yml"
    else:
        hosts_path = path

    text = _read_source(hosts_path)
    if text is not None:
        m_tok = re.search(r"^[ \t]*oauth_token:[ \t]*(\S+)", text, re.MULTILINE)
        token = m_tok.group(1).strip("\"'") if m_tok else ""
        if token:
            out = {"token": token}
            m_user = re.search(r"^[ \t]*user:[ \t]*(\S+)", text, re.MULTILINE)
            if m_user:
                out["user"] = m_user.group(1).strip("\"'")
            return out

    if path is not None:
        raise ImportError_(f"no GitHub token found in {path}")
    return _import_from_env_or_file("github", None)


def _import_aws(path: Path | None, profile: str) -> dict[str, str]:
    creds_path = path or (Path.home() / ".aws" / "credentials")
    config = _read_ini(creds_path)
    if config.has_section(profile):
        section = config[profile]
        akid = section.get("aws_access_key_id", "").strip()
        secret = section.get("aws_secret_access_key", "").strip()
        if akid and secret:
            out = {"access_key_id": akid, "secret_access_key": secret}
            if section.get("aws_session_token"):
                out["session_token"] = section["aws_session_token"].strip()
            region = section.get("region", "").strip()
            if not region:
                settings = _read_ini(creds_path.parent / "config")
                region_section = "default" if profile == "default" else f"profile {profile}"
                region = settings.get(region_section, "region", fallback="").strip()
            if region:
                out["region"] = region
            return out
    missing = f"no AWS credentials found for profile {profile!r} in {creds_path}"
    if path is not None or profile != "default":
        raise ImportError_(missing)
    akid = os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
    secret = os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
    if akid and secret:
        out = {"access_key_id": akid, "secret_access_key": secret}
        if os.environ.get("AWS_SESSION_TOKEN"):
            out["session_token"] = os.environ["AWS_SESSION_TOKEN"].strip()
        if os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"):
            out["region"] = (
                os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or ""
            ).strip()
        return out
    raise ImportError_(missing)


def _import_npm(path: Path | None) -> dict[str, str]:
    npmrc = path or (Path.home() / ".npmrc")
    source = _read_source(npmrc) or ""
    for line in source.splitlines():
        m = re.search(r"_authToken\s*=\s*(\S+)", line)
        token = m.group(1).strip("\"'") if m else ""
        if token:
            return {"token": token}
    if path is not None:
        raise ImportError_(f"no npm token found in {path}")
    return _import_from_env_or_file("npm", None)


def _import_kube(path: Path | None) -> dict[str, str]:
    kc = path or Path(os.environ.get("KUBECONFIG", "").split(":")[0] or (Path.home() / ".kube" / "config"))
    source = _read_source(kc)
    if source is None:
        raise ImportError_(f"kubeconfig not found at {kc}")
    return {"kubeconfig": source}


def _import_gcp(path: Path | None) -> dict[str, str]:
    adc = path or Path(
        os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
        or (Path.home() / ".config" / "gcloud" / "application_default_credentials.json")
    )
    source = _read_source(adc)
    if source is None:
        raise ImportError_(f"GCP credentials file not found at {adc}")
    return {"service_account_json": source}


def _import_docker(path: Path | None, registry: str | None) -> dict[str, str]:
    cfg_path = path or (Path.home() / ".docker" / "config.json")
    source = _read_source(cfg_path)
    if source is None:
        raise ImportError_(f"Docker config not found at {cfg_path}")
    try:
        data = json.loads(source)
    except (ValueError, RecursionError) as exc:
        location = f" at line {exc.lineno}" if isinstance(exc, json.JSONDecodeError) else ""
        raise ImportError_(f"invalid JSON in Docker config {cfg_path}{location}") from exc
    if not isinstance(data, dict):
        raise ImportError_(f"Docker config {cfg_path} must be an object")
    auths = data.get("auths")
    if auths is None:
        auths = {}
    if not isinstance(auths, dict):
        raise ImportError_(f"auths in Docker config {cfg_path} must be an object")
    targets = [registry] if registry else auths
    for reg in targets:
        entry = auths.get(reg)
        raw_auth = entry.get("auth") if isinstance(entry, dict) else None
        if not isinstance(raw_auth, str) or not raw_auth:
            continue
        try:
            decoded = base64.b64decode(raw_auth.encode("ascii"), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeError):
            continue
        user, _, password = decoded.partition(":")
        if user and password:
            return {"username": user, "password": password, "registry": reg}
    raise ImportError_(f"no decoded auth entry found in {cfg_path}")


def _import_ssh(path: Path | None) -> dict[str, str]:
    ssh_dir = Path.home() / ".ssh"
    candidates = [path] if path else [ssh_dir / "id_ed25519", ssh_dir / "id_rsa"]
    for cand in candidates:
        private_key = _read_source(cand)
        if private_key is None:
            continue
        out = {"private_key": private_key.rstrip("\n"), "key_name": cand.name}
        public_key = _read_source(cand.with_suffix(cand.suffix + ".pub"))
        if public_key is not None:
            out["public_key"] = public_key.rstrip("\n")
        known_hosts = _read_source(cand.parent / "known_hosts")
        if known_hosts is not None:
            out["known_hosts"] = known_hosts
        return out
    raise ImportError_("no SSH private key found in ~/.ssh")


def _import_huggingface(path: Path | None) -> dict[str, str]:
    hf_home = Path(os.environ.get("HF_HOME") or (Path.home() / ".cache" / "huggingface"))
    token_path = path or (hf_home / "token")
    token = (_read_source(token_path) or "").strip()
    if token:
        return {"token": token}
    if path is not None:
        raise ImportError_(f"no Hugging Face token found in {path}")
    return _import_from_env_or_file("huggingface", None)


def _import_pypi(path: Path | None) -> dict[str, str]:
    pypirc = path or (Path.home() / ".pypirc")
    token = _read_ini(pypirc).get("pypi", "password", fallback="").strip()
    if token:
        return {"token": token}
    if path is not None:
        raise ImportError_(f"no PyPI token found in {path}")
    return _import_from_env_or_file("pypi", None)


def _import_from_env_or_file(provider: str, path: Path | None) -> dict[str, str]:
    if path is not None:
        source = _read_source(path)
        if source is None:
            raise ImportError_(f"file not found: {path}")
        val = source.strip()
        if not val:
            raise ImportError_(f"file is empty: {path}")
        return {"token": val}
    for env_var in _DEFAULT_ENV_VARS.get(provider, ()):
        val = os.environ.get(env_var, "").strip()
        if val:
            return {"token": val}
    raise ImportError_(
        f"could not auto-detect {provider} credentials; pass --from-env VAR or --from-path PATH"
    )
