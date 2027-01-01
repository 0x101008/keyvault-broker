from __future__ import annotations

import base64
import getpass
import hashlib
import json
import os
import re
import secrets as pysecrets
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT = "keyvault-v1"
DEFAULT_PATH = Path(os.environ.get("KEYVAULT_PATH", Path.home() / ".keyvault" / "vault.json"))
MAX_OUTPUT = 2_000_000


class VaultError(Exception):
    """Expected, safe-to-display broker error."""


class PolicyError(VaultError):
    pass


def _chmod_private(path: Path) -> None:
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _derive(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value.encode("ascii"))


@dataclass
class Secret:
    name: str
    value: str
    description: str = ""
    purpose: str = ""
    commands: list[str] | None = None
    domains: list[str] | None = None
    require_confirm: bool = False
    enabled: bool = True
    allow_http: bool = True
    allow_exec: bool = True
    expires_at: float | None = None

    def public(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "purpose": self.purpose,
                "commands": self.commands or [], "domains": self.domains or [],
                "allowed_commands": self.commands or [], "allowed_hosts": self.domains or [],
                "require_confirm": self.require_confirm, "allow_http": self.allow_http,
                "allow_exec": self.allow_exec, "expires_at": self.expires_at,
                "available": self.enabled and (self.expires_at is None or time.time() < self.expires_at)}


class Redactor:
    """Redacts exact values and common encoded forms from untrusted output."""
    def __init__(self, secrets: Mapping[str, str]):
        self.patterns: list[tuple[re.Pattern[str], str]] = []
        for name, value in secrets.items():
            if not value:
                continue
            variants = {value}
            raw = value.encode()
            variants |= {_b64(raw), base64.b64encode(raw).decode()}
            variants |= {urllib.parse.quote(value, safe=""), urllib.parse.quote_plus(value)}
            variants |= {raw.hex(), raw.hex().upper()}
            escaped = json.dumps(value, ensure_ascii=False)[1:-1]
            variants.add(escaped)
            if len(value) >= 8:
                variants |= {value.lower(), value.upper()}
            # Keep short values out of broad replacement to avoid corrupting normal text.
            for variant in variants:
                if variant == value or len(variant) >= 8:
                    self.patterns.append((re.compile(re.escape(variant)), f"[REDACTED:{name}]"))

    def redact(self, value: Any) -> str:
        text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
        for pattern, replacement in sorted(self.patterns, key=lambda x: -len(x[0].pattern)):
            text = pattern.sub(replacement, text)
        return text

    def stream(self, chunks: Sequence[str | bytes]) -> list[str]:
        """Redact chunked output while preserving matches split across boundaries."""
        # Keep a full longest pattern. A match can begin at the first byte of a
        # chunk and finish in a later chunk, so retaining only len-1 is unsafe
        # when the pending buffer is exactly one secret long.
        overlap = max((len(pattern.pattern) for pattern, _ in self.patterns), default=1)
        pending = ""
        result: list[str] = []
        for chunk in chunks:
            pending += chunk.decode("utf-8", "replace") if isinstance(chunk, bytes) else str(chunk)
            if len(pending) <= overlap:
                continue
            emit, pending = pending[:-overlap] if overlap else pending, pending[-overlap:] if overlap else ""
            result.append(self.redact(emit))
        if pending:
            result.append(self.redact(pending))
        return result


class Vault:
    def __init__(self, path: Path = DEFAULT_PATH, password: str | None = None):
        self.path = Path(path)
        self.password = password
        self._secrets: dict[str, Secret] = {}
        self._audit_prev = "0" * 64
        self._loaded = False

    @classmethod
    def create(cls, path: Path, password: str) -> "Vault":
        vault = cls(path, password)
        vault.path.parent.mkdir(parents=True, exist_ok=True)
        salt = os.urandom(16)
        vault._write({}, salt=salt, audit=[])
        return vault

    def _write(self, payload: dict[str, Any], salt: bytes | None = None, audit: list[dict[str, Any]] | None = None) -> None:
        if not self.password:
            raise VaultError("master password required")
        if salt is None and self.path.exists():
            salt = _unb64(json.loads(self.path.read_text(encoding="utf-8"))["kdf"]["salt"])
        salt = salt or os.urandom(16)
        nonce = os.urandom(12)
        key = _derive(self.password, salt)
        plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, FORMAT.encode())
        wrapper = {"format": FORMAT, "kdf": {"name": "scrypt", "n": 32768, "r": 8, "p": 1, "salt": _b64(salt)},
                   "cipher": {"name": "AES-256-GCM", "nonce": _b64(nonce), "data": _b64(ciphertext)}}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_name(self.path.name + ".tmp-" + pysecrets.token_hex(6))
        temp.write_text(json.dumps(wrapper, indent=2), encoding="utf-8")
        _chmod_private(temp)
        os.replace(temp, self.path)
        _chmod_private(self.path)
        if audit is not None:
            self._audit_write(audit)

    def _audit_write(self, entries: list[dict[str, Any]]) -> None:
        ap = self.path.with_suffix(self.path.suffix + ".audit.jsonl")
        with ap.open("w", encoding="utf-8") as handle:
            for entry in entries:
                handle.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
        _chmod_private(ap)

    def _load(self) -> None:
        if self._loaded:
            return
        if not self.path.exists():
            raise VaultError(f"vault not found: {self.path}")
        if not self.password:
            raise VaultError("master password required")
        try:
            wrapper = json.loads(self.path.read_text(encoding="utf-8"))
            if wrapper.get("format") != FORMAT:
                raise VaultError("unsupported vault format")
            salt = _unb64(wrapper["kdf"]["salt"])
            key = _derive(self.password, salt)
            data = AESGCM(key).decrypt(_unb64(wrapper["cipher"]["nonce"]), _unb64(wrapper["cipher"]["data"]), FORMAT.encode())
            payload = json.loads(data.decode("utf-8"))
        except VaultError:
            raise
        except Exception as exc:
            raise VaultError("unable to unlock vault (wrong password or corrupted file)") from exc
        self._secrets = {name: Secret(name=name, **record) for name, record in payload.get("secrets", {}).items()}
        self._audit_prev = payload.get("audit_prev", "0" * 64)
        self._loaded = True

    def _save(self) -> None:
        self._load()
        payload = {"secrets": {name: {"value": s.value, "description": s.description, "purpose": s.purpose,
                                     "commands": s.commands, "domains": s.domains,
                                     "require_confirm": s.require_confirm, "enabled": s.enabled,
                                     "allow_http": s.allow_http, "allow_exec": s.allow_exec,
                                     "expires_at": s.expires_at}
                              for name, s in self._secrets.items()}, "audit_prev": self._audit_prev}
        self._write(payload)

    def _audit(self, operation: str, names: Sequence[str] = (), target: str = "", result: str = "ok") -> None:
        self._load()
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "operation": operation,
                 "secrets": list(names), "target": target, "result": result, "prev_hash": self._audit_prev}
        digest = hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        entry["hash"] = digest
        self._audit_prev = digest
        self._save()
        ap = self.path.with_suffix(self.path.suffix + ".audit.jsonl")
        with ap.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
        _chmod_private(ap)

    def add(self, name: str, value: str, **metadata: Any) -> None:
        self._load()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}", name):
            raise VaultError("invalid secret name")
        if name in self._secrets:
            raise VaultError("secret already exists")
        self._secrets[name] = Secret(name, value, **metadata)
        self._save(); self._audit("add", [name])

    def set(self, name: str, value: str, **metadata: Any) -> None:
        self._load()
        if name not in self._secrets:
            raise VaultError("secret not found")
        current = self._secrets[name]
        self._secrets[name] = Secret(name, value, current.description, current.purpose, current.commands, current.domains,
                                     current.require_confirm, current.enabled, **metadata)
        self._save(); self._audit("set", [name])

    def remove(self, name: str) -> None:
        self._load()
        if name not in self._secrets:
            raise VaultError("secret not found")
        del self._secrets[name]; self._save(); self._audit("remove", [name])

    def list_public(self) -> list[dict[str, Any]]:
        self._load(); return [s.public() for s in self._secrets.values()]

    def values(self) -> dict[str, str]:
        self._load(); return {name: s.value for name, s in self._secrets.items() if s.enabled}

    def _check(self, names: Sequence[str], command: str | None = None, domain: str | None = None,
               confirm: bool = False, operation: str | None = None) -> None:
        self._load()
        for name in names:
            if name not in self._secrets or not self._secrets[name].enabled:
                raise PolicyError(f"secret unavailable: {name}")
            s = self._secrets[name]
            if s.expires_at is not None and time.time() >= s.expires_at:
                raise PolicyError(f"secret expired: {name}")
            if operation == "exec" and not s.allow_exec:
                raise PolicyError(f"exec not allowed for secret: {name}")
            if operation == "http" and not s.allow_http:
                raise PolicyError(f"HTTP not allowed for secret: {name}")
            if s.require_confirm and not confirm:
                raise PolicyError(f"confirmation required for secret: {name}")
            if command and s.commands and not any(command == x or command.startswith(x + " ") for x in s.commands):
                raise PolicyError(f"command not allowed for secret: {name}")
            if domain and s.domains:
                host = (urllib.parse.urlparse(domain).hostname or domain).lower()
                if not any(host == d.lower() or host.endswith("." + d.lower()) for d in s.domains):
                    raise PolicyError(f"domain not allowed for secret: {name}")

    @staticmethod
    def _names_from_template(value: str) -> list[str]:
        return re.findall(r"\{\{secret:([A-Za-z_][A-Za-z0-9_.-]*)\}\}", value)

    @classmethod
    def _template_names(cls, value: Any) -> list[str]:
        if isinstance(value, dict):
            result: list[str] = []
            for item in value.values(): result.extend(cls._template_names(item))
            return result
        if isinstance(value, list):
            result = []
            for item in value: result.extend(cls._template_names(item))
            return result
        return cls._names_from_template(value) if isinstance(value, str) else []

    def run(self, command: Sequence[str], names: Sequence[str] | None = None, confirm: bool = False,
            timeout: float = 120, cwd: str | Path | None = None,
            env_allowlist: Sequence[str] | None = None) -> tuple[int, str, str]:
        if not command:
            raise VaultError("command is required")
        self._load()
        executable = Path(command[0]).name
        selected = list(names or self._secrets.keys())
        self._check(selected, command=executable, confirm=confirm, operation="exec")
        env = os.environ.copy()
        if env_allowlist is not None:
            safe_base = {key for key in ("PATH", "SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "TMP", "TEMP") if key in env}
            allowed = safe_base | {str(key) for key in env_allowlist}
            env = {key: value for key, value in env.items() if key in allowed}
        env.update({name: self._secrets[name].value for name in selected})
        workdir = Path(cwd).expanduser() if cwd else None
        if workdir is not None and (not workdir.exists() or not workdir.is_dir()):
            raise VaultError("cwd must be an existing directory")
        try:
            proc = subprocess.run(list(command), env=env, cwd=str(workdir) if workdir else None,
                                  capture_output=True, timeout=timeout, text=False, check=False)
            redactor = Redactor(self.values())
            out, err = redactor.redact(proc.stdout)[:MAX_OUTPUT], redactor.redact(proc.stderr)[:MAX_OUTPUT]
            self._audit("exec", selected, executable, "ok" if proc.returncode == 0 else f"exit:{proc.returncode}")
            return proc.returncode, out, err
        except subprocess.TimeoutExpired as exc:
            redactor = Redactor(self.values())
            out, err = redactor.redact(exc.stdout or b"")[:MAX_OUTPUT], redactor.redact(exc.stderr or b"")[:MAX_OUTPUT]
            self._audit("exec", selected, executable, "timeout")
            return 124, out, err

    def http(self, method: str, url: str, headers: Mapping[str, str] | None = None, body: Any = None,
             names: Sequence[str] | None = None, timeout: float = 30,
             https_only: bool = False) -> tuple[int, dict[str, str], str]:
        self._load()
        if https_only and urllib.parse.urlsplit(url).scheme.lower() != "https":
            raise PolicyError("HTTPS is required for this request")
        templates = [url, headers or {}, body]
        inferred: list[str] = []
        for item in templates:
            inferred.extend(self._template_names(item))
        selected = list(dict.fromkeys(names or inferred))
        if not selected and names is None:
            selected = []
        self._check(selected, domain=url, operation="http")
        values = self.values()
        def expand(item: Any) -> Any:
            if isinstance(item, dict): return {k: expand(v) for k, v in item.items()}
            if isinstance(item, list): return [expand(v) for v in item]
            if not isinstance(item, str): return item
            for name in self._names_from_template(item):
                if name not in values: raise VaultError(f"secret unavailable: {name}")
                item = item.replace("{{secret:" + name + "}}", values[name])
            return item
        final_url = expand(url)
        final_headers = {str(k): expand(v) for k, v in (headers or {}).items()}
        raw = body
        if isinstance(body, (dict, list)):
            raw = json.dumps(expand(body)).encode()
            final_headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, str): raw = expand(body).encode()
        elif body is not None and not isinstance(body, bytes): raw = str(body).encode()
        request = urllib.request.Request(final_url, data=raw, headers=final_headers, method=method.upper())
        redactor = Redactor(values)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = response.status; result_headers = {k: redactor.redact(v) for k, v in response.headers.items()}
                result_body = redactor.redact(response.read())[:MAX_OUTPUT]
            self._audit("http", selected, urllib.parse.urlsplit(final_url).netloc, "ok")
            return status, result_headers, result_body
        except urllib.error.HTTPError as exc:
            text = redactor.redact(exc.read())[:MAX_OUTPUT]
            self._audit("http", selected, urllib.parse.urlsplit(final_url).netloc, f"http:{exc.code}")
            return exc.code, {}, text
        except Exception:
            self._audit("http", selected, urllib.parse.urlsplit(final_url).netloc, "error")
            raise VaultError("HTTP request failed")

    def audit_tail(self, limit: int = 20) -> list[dict[str, Any]]:
        ap = self.path.with_suffix(self.path.suffix + ".audit.jsonl")
        if not ap.exists(): return []
        rows = [json.loads(line) for line in ap.read_text(encoding="utf-8").splitlines() if line.strip()]
        return rows[-limit:]

    def audit_verify(self) -> tuple[bool, str]:
        """Verify the external audit JSONL hash chain without exposing values."""
        ap = self.path.with_suffix(self.path.suffix + ".audit.jsonl")
        if not ap.exists():
            return True, "audit log is empty"
        previous = "0" * 64
        try:
            lines = [line for line in ap.read_text(encoding="utf-8").splitlines() if line.strip()]
            for number, line in enumerate(lines, 1):
                entry = json.loads(line)
                if not isinstance(entry, dict) or entry.get("prev_hash") != previous:
                    return False, f"audit chain link {number} is invalid"
                digest = entry.get("hash")
                if not isinstance(digest, str):
                    return False, f"audit entry {number} has no hash"
                unsigned = {key: value for key, value in entry.items() if key != "hash"}
                expected = hashlib.sha256(json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                if digest != expected:
                    return False, f"audit entry {number} hash mismatch"
                previous = digest
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return False, "audit log is unreadable"
        return True, f"audit chain valid ({len(lines)} entries)"

    def import_mapping(self, values: Mapping[str, str], source: str = "import") -> int:
        """Import names and values without returning values to the caller."""
        count = 0
        for name, value in values.items():
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}", name):
                raise VaultError(f"invalid secret name: {name}")
            if name in self._secrets:
                self.set(name, value)
            else:
                self.add(name, value)
            count += 1
        self._audit(source, list(values), result="ok") if values else None
        return count

    def rotate(self, name: str, length: int = 32) -> dict[str, Any]:
        self._load()
        if name not in self._secrets:
            raise VaultError("secret not found")
        if length < 16 or length > 4096:
            raise VaultError("rotation length must be between 16 and 4096")
        value = pysecrets.token_urlsafe(length)
        self.set(name, value)
        self._audit("rotate", [name])
        return {"name": name, "length": len(value), "fingerprint": hashlib.sha256(value.encode()).hexdigest()[:16]}

    def update_policy(self, name: str, **updates: Any) -> dict[str, Any]:
        self._load()
        if name not in self._secrets:
            raise VaultError("secret not found")
        current = self._secrets[name]
        expires_at = current.expires_at
        if "ttl" in updates and updates["ttl"] is not None:
            ttl = float(updates["ttl"])
            if ttl < 0: raise VaultError("ttl cannot be negative")
            expires_at = time.time() + ttl if ttl else None
        self._secrets[name] = Secret(name=name, value=current.value, description=current.description,
                                     purpose=current.purpose, commands=updates.get("commands", current.commands),
                                     domains=updates.get("domains", current.domains),
                                     require_confirm=updates.get("require_confirm", current.require_confirm),
                                     enabled=updates.get("enabled", current.enabled),
                                     allow_http=updates.get("allow_http", current.allow_http),
                                     allow_exec=updates.get("allow_exec", current.allow_exec),
                                     expires_at=expires_at)
        self._save(); self._audit("policy", [name])
        return self._secrets[name].public()

    def export_encrypted(self, target: Path, password: str) -> None:
        """Write a separately encrypted backup, never returning plaintext."""
        self._load()
        if not password:
            raise VaultError("backup password cannot be empty")
        backup = Vault.create(Path(target), password)
        for secret in self._secrets.values():
            backup.add(secret.name, secret.value, description=secret.description, purpose=secret.purpose,
                       commands=secret.commands, domains=secret.domains, require_confirm=secret.require_confirm,
                       enabled=secret.enabled, allow_http=secret.allow_http, allow_exec=secret.allow_exec,
                       expires_at=secret.expires_at)

