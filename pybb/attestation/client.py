"""
Attestation clients and protocol-directory loading.

A ProtocolDir is the on-disk unit of protocol configuration (the layout
produced by cvm-mcp under protocol_dirs/): term.json, session.json,
manifest.json, asp_args.json, and optionally a prebuilt cvm_request.json.

CvmSubprocessClient invokes the CVM binary the same way cvm-mcp's
cvm_client.run_cvm does: request and manifest via temp files, JSON response
on stdout.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel

from .copland import empty_evidence, inject_asp_args, normalize_term

DEFAULT_CVM_BINARY = os.environ.get(
    "CVM_BINARY",
    os.path.expanduser("~/Claude_workspace/cvm/_build/default/theories/cvm"),
)
DEFAULT_ASP_BIN = os.environ.get(
    "ASP_BIN",
    os.path.expanduser("~/Claude_workspace/asp-libs/target/release"),
)

# Prepended to PATH for the CVM and its forked ASPs. Command ASPs such as
# run_command_hamr resolve tools (e.g. "sireum") by name from PATH, and on
# macOS binaries under ~/Documents are TCC-restricted for child processes —
# the workspace bin dir carries safe wrappers.
DEFAULT_PATH_PREPEND = [
    p for p in [os.path.expanduser("~/Claude_workspace/bin")] if os.path.isdir(p)
]


class CvmError(RuntimeError):
    """CVM invocation failed before producing a parseable response."""


class CvmConfig(BaseModel):
    cvm_binary: str = DEFAULT_CVM_BINARY
    asp_bin: str = DEFAULT_ASP_BIN
    log_level: str = "Info"
    timeout_s: int = 1200
    path_prepend: List[str] = DEFAULT_PATH_PREPEND


class ProtocolDir(BaseModel):
    """A loaded protocol configuration directory."""

    protocol_id: str
    path: str
    term: dict
    session: dict
    manifest: dict
    asp_args: dict = {}
    prebuilt_request: Optional[dict] = None

    @classmethod
    def load(cls, path: str, protocol_id: str | None = None) -> "ProtocolDir":
        base = Path(path)

        def _read(name: str, required: bool = True):
            p = base / name
            if not p.is_file():
                if required:
                    raise FileNotFoundError(f"{p} missing from protocol dir")
                return None
            return json.loads(p.read_text())

        asp_args = _read("asp_args.json", required=False) or {}
        # self-identification drift guard: a target stamped with an
        # asp_targid that disagrees with its own key would silently
        # misattribute every downstream verdict — refuse to load it
        for asp_id, targets in asp_args.items():
            for targ_id, args in targets.items():
                stamped = isinstance(args, dict) and args.get("asp_targid")
                if stamped and stamped != targ_id:
                    raise ValueError(
                        f"{base}: target '{targ_id}' carries asp_targid "
                        f"'{stamped}' — must equal the target key")
        return cls(
            protocol_id=protocol_id or base.name,
            path=str(base),
            term=_read("term.json"),
            session=_read("session.json"),
            manifest=_read("manifest.json"),
            asp_args=asp_args,
            prebuilt_request=_read("cvm_request.json", required=False),
        )

    def build_request(self) -> dict:
        """
        Assemble the ProtocolRunRequest dict for this protocol.

        Uses the prebuilt cvm_request.json when present, otherwise splices
        asp_args into the term and wraps it with the session.
        """
        if self.prebuilt_request is not None:
            return self.prebuilt_request
        term = normalize_term(inject_asp_args(self.term, self.asp_args))
        plc = self.session.get("Session_Plc", "P0")
        return {
            "TYPE": "REQUEST",
            "ACTION": "RUN",
            "REQ_PLC": plc,
            "TO_PLC": plc,
            "TERM": term,
            "EVIDENCE": empty_evidence(),
            "ATTESTATION_SESSION": self.session,
        }

    def target_records(self) -> List[dict]:
        """
        Flatten asp_args into [{asp_id, targ_id, args}, ...] so appraisal
        results (which carry only args after normalize_term) can be matched
        back to stable target ids.
        """
        records = []
        for asp_id, targets in self.asp_args.items():
            for targ_id, args in targets.items():
                records.append({"asp_id": asp_id, "targ_id": targ_id, "args": args})
        return records


class AttestationClient(ABC):
    """Transport-agnostic interface the knowledge sources depend on."""

    @abstractmethod
    def run_protocol(self, protocol: ProtocolDir) -> dict:
        """Execute the protocol and return the parsed ProtocolRunResponse dict."""


class CvmSubprocessClient(AttestationClient):
    """Runs protocols by invoking the CVM binary as a subprocess."""

    def __init__(self, config: CvmConfig | None = None):
        self.config = config or CvmConfig()

    def run_protocol(self, protocol: ProtocolDir) -> dict:
        request = protocol.build_request()
        return self._run_cvm(protocol.manifest, request)

    def canonical(self, manifest: dict, request: dict) -> Dict[str, Tuple[str, str]]:
        """`cvm --canonical`: the manifest, session, term and initial
        evidence as the CVM parsed them, each as (canonical line, base64
        sha256) — the bytes and value of the run's `prov:input` slots."""
        out = self._run_cvm(manifest, request, extra=["--canonical"], parse=False).strip().splitlines()
        if len(out) < 8:
            raise CvmError(f"cvm --canonical printed {len(out)} lines, expected 8")
        tail = out[-8:]
        return {w: (tail[2 * i], tail[2 * i + 1]) for i, w in enumerate(("manifest", "session", "term", "evidence"))}

    def _write_temp(self, data: Any, suffix: str) -> str:
        fd, path = tempfile.mkstemp(suffix=suffix, prefix="pybb_cvm_")
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        return path

    def _run_cvm(self, manifest: dict, request: dict, extra: Optional[List[str]] = None, parse: bool = True) -> Any:
        manifest_path = self._write_temp(manifest, "_manifest.json")
        request_path = self._write_temp(request, "_request.json")
        try:
            cmd = [
                self.config.cvm_binary,
                "--manifest_file", manifest_path,
                "--req_file", request_path,
                "--asp_bin", self.config.asp_bin,
                "--log_level", self.config.log_level,
                "--cvm_binary", self.config.cvm_binary,
                *(extra or []),
            ]
            env = None
            if self.config.path_prepend:
                env = dict(os.environ)
                env["PATH"] = ":".join(
                    self.config.path_prepend + [env.get("PATH", "")]
                )
            result = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=self.config.timeout_s,
                env=env,
            )
            stdout = result.stdout.strip()
            if not stdout:
                raise CvmError(
                    f"CVM produced no output (exit {result.returncode}); "
                    f"stderr: {result.stderr.strip()}"
                )
            if not parse:
                return stdout
            try:
                return json.loads(stdout)
            except json.JSONDecodeError as e:
                raise CvmError(f"CVM output was not valid JSON: {e}; raw: {stdout[:500]}")
        finally:
            os.unlink(manifest_path)
            os.unlink(request_path)
