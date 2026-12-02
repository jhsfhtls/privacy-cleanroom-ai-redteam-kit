"""Client Path Shield preventing client artifacts and ledgers inside public repo (POP_T_154)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path


class ClientPathShieldError(PermissionError):
    """Raised when a write destination violates stateless public repository boundaries."""


class ClientPathShield:
    """Enforces external destinations for ledgers, client dossiers, and runtime artifacts."""

    def __init__(
        self,
        repo_root: Path,
        local_state_dir: Path | None = None,
        allowed_external_roots: Sequence[Path] = (),
    ) -> None:
        self._repo_root = repo_root.resolve()
        base_state = local_state_dir or (Path.home() / ".pcr-kit")
        self._local_state_dir = base_state.expanduser().resolve()
        self._allowed_external_roots = tuple(
            p.expanduser().resolve() for p in allowed_external_roots
        )

    @property
    def repo_root(self) -> Path:
        """Return resolved repository root guarded by this shield."""
        return self._repo_root

    @property
    def local_state_dir(self) -> Path:
        """Return resolved external state directory (~/.pcr-kit)."""
        return self._local_state_dir

    def _reject_if_inside_repo(self, resolved: Path) -> None:
        if resolved == self._repo_root or resolved.is_relative_to(self._repo_root):
            raise ClientPathShieldError(
                f"Writes inside public repository ({self._repo_root}) are blocked per POP_T_154."
            )

    @staticmethod
    def _validate_raw_path(output_path: Path) -> Path:
        raw_str = str(output_path)
        if not raw_str.strip() or "\x00" in raw_str:
            raise ClientPathShieldError("Output path must be a non-empty valid path.")
        return output_path.expanduser().resolve()

    @staticmethod
    def _is_operations_client_path(resolved: Path) -> bool:
        parts = [part.lower() for part in resolved.parts]
        for idx in range(len(parts) - 2):
            if parts[idx] == "operations" and parts[idx + 1] == "clientes" and parts[idx + 2]:
                return True
        return False

    def resolve_ledger_path(self, filename: str, custom_path: Path | None = None) -> Path:
        """Resolve a safe external SQLite WAL ledger path outside the public repository."""
        if custom_path is None:
            return self._local_state_dir / "ledger" / filename
        resolved = self._validate_raw_path(custom_path)
        self._reject_if_inside_repo(resolved)
        return resolved

    def validate_client_output_path(self, output_path: Path) -> Path:
        """Validate that client deliverables or runtime artifacts stay outside repo_root."""
        resolved = self._validate_raw_path(output_path)
        self._reject_if_inside_repo(resolved)

        is_local_state = resolved == self._local_state_dir or resolved.is_relative_to(
            self._local_state_dir
        )
        is_allowed_ext = any(
            resolved == root or resolved.is_relative_to(root)
            for root in self._allowed_external_roots
        )
        if is_local_state or is_allowed_ext or self._is_operations_client_path(resolved):
            return resolved

        raise ClientPathShieldError(
            "Client and runtime outputs must target ~/.pcr-kit/ or operations/Clientes/<Client>/ "
            f"per POP_T_154; got: {resolved}"
        )
