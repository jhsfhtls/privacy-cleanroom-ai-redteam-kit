"""Ephemeral session-keyed HMAC-SHA256 PSI and LGPD Art. 14 minor exclusion."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any

from pcr_kit.cleanroom.exceptions import CleanRoomError


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Derive cryptographic subkey material using RFC 5869 HKDF-SHA256."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(block)
        counter += 1
    return bytes(okm[:length])


def _normalize_identifier(raw_identifier: str) -> str:
    """Normalize CPF/CNPJ or string identifier before HMAC token derivation."""
    cleaned = "".join(ch for ch in raw_identifier.strip().lower() if ch.isalnum())
    if not cleaned:
        raise CleanRoomError("Identifier cannot be empty after normalization.")
    return cleaned


def _is_adult_record(
    record: Mapping[str, Any],
    *,
    age_field: str,
    minor_flag_field: str,
) -> bool:
    """Fail-closed LGPD Art. 14 age-gate excluding minors and unknown ages."""
    minor_flag = record.get(minor_flag_field)
    if isinstance(minor_flag, bool) and minor_flag:
        return False
    if isinstance(minor_flag, str) and minor_flag.strip().lower() in {"1", "true", "yes"}:
        return False
    if isinstance(minor_flag, int) and not isinstance(minor_flag, bool) and minor_flag != 0:
        return False

    age = record.get(age_field)
    if isinstance(age, bool) or not isinstance(age, int):
        return False
    return age >= 18


@dataclass(frozen=True, slots=True)
class PsiIngestionReceipt:
    """Audit receipt returned after ephemeral PSI tokenization and age-gate."""

    session_id: str
    total_input: int
    accepted_records: int
    excluded_minor_records: int


class EphemeralSaltedPsi:
    """Session-scoped doubly-keyed HMAC-SHA256 PSI tokenizer with zero static hashes."""

    def __init__(self, session_id: str | None = None) -> None:
        self.session_id = session_id or secrets.token_hex(8)
        self._session_nonce = bytearray(secrets.token_bytes(32))
        self._master_secret = bytearray(secrets.token_bytes(32))
        nonce_bytes = bytes(self._session_nonce)
        master_bytes = bytes(self._master_secret)
        self._key_party_a = bytearray(_hkdf_sha256(master_bytes, nonce_bytes, b"pcr-psi-party-a"))
        self._key_party_b = bytearray(_hkdf_sha256(master_bytes, nonce_bytes, b"pcr-psi-party-b"))
        self._closed = False

    def __enter__(self) -> EphemeralSaltedPsi:
        if self._closed:
            raise CleanRoomError("Cannot reuse a closed EphemeralSaltedPsi session.")
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Wipe ephemeral key material from memory and close the PSI session."""
        for buf in (self._session_nonce, self._master_secret, self._key_party_a, self._key_party_b):
            for idx in range(len(buf)):
                buf[idx] = 0
        self._closed = True

    def derive_token(self, raw_identifier: str) -> str:
        """Derive a session-ephemeral doubly-keyed HMAC-SHA256 psi_token."""
        if self._closed:
            raise CleanRoomError("EphemeralSaltedPsi session is closed; key material wiped.")
        normalized = _normalize_identifier(raw_identifier)
        inner = hmac.new(
            bytes(self._key_party_a),
            normalized.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        outer = hmac.new(
            bytes(self._key_party_b),
            inner + bytes(self._session_nonce),
            hashlib.sha256,
        ).hexdigest()
        return outer

    def sanitize_and_tokenize(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        blocked_pii_columns: Sequence[str],
        id_field: str = "synthetic_cpf",
        age_field: str = "age",
        minor_flag_field: str = "is_minor",
    ) -> tuple[list[dict[str, Any]], PsiIngestionReceipt]:
        """Apply LGPD Art. 14 age-gate, derive psi_token, and strip all raw PII fields."""
        if self._closed:
            raise CleanRoomError("EphemeralSaltedPsi session is closed; key material wiped.")

        strip_fields = {
            id_field,
            age_field,
            minor_flag_field,
            "entity_id",
            *{col.lower() for col in blocked_pii_columns},
        }
        tokenized: list[dict[str, Any]] = []
        total = 0
        excluded_minors = 0

        for record in records:
            total += 1
            if not _is_adult_record(
                record, age_field=age_field, minor_flag_field=minor_flag_field
            ):
                excluded_minors += 1
                continue
            raw_id = record.get(id_field)
            if not isinstance(raw_id, str) or not raw_id.strip():
                raise CleanRoomError(f"Record missing required identifier field '{id_field}'.")

            clean_row: dict[str, Any] = {"psi_token": self.derive_token(raw_id)}
            for key, value in record.items():
                if key.lower() not in strip_fields and key not in strip_fields:
                    clean_row[key] = value
            tokenized.append(clean_row)

        receipt = PsiIngestionReceipt(
            session_id=self.session_id,
            total_input=total,
            accepted_records=len(tokenized),
            excluded_minor_records=excluded_minors,
        )
        return tokenized, receipt
