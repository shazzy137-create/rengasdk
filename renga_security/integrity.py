"""Stage 3: Canonical JSON serialization, SHA-256 integrity control, and Report_Contract validation."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
from pathlib import Path
from typing import Any

UTF8_BOM = b"\xef\xbb\xbf"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SECURITY_ALERT_MESSAGE = "[SECURITY ALERT] Отчет был скомпрометирован!"
REQUIRED_ISSUE_VALUE = "Missing Encryption"


class IntegrityCompromisedError(Exception):
    """Raised when report.json fails cryptographic SHA-256 integrity verification."""


class ReportSchemaError(Exception):
    """Raised when report.json violates Report_Contract.md JSON schema."""


def _no_duplicate_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject JSON objects with duplicate keys to prevent canonicalization shadowing attacks."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Обнаружен дублирующийся ключ JSON: {key!r}")
        result[key] = value
    return result


def canonicalize_json_data(data: Any) -> bytes:
    """Convert parsed JSON data to canonical UTF-8 (no BOM) bytes:
    - recursive key sorting (sort_keys=True)
    - compact separators without extra spaces (',', ':')
    - UTF-8 without BOM (ensure_ascii=False)
    """
    canonical_str = json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return canonical_str.encode("utf-8")


def compute_canonical_sha256_from_data(data: Any) -> str:
    """Compute lowercase hex SHA-256 of canonicalized JSON structure."""
    canonical_bytes = canonicalize_json_data(data)
    return hashlib.sha256(canonical_bytes).hexdigest().lower()


def read_json_utf8_no_bom(file_path: Path | str) -> Any:
    """Read and parse a UTF-8 (strictly without BOM) JSON file, rejecting duplicate keys."""
    path = Path(file_path)
    raw = path.read_bytes()
    if raw.startswith(UTF8_BOM):
        raise ValueError(f"Файл {path} содержит запрещённый UTF-8 BOM.")
    text = raw.decode("utf-8")
    return json.loads(text, object_pairs_hook=_no_duplicate_object_pairs_hook)


def compute_canonical_sha256_from_file(report_path: Path | str) -> str:
    """Read report.json (UTF-8 without BOM), canonicalize it, and return lowercase hex SHA-256."""
    data = read_json_utf8_no_bom(report_path)
    return compute_canonical_sha256_from_data(data)


def write_report_json(report_path: Path | str, report_data: dict[str, Any]) -> None:
    """Write report.json in UTF-8 without BOM strictly conforming to Report_Contract.md."""
    validate_report_schema(report_data)
    path = Path(report_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    formatted = json.dumps(report_data, ensure_ascii=False, indent=2) + "\n"
    path.write_bytes(formatted.encode("utf-8"))


def write_canonical_sha256(report_path: Path | str, sha256_path: Path | str) -> str:
    """Compute canonical SHA-256 of report_path and write lowercase hex (no spaces) to sha256_path."""
    digest = compute_canonical_sha256_from_file(report_path)
    out_path = Path(sha256_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(digest.encode("utf-8"))
    return digest


def emit_security_alert(logger: logging.Logger | None = None, reason: str | None = None) -> None:
    """Emit exact mandatory security alert to stdout and file audit log."""
    print(SECURITY_ALERT_MESSAGE)
    if logger is not None:
        detail = f" ({reason})" if reason else ""
        # Write directly to file handlers if present so stdout doesn't duplicate the alert line
        logged_to_file = False
        for handler in logger.handlers:
            if isinstance(handler, logging.FileHandler):
                record = logger.makeRecord(
                    logger.name,
                    logging.CRITICAL,
                    __file__,
                    0,
                    f"{SECURITY_ALERT_MESSAGE}{detail}",
                    args=(),
                    exc_info=None,
                )
                handler.emit(record)
                logged_to_file = True
        if not logged_to_file:
            logger.critical("%s%s", SECURITY_ALERT_MESSAGE, detail)


def verify_report_integrity(
    report_path: Path | str = Path("report.json"),
    sha256_path: Path | str = Path("report.sha256"),
    logger: logging.Logger | None = None,
    emit_alert_on_failure: bool = True,
) -> tuple[bool, str]:
    """Verify report.json canonical SHA-256 against report.sha256.

    Returns:
        (is_valid, message_or_digest)
    """
    r_path = Path(report_path)
    s_path = Path(sha256_path)

    if not r_path.is_file():
        raise FileNotFoundError(f"Файл отчёта не найден: {r_path.resolve()}")
    if not s_path.is_file():
        raise FileNotFoundError(f"Файл хеша целостности не найден: {s_path.resolve()}")

    raw_hash_bytes = s_path.read_bytes()
    if raw_hash_bytes.startswith(UTF8_BOM):
        if emit_alert_on_failure:
            emit_security_alert(logger, "В файле report.sha256 обнаружен BOM")
        return False, "В файле report.sha256 обнаружен BOM"

    try:
        expected_hash = raw_hash_bytes.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        if emit_alert_on_failure:
            emit_security_alert(logger, f"Некорректная кодировка report.sha256: {exc}")
        return False, "Некорректная кодировка report.sha256"

    if not SHA256_HEX_RE.match(expected_hash):
        if emit_alert_on_failure:
            emit_security_alert(
                logger,
                f"Некорректный формат SHA-256 в {s_path.name}: ожидается 64 hex-символа в нижнем регистре без пробелов",
            )
        return False, "Некорректный формат эталонного SHA-256"

    try:
        actual_hash = compute_canonical_sha256_from_file(r_path)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        if emit_alert_on_failure:
            emit_security_alert(logger, f"Повреждение структуры/кодировки JSON: {exc}")
        return False, f"Повреждение JSON: {exc}"

    if not hmac.compare_digest(actual_hash, expected_hash):
        if emit_alert_on_failure:
            emit_security_alert(
                logger,
                f"Несовпадение SHA-256: ожидалось {expected_hash}, вычислено {actual_hash}",
            )
        return False, f"Несовпадение SHA-256 ({actual_hash} != {expected_hash})"

    if logger is not None:
        logger.info("Проверка целостности УСПЕШНА: SHA-256 совпадает (%s)", actual_hash)
    return True, actual_hash


def validate_report_schema(data: Any) -> None:
    """Strictly validate parsed report.json data against Report_Contract.md schema (GOST p. 5.3)."""
    if not isinstance(data, dict):
        raise ReportSchemaError("Корень JSON-отчёта должен быть объектом (dict).")

    expected_keys = {"top_secret", "vulnerable_objects"}
    actual_keys = set(data.keys())
    if actual_keys != expected_keys:
        raise ReportSchemaError(
            f"Некорректный набор корневых ключей отчёта: получено {sorted(actual_keys)}, "
            f"ожидалось {sorted(expected_keys)}."
        )

    top_secret = data["top_secret"]
    vulnerable = data["vulnerable_objects"]

    if not isinstance(top_secret, list):
        raise ReportSchemaError("Поле 'top_secret' должно быть списком (list).")
    if not isinstance(vulnerable, list):
        raise ReportSchemaError("Поле 'vulnerable_objects' должно быть списком (list).")

    top_secret_ids: set[int] = set()
    for idx, item in enumerate(top_secret):
        if not isinstance(item, dict):
            raise ReportSchemaError(f"Элемент top_secret[{idx}] должен быть объектом (dict).")
        if set(item.keys()) != {"id", "name"}:
            raise ReportSchemaError(
                f"Элемент top_secret[{idx}] должен содержать ровно ключи 'id' и 'name'."
            )
        obj_id = item["id"]
        obj_name = item["name"]
        if type(obj_id) is not int or obj_id <= 0:
            raise ReportSchemaError(
                f"Поле top_secret[{idx}].id должно быть положительным целым числом (int)."
            )
        if not isinstance(obj_name, str) or obj_name.strip() == "":
            raise ReportSchemaError(
                f"Поле top_secret[{idx}].name должно быть непустой строкой."
            )
        if obj_id in top_secret_ids:
            raise ReportSchemaError(f"Дублирующийся ID={obj_id} в разделе 'top_secret'.")
        top_secret_ids.add(obj_id)

    vuln_ids: set[int] = set()
    for idx, item in enumerate(vulnerable):
        if not isinstance(item, dict):
            raise ReportSchemaError(f"Элемент vulnerable_objects[{idx}] должен быть объектом (dict).")
        if set(item.keys()) != {"id", "name", "issue"}:
            raise ReportSchemaError(
                f"Элемент vulnerable_objects[{idx}] должен содержать ровно ключи 'id', 'name', 'issue'."
            )
        obj_id = item["id"]
        obj_name = item["name"]
        issue = item["issue"]
        if type(obj_id) is not int or obj_id <= 0:
            raise ReportSchemaError(
                f"Поле vulnerable_objects[{idx}].id должно быть положительным целым числом (int)."
            )
        if not isinstance(obj_name, str) or obj_name.strip() == "":
            raise ReportSchemaError(
                f"Поле vulnerable_objects[{idx}].name должно быть непустой строкой."
            )
        if issue != REQUIRED_ISSUE_VALUE:
            raise ReportSchemaError(
                f"Поле vulnerable_objects[{idx}].issue должно быть равно {REQUIRED_ISSUE_VALUE!r}, "
                f"получено {issue!r}."
            )
        if obj_id not in top_secret_ids:
            raise ReportSchemaError(
                f"Объект ID={obj_id} из 'vulnerable_objects' отсутствует в разделе 'top_secret'."
            )
        if obj_id in vuln_ids:
            raise ReportSchemaError(f"Дублирующийся ID={obj_id} в разделе 'vulnerable_objects'.")
        vuln_ids.add(obj_id)
