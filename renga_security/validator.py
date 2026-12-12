"""Bonus Stage: Automated Cross-Validator of report.json, report.sha256, and Live Renga .rnp Model."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .integrity import (
    ReportSchemaError,
    read_json_utf8_no_bom,
    validate_report_schema,
    verify_report_integrity,
)
from .renga_client import (
    ENCRYPTION_STATUS_PROP_NAME,
    MISSING_ENCRYPTION_ISSUE,
    SECURITY_LEVEL_PROP_NAME,
    RengaClient,
    RengaProjectNotOpenError,
    evaluate_encryption_readings,
    format_object_name,
)


def _normalize_locale_decimal(name: str) -> str:
    """Normalize OS decimal separator in auto-formatted dimensions (e.g. '200,00 мм' <-> '200.00 мм')."""
    return re.sub(r"(\d),(\d{2}\b)", r"\1.\2", name)


@dataclass
class ModelValidationReport:
    """Detailed validation verdict comparing report.json + report.sha256 + live .rnp model."""

    is_valid: bool
    integrity_ok: bool
    schema_ok: bool
    model_synced: bool
    reference_ok: bool = True
    extra_top_secret_in_model: list[dict[str, Any]] = field(default_factory=list)
    missing_top_secret_in_model: list[dict[str, Any]] = field(default_factory=list)
    newly_vulnerable_in_model: list[dict[str, Any]] = field(default_factory=list)
    remediated_since_report: list[dict[str, Any]] = field(default_factory=list)
    renamed_objects: list[dict[str, Any]] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)


def validate_report_and_model(
    client: RengaClient,
    report_path: Path | str = Path("report.json"),
    sha256_path: Path | str = Path("report.sha256"),
    model_path: Path | str | None = None,
    reference_path: Path | str | None = None,
    expect_remediated: bool = False,
    logger: logging.Logger | None = None,
) -> ModelValidationReport:
    """Cross-validate report.json, report.sha256, live Renga .rnp state, and optional reference file.

    Detects:
    - SHA-256 tampering of report.json;
    - Report_Contract.md JSON schema violations;
    - Additional Top_Secret objects added to the .rnp model after report generation;
    - Top_Secret objects deleted or manually downgraded in the .rnp model;
    - Manual changes to Encryption_Status or object names in the .rnp model.
    """
    log = logger or logging.getLogger("renga_security")
    findings: list[str] = []

    # 1. Integrity verification
    integrity_ok, integrity_msg = verify_report_integrity(
        report_path=report_path,
        sha256_path=sha256_path,
        logger=log,
        emit_alert_on_failure=True,
    )
    if not integrity_ok:
        findings.append(f"Нарушение целостности SHA-256: {integrity_msg}")
        return ModelValidationReport(
            is_valid=False,
            integrity_ok=False,
            schema_ok=False,
            model_synced=False,
            findings=findings,
        )

    # 2. Schema verification
    report_data = read_json_utf8_no_bom(report_path)
    try:
        validate_report_schema(report_data)
        schema_ok = True
    except ReportSchemaError as exc:
        findings.append(f"Ошибка схемы JSON: {exc}")
        return ModelValidationReport(
            is_valid=False,
            integrity_ok=True,
            schema_ok=False,
            model_synced=False,
            findings=findings,
        )

    # 3. Live Renga .rnp scan & comparison
    if model_path is not None:
        client.open_project(model_path)
    if not client.has_open_project():
        raise RengaProjectNotOpenError("Для валидации модели проект должен быть открыт в Renga.")

    project = client.get_project()
    sec_specs = client.find_property_ids_by_name(project, SECURITY_LEVEL_PROP_NAME)
    enc_specs = client.find_property_ids_by_name(project, ENCRYPTION_STATUS_PROP_NAME)

    objs = project.Model.GetObjects()
    live_top_secret: dict[int, str] = {}
    live_vulnerable: dict[int, str] = {}

    for idx in range(int(objs.Count)):
        obj = objs.GetByIndex(idx)
        oid = int(obj.Id)
        oname = format_object_name(oid, getattr(obj, "Name", None))
        if sec_specs and client.is_object_top_secret(obj, sec_specs):
            live_top_secret[oid] = oname
            enc_readings = client.read_object_properties(obj, enc_specs)
            is_vuln, _ = evaluate_encryption_readings(enc_readings)
            if is_vuln:
                live_vulnerable[oid] = oname

    rep_top_secret = {int(item["id"]): str(item["name"]) for item in report_data["top_secret"]}
    rep_vulnerable = {int(item["id"]): str(item["name"]) for item in report_data["vulnerable_objects"]}

    extra_ts = [
        {"id": oid, "name": live_top_secret[oid]}
        for oid in sorted(set(live_top_secret) - set(rep_top_secret))
    ]
    missing_ts = [
        {"id": oid, "name": rep_top_secret[oid]}
        for oid in sorted(set(rep_top_secret) - set(live_top_secret))
    ]
    newly_vuln = [
        {"id": oid, "name": live_vulnerable[oid], "issue": MISSING_ENCRYPTION_ISSUE}
        for oid in sorted(set(live_vulnerable) - set(rep_vulnerable))
    ]
    remediated_since = [
        {"id": oid, "name": rep_vulnerable[oid]}
        for oid in sorted(set(rep_vulnerable) - set(live_vulnerable))
    ]
    renamed = [
        {"id": oid, "report_name": rep_top_secret[oid], "model_name": live_top_secret[oid]}
        for oid in sorted(set(rep_top_secret) & set(live_top_secret))
        if rep_top_secret[oid] != live_top_secret[oid]
    ]

    if extra_ts:
        findings.append(
            f"В модели .rnp обнаружены ДОПОЛНИТЕЛЬНЫЕ объекты Top_Secret, отсутствующие в отчёте: {extra_ts}"
        )
    if missing_ts:
        findings.append(
            f"В модели .rnp ОТСУТСТВУЮТ (удалены или изменён Security_Level вручную) объекты из отчёта: {missing_ts}"
        )
    if renamed:
        findings.append(f"В модели .rnp изменились имена объектов относительно отчёта: {renamed}")
    if newly_vuln:
        findings.append(
            f"В модели .rnp появились НОВЫЕ уязвимые объекты (ручной сброс Encryption_Status): {newly_vuln}"
        )

    if expect_remediated:
        # After Stage 4 remediation, live model must have 0 vulnerable Top_Secret objects
        if live_vulnerable:
            findings.append(
                f"Ожидалось состояние ПОСЛЕ устранения (0 уязвимых), но в модели остались уязвимые объекты: "
                f"{sorted(live_vulnerable)}"
            )
        model_synced = not (extra_ts or missing_ts or renamed or live_vulnerable)
    else:
        if remediated_since:
            findings.append(
                f"Рассинхронизация отчёта с моделью: свойства Encryption_Status уже изменены в модели для {remediated_since} (требуется перегенерация отчёта)"
            )
        model_synced = not (extra_ts or missing_ts or renamed or newly_vuln or remediated_since)

    # 4. Optional reference answer_key.json verification
    reference_ok = True
    if reference_path is not None:
        ref_file = Path(reference_path)
        if not ref_file.is_file():
            reference_ok = False
            findings.append(f"Эталонный файл не найден: {ref_file}")
        else:
            ref_data = read_json_utf8_no_bom(ref_file)
            ref_ts_ids = [int(x["id"]) for x in ref_data.get("top_secret", [])]
            ref_vuln_ids = [int(x["id"]) for x in ref_data.get("vulnerable_objects", [])]
            cur_ts_ids = [int(x["id"]) for x in report_data["top_secret"]]
            cur_vuln_ids = [int(x["id"]) for x in report_data["vulnerable_objects"]]

            if cur_ts_ids != ref_ts_ids:
                reference_ok = False
                findings.append(
                    f"Несовпадение списка ID top_secret с эталоном: {cur_ts_ids} != {ref_ts_ids}"
                )
            if cur_vuln_ids != ref_vuln_ids:
                reference_ok = False
                findings.append(
                    f"Несовпадение списка ID vulnerable_objects с эталоном: {cur_vuln_ids} != {ref_vuln_ids}"
                )
            # Check locale-normalized names & exact issues
            for cur_item, ref_item in zip(report_data["vulnerable_objects"], ref_data.get("vulnerable_objects", [])):
                if cur_item.get("issue") != ref_item.get("issue"):
                    reference_ok = False
                    findings.append(
                        f"Несовпадение статуса issue для ID={cur_item['id']}: {cur_item.get('issue')} != {ref_item.get('issue')}"
                    )
                if _normalize_locale_decimal(cur_item["name"]) != _normalize_locale_decimal(ref_item["name"]):
                    reference_ok = False
                    findings.append(
                        f"Несовпадение имени для ID={cur_item['id']}: {cur_item['name']!r} != {ref_item['name']!r}"
                    )

    is_valid = integrity_ok and schema_ok and model_synced and reference_ok
    if is_valid:
        log.info(
            "[VALIDATOR] Валидация отчёта и модели .rnp УСПЕШНА (Top_Secret=%d, активных уязвимостей в модели=%d).",
            len(live_top_secret),
            len(live_vulnerable),
        )
    else:
        for item in findings:
            log.warning("[VALIDATOR] Обнаружено несоответствие: %s", item)

    return ModelValidationReport(
        is_valid=is_valid,
        integrity_ok=integrity_ok,
        schema_ok=schema_ok,
        model_synced=model_synced,
        reference_ok=reference_ok,
        extra_top_secret_in_model=extra_ts,
        missing_top_secret_in_model=missing_ts,
        newly_vulnerable_in_model=newly_vuln,
        remediated_since_report=remediated_since,
        renamed_objects=renamed,
        findings=findings,
    )
