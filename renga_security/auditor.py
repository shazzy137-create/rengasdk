"""Stages 1 & 2: BIM Asset Inventory (Security_Level = Top_Secret) & Vulnerability Discovery."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .integrity import write_canonical_sha256, write_report_json
from .renga_client import (
    ENCRYPTION_STATUS_PROP_NAME,
    MISSING_ENCRYPTION_ISSUE,
    SECURITY_LEVEL_PROP_NAME,
    TOP_SECRET_VALUE,
    RengaClient,
    RengaConnectionError,
    RengaSecurityError,
    evaluate_encryption_readings,
    format_object_name,
)


@dataclass
class AuditResult:
    """Structured result of Stage 1 + Stage 2 + Stage 3 audit."""

    project_open: bool
    project_path: str | None
    total_objects_scanned: int
    security_property_present: bool
    encryption_property_present: bool
    report_data: dict[str, list[dict[str, Any]]]
    report_path: Path | None
    sha256_path: Path | None
    sha256_hex: str | None


def run_security_audit(
    client: RengaClient,
    report_path: Path | str = Path("report.json"),
    sha256_path: Path | str = Path("report.sha256"),
    model_path: Path | str | None = None,
    logger: logging.Logger | None = None,
) -> AuditResult:
    """Execute Stage 1 (Inventory), Stage 2 (Vulnerability Scan), and Stage 3 (Integrity Hash).

    Never crashes if no project is open or if Security_Level / Encryption_Status properties are absent.
    """
    log = logger or logging.getLogger("renga_security")
    resolved_report = Path(report_path).resolve()
    resolved_sha = Path(sha256_path).resolve()

    try:
        if model_path is not None:
            log.info("Открытие модели Renga: %s", Path(model_path).resolve())
            client.open_project(model_path)

        version_str = client.get_version_string()
        log.info("Подключено к Renga COM API (версия %s)", version_str)

        if not client.has_open_project():
            log.warning(
                "Проект в Renga не открыт. Аудит завершён штатно без падения (0 объектов обработано)."
            )
            return AuditResult(
                project_open=False,
                project_path=None,
                total_objects_scanned=0,
                security_property_present=False,
                encryption_property_present=False,
                report_data={"top_secret": [], "vulnerable_objects": []},
                report_path=None,
                sha256_path=None,
                sha256_hex=None,
            )

        project = client.get_project()
        proj_file = client.get_project_file_path()
        proj_path_str = str(proj_file) if proj_file else "(несохранённый проект)"
        log.info("Аудит открытого проекта: %s", proj_path_str)

        sec_specs = client.find_property_ids_by_name(project, SECURITY_LEVEL_PROP_NAME)
        enc_specs = client.find_property_ids_by_name(project, ENCRYPTION_STATUS_PROP_NAME)

        if not sec_specs:
            log.warning(
                "Пользовательское свойство '%s' отсутствует в проекте. Сформирован пустой отчёт.",
                SECURITY_LEVEL_PROP_NAME,
            )
        else:
            log.info(
                "Найдено определений свойства '%s' в IPropertyManager: %d (%s)",
                SECURITY_LEVEL_PROP_NAME,
                len(sec_specs),
                ", ".join(pid for pid, _ in sec_specs),
            )

        if not enc_specs:
            log.warning(
                "Пользовательское свойство '%s' отсутствует в проекте. Все объекты Top_Secret будут помечены уязвимыми.",
                ENCRYPTION_STATUS_PROP_NAME,
            )
        else:
            log.info(
                "Найдено определений свойства '%s' в IPropertyManager: %d (%s)",
                ENCRYPTION_STATUS_PROP_NAME,
                len(enc_specs),
                ", ".join(pid for pid, _ in enc_specs),
            )

        objects_collection = project.Model.GetObjects()
        total_count = int(objects_collection.Count)
        log.info("Всего объектов в модели IModel: %d", total_count)

        top_secret_items: list[dict[str, Any]] = []
        vulnerable_items: list[dict[str, Any]] = []

        for idx in range(total_count):
            obj = objects_collection.GetByIndex(idx)
            obj_id = int(obj.Id)
            obj_name = format_object_name(obj_id, getattr(obj, "Name", None))

            if not sec_specs:
                continue

            if client.is_object_top_secret(obj, sec_specs):
                top_secret_items.append({"id": obj_id, "name": obj_name})
                enc_readings = client.read_object_properties(obj, enc_specs)
                is_vuln, enc_state = evaluate_encryption_readings(enc_readings)
                log.info(
                    "[STAGE 1] Найден актив %s | ID=%d | Name=\"%s\" | %s=%s",
                    TOP_SECRET_VALUE,
                    obj_id,
                    obj_name,
                    ENCRYPTION_STATUS_PROP_NAME,
                    enc_state,
                )
                if is_vuln:
                    vulnerable_items.append(
                        {
                            "id": obj_id,
                            "name": obj_name,
                            "issue": MISSING_ENCRYPTION_ISSUE,
                        }
                    )
                    log.warning(
                        "[STAGE 2] УЯЗВИМОСТЬ | ID=%d | Name=\"%s\" | issue=\"%s\" (текущее значение: %s)",
                        obj_id,
                        obj_name,
                        MISSING_ENCRYPTION_ISSUE,
                        enc_state,
                    )

        # Deterministic ascending order by object ID
        top_secret_items.sort(key=lambda item: item["id"])
        vulnerable_items.sort(key=lambda item: item["id"])

        report_data: dict[str, list[dict[str, Any]]] = {
            "top_secret": top_secret_items,
            "vulnerable_objects": vulnerable_items,
        }

        write_report_json(resolved_report, report_data)
        digest = write_canonical_sha256(resolved_report, resolved_sha)

        log.info(
            "Итоги аудита: всего объектов=%d | Top_Secret=%d | уязвимых=%d",
            total_count,
            len(top_secret_items),
            len(vulnerable_items),
        )
        log.info("Отчёт сохранён (UTF-8 без BOM): %s", resolved_report)
        log.info("Контрольная сумма SHA-256 (%s): %s", resolved_sha, digest)

        return AuditResult(
            project_open=True,
            project_path=proj_path_str,
            total_objects_scanned=total_count,
            security_property_present=bool(sec_specs),
            encryption_property_present=bool(enc_specs),
            report_data=report_data,
            report_path=resolved_report,
            sha256_path=resolved_sha,
            sha256_hex=digest,
        )

    except (FileNotFoundError, RengaConnectionError, RengaSecurityError) as exc:
        log.error("Штатный перехват ошибки при выполнении аудита: %s", exc)
        raise
