"""Stage 4: Safe Remediation Module (GOST R 56939-2024 pp. 5.3, 5.5, 5.8, 5.18, 5.20)."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .backup import BackupManager
from .integrity import (
    IntegrityCompromisedError,
    ReportSchemaError,
    read_json_utf8_no_bom,
    validate_report_schema,
    verify_report_integrity,
)
from .renga_client import (
    ENCRYPTION_STATUS_PROP_NAME,
    PROPERTY_TYPE_ENUMERATION,
    SECURITY_LEVEL_PROP_NAME,
    TARGET_ENCRYPTION_VALUE,
    TOP_SECRET_VALUE,
    RengaClient,
    RengaConnectionError,
    RengaProjectNotOpenError,
    RengaSecurityError,
    RengaValidationError,
    evaluate_encryption_readings,
    format_object_name,
)


@dataclass
class ObjectRemediationChange:
    """Audit record of before -> after change for a single BIM object."""

    object_id: int
    object_name: str
    before_value: str
    after_value: str
    changed: bool


@dataclass
class RemediationResult:
    """Structured outcome of Stage 4 safe remediation."""

    verified_sha256: str
    backup_path: Path | None
    total_vulnerable_in_report: int
    updated_count: int
    skipped_idempotent_count: int
    changes: list[ObjectRemediationChange] = field(default_factory=list)


def run_safe_remediation(
    client: RengaClient,
    report_path: Path | str = Path("report.json"),
    sha256_path: Path | str = Path("report.sha256"),
    model_path: Path | str | None = None,
    create_backup: bool = True,
    backup_dir: Path | str = Path("backups"),
    save_after_apply: bool = False,
    logger: logging.Logger | None = None,
) -> RemediationResult:
    """Validate report integrity & live BIM model, backup .rnp, and apply Encryption_Status=AES-256 inside IOperation."""
    log = logger or logging.getLogger("renga_security")
    resolved_report = Path(report_path).resolve()
    resolved_sha = Path(sha256_path).resolve()

    # 1. Pre-change cryptographic integrity check (GOST p. 5.3)
    is_intact, integrity_info = verify_report_integrity(
        resolved_report,
        resolved_sha,
        logger=log,
        emit_alert_on_failure=True,
    )
    if not is_intact:
        log.error("ОТКАЗ ВО ВНЕСЕНИИ ИЗМЕНЕНИЙ: нарушена целостность отчёта (%s).", integrity_info)
        raise IntegrityCompromisedError(integrity_info)

    # 2. JSON Schema Validation against Report_Contract.md (GOST p. 5.3)
    report_data = read_json_utf8_no_bom(resolved_report)
    try:
        validate_report_schema(report_data)
    except ReportSchemaError as exc:
        log.error("ОТКАЗ ВО ВНЕСЕНИИ ИЗМЕНЕНИЙ: ошибка схемы JSON-отчёта: %s", exc)
        raise

    vulnerable_entries: list[dict[str, Any]] = report_data["vulnerable_objects"]

    # 3. Connect to Renga and verify open project & absence of conflicting operation
    if model_path is not None:
        client.open_project(model_path)

    if not client.has_open_project():
        msg = "ОТКАЗ ВО ВНЕСЕНИИ ИЗМЕНЕНИЙ: проект в Renga не открыт."
        log.error(msg)
        raise RengaProjectNotOpenError(msg)

    project = client.get_project()
    if bool(project.HasActiveOperation()):
        msg = "ОТКАЗ ВО ВНЕСЕНИИ ИЗМЕНЕНИЙ: в проекте Renga уже открыта активная транзакция IOperation."
        log.error(msg)
        raise RengaValidationError(msg)

    # 4. Pre-change live BIM validation: every target ID must exist and have Security_Level = Top_Secret (GOST p. 5.3)
    sec_specs = client.find_property_ids_by_name(project, SECURITY_LEVEL_PROP_NAME)
    if vulnerable_entries and not sec_specs:
        msg = (
            f"ОТКАЗ ВО ВНЕСЕНИИ ИЗМЕНЕНИЙ: свойство '{SECURITY_LEVEL_PROP_NAME}' "
            "отсутствует в открытой модели Renga."
        )
        log.error(msg)
        raise RengaValidationError(msg)

    objects_collection = project.Model.GetObjects()
    existing_ids = set(int(x) for x in (objects_collection.GetIds() or ()))

    target_objects: list[tuple[Any, int, str]] = []
    for entry in vulnerable_entries:
        target_id = int(entry["id"])
        if target_id not in existing_ids:
            msg = (
                f"ОТКАЗ ВО ВНЕСЕНИИ ИЗМЕНЕНИЙ: объект ID={target_id} из отчёта "
                "не существует в открытой модели Renga."
            )
            log.error(msg)
            raise RengaValidationError(msg)

        obj = objects_collection.GetById(target_id)
        if obj is None:
            msg = f"ОТКАЗ ВО ВНЕСЕНИИ ИЗМЕНЕНИЙ: GetById({target_id}) вернул None."
            log.error(msg)
            raise RengaValidationError(msg)

        if not client.is_object_top_secret(obj, sec_specs):
            msg = (
                f"ОТКАЗ ВО ВНЕСЕНИИ ИЗМЕНЕНИЙ: у объекта ID={target_id} в модели Renga "
                f"свойство {SECURITY_LEVEL_PROP_NAME} не равно '{TOP_SECRET_VALUE}'."
            )
            log.error(msg)
            raise RengaValidationError(msg)

        obj_name = format_object_name(target_id, getattr(obj, "Name", None))
        target_objects.append((obj, target_id, obj_name))

    if not target_objects:
        log.info("В проверенном отчёте нет уязвимых объектов (0 объектов требуют исправления).")
        return RemediationResult(
            verified_sha256=integrity_info,
            backup_path=None,
            total_vulnerable_in_report=0,
            updated_count=0,
            skipped_idempotent_count=0,
            changes=[],
        )

    # 5. Determine primary Encryption_Status property and inspect current states (Idempotency check, GOST pp. 5.3, 5.5)
    enc_specs = client.find_property_ids_by_name(project, ENCRYPTION_STATUS_PROP_NAME)
    primary_enc = client.select_primary_property_id(project, enc_specs)
    primary_enc_id = primary_enc[0] if primary_enc is not None else None
    primary_enc_type = primary_enc[1] if primary_enc is not None else 2

    planned_updates: list[tuple[Any, int, str, str]] = []
    changes: list[ObjectRemediationChange] = []
    skipped_count = 0

    for obj, obj_id, obj_name in target_objects:
        readings = client.read_object_properties(obj, enc_specs)
        # Check if primary property (or all active Encryption_Status properties) already equals AES-256
        primary_reading = next((r for r in readings if r.property_id == primary_enc_id), None)
        if (
            primary_reading is not None
            and primary_reading.is_assigned
            and primary_reading.has_value
            and primary_reading.value == TARGET_ENCRYPTION_VALUE
        ):
            skipped_count += 1
            changes.append(
                ObjectRemediationChange(
                    object_id=obj_id,
                    object_name=obj_name,
                    before_value=TARGET_ENCRYPTION_VALUE,
                    after_value=TARGET_ENCRYPTION_VALUE,
                    changed=False,
                )
            )
            log.info(
                "[AUDIT] IDEMPOTENT SKIP | ID=%d | Name=\"%s\" | %s: было=\"%s\" -> стало=\"%s\" (изменение не требуется)",
                obj_id,
                obj_name,
                ENCRYPTION_STATUS_PROP_NAME,
                TARGET_ENCRYPTION_VALUE,
                TARGET_ENCRYPTION_VALUE,
            )
        else:
            _, current_state_label = evaluate_encryption_readings(readings)
            planned_updates.append((obj, obj_id, obj_name, current_state_label))

    if not planned_updates:
        log.info(
            "Идемпотентный запуск завершён: все %d объектов из отчёта уже имеют %s=\"%s\". Транзакция не требуется.",
            len(target_objects),
            ENCRYPTION_STATUS_PROP_NAME,
            TARGET_ENCRYPTION_VALUE,
        )
        return RemediationResult(
            verified_sha256=integrity_info,
            backup_path=None,
            total_vulnerable_in_report=len(target_objects),
            updated_count=0,
            skipped_idempotent_count=skipped_count,
            changes=changes,
        )

    # 6. Bonus Stage: Automatic backup of .rnp file before editing
    backup_created_path: Path | None = None
    proj_file_path = client.get_project_file_path()
    if create_backup and proj_file_path is not None and proj_file_path.is_file():
        bm = BackupManager(backup_dir=backup_dir, logger=log)
        entry = bm.create_backup(proj_file_path, label="pre-remediation", client=client)
        backup_created_path = Path(entry["backup_file"])
        # Re-acquire fresh COM references in case create_backup temporarily closed & reopened the .rnp file
        project = client.get_project()
        objects_collection = project.Model.GetObjects()
        enc_specs = client.find_property_ids_by_name(project, ENCRYPTION_STATUS_PROP_NAME)
        primary_enc = client.select_primary_property_id(project, enc_specs)
        primary_enc_id = primary_enc[0] if primary_enc is not None else None
        primary_enc_type = primary_enc[1] if primary_enc is not None else 2
        planned_updates = [
            (objects_collection.GetById(obj_id), obj_id, obj_name, before_label)
            for _, obj_id, obj_name, before_label in planned_updates
        ]

    # 7. Atomic Transaction via IOperation (Start() / Apply() / Rollback(), GOST p. 5.3 & p. 5.8)
    operation = project.CreateOperation()
    operation.Start()
    log.info("Транзакция IOperation.Start() открыта для обновления %d объектов.", len(planned_updates))

    updated_count = 0
    pending_audit_records: list[ObjectRemediationChange] = []
    try:
        active_pid = primary_enc_id
        for obj, obj_id, obj_name, before_label in planned_updates:
            entity_type_s = str(obj.ObjectTypeS)
            active_pid = client.ensure_string_property_assigned(
                project=project,
                property_id=active_pid,
                property_name=ENCRYPTION_STATUS_PROP_NAME,
                entity_type_s=entity_type_s,
            )
            prop_container = obj.GetProperties()
            prop = prop_container.GetS(active_pid)
            if prop is None:
                raise RengaConnectionError(
                    f"Не удалось получить свойство {ENCRYPTION_STATUS_PROP_NAME} ({active_pid}) у объекта ID={obj_id}"
                )

            if primary_enc_type == PROPERTY_TYPE_ENUMERATION:
                prop.SetEnumerationValue(TARGET_ENCRYPTION_VALUE)
            else:
                prop.SetStringValue(TARGET_ENCRYPTION_VALUE)

            updated_count += 1
            pending_audit_records.append(
                ObjectRemediationChange(
                    object_id=obj_id,
                    object_name=obj_name,
                    before_value=before_label,
                    after_value=TARGET_ENCRYPTION_VALUE,
                    changed=True,
                )
            )

        operation.Apply()
        log.info("Транзакция IOperation.Apply() успешно зафиксирована.")
    except Exception as exc:
        log.error(
            "ОШИБКА внутри транзакции IOperation (%s). Выполняется откат IOperation.Rollback()...",
            exc,
        )
        try:
            operation.Rollback()
            log.info("Откат транзакции IOperation.Rollback() выполнен успешно. Модель не изменена.")
        except Exception as rb_exc:
            log.critical("Ошибка при вызове IOperation.Rollback(): %s", rb_exc)
        if isinstance(exc, RengaSecurityError):
            raise
        raise RengaConnectionError(f"Транзакция отменена из-за ошибки: {exc}") from exc

    # 8. Record before -> after audit log ONLY after transaction Apply() succeeded (GOST pp. 5.18, 5.20)
    for rec in pending_audit_records:
        changes.append(rec)
        log.info(
            "[AUDIT] REMEDIATED | ID=%d | Name=\"%s\" | %s: было=\"%s\" -> стало=\"%s\"",
            rec.object_id,
            rec.object_name,
            ENCRYPTION_STATUS_PROP_NAME,
            rec.before_value,
            rec.after_value,
        )

    if save_after_apply and proj_file_path is not None:
        client.save_project()
        log.info("Изменения сохранены на диск в файл модели: %s", proj_file_path)

    log.info(
        "Итог безопасного устранения: обновлено=%d | пропущено (идемпотентно)=%d | всего по отчёту=%d",
        updated_count,
        skipped_count,
        len(target_objects),
    )

    return RemediationResult(
        verified_sha256=integrity_info,
        backup_path=backup_created_path,
        total_vulnerable_in_report=len(target_objects),
        updated_count=updated_count,
        skipped_idempotent_count=skipped_count,
        changes=changes,
    )
