#!/usr/bin/env python3
"""Renga SDK: Security Quest — Unified CLI & Defense Demonstration Tool.

Subcommands:
  audit      Stage 1 + Stage 2 + Stage 3: Scan open/specified Renga model, create report.json & report.sha256
  hash       Stage 3: Canonicalize existing report.json and write report.sha256
  verify     Stage 3: Verify report.json against report.sha256 ([SECURITY ALERT] on tampering)
  remediate  Stage 4: Validate integrity/schema/model, backup .rnp, set Encryption_Status=AES-256 in IOperation
  validate   Bonus:   Cross-validate report.json + report.sha256 + live .rnp model (detects manual drift)
  backup     Bonus:   Create or list versioned .rnp backups
  rollback   Bonus:   Rollback .rnp model to a backup version and reopen in Renga
  demo       Bonus:   Full interactive/automated "ДО / ПОСЛЕ" defense demonstration (all 5 defense items)
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

from renga_security.auditor import run_security_audit
from renga_security.backup import BackupManager
from renga_security.integrity import (
    IntegrityCompromisedError,
    ReportSchemaError,
    write_canonical_sha256,
    verify_report_integrity,
)
from renga_security.logger import DEFAULT_LOG_PATH, setup_logger
from renga_security.remediator import run_safe_remediation
from renga_security.renga_client import (
    ENCRYPTION_STATUS_PROP_NAME,
    SECURITY_LEVEL_PROP_NAME,
    RengaClient,
    RengaSecurityError,
)
from renga_security.validator import validate_report_and_model


def cmd_audit(args: argparse.Namespace) -> int:
    log = setup_logger(args.log)
    client = RengaClient()
    try:
        res = run_security_audit(
            client=client,
            report_path=args.report,
            sha256_path=args.sha256,
            model_path=args.model,
            logger=log,
        )
        if not res.project_open:
            # Stage 1 requirement: must NOT crash if project is not open
            return 0
        return 0
    except (FileNotFoundError, RengaSecurityError, OSError) as exc:
        log.error("Аудит завершился с ошибкой: %s", exc)
        return 1


def cmd_hash(args: argparse.Namespace) -> int:
    log = setup_logger(args.log)
    try:
        digest = write_canonical_sha256(args.report, args.sha256)
        log.info("Канонический SHA-256 записан в %s: %s", Path(args.sha256).resolve(), digest)
        return 0
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        log.error("Ошибка вычисления SHA-256: %s", exc)
        return 1


def cmd_verify(args: argparse.Namespace) -> int:
    log = setup_logger(args.log, verbose=not args.quiet)
    try:
        ok, _ = verify_report_integrity(
            report_path=args.report,
            sha256_path=args.sha256,
            logger=log,
            emit_alert_on_failure=True,
        )
        return 0 if ok else 2
    except FileNotFoundError as exc:
        log.error("Ошибка проверки целостности: %s", exc)
        return 1


def cmd_remediate(args: argparse.Namespace) -> int:
    log = setup_logger(args.log)
    client = RengaClient()
    try:
        run_safe_remediation(
            client=client,
            report_path=args.report,
            sha256_path=args.sha256,
            model_path=args.model,
            create_backup=not args.no_backup,
            backup_dir=args.backup_dir,
            save_after_apply=args.save,
            logger=log,
        )
        return 0
    except IntegrityCompromisedError:
        return 2
    except (FileNotFoundError, ReportSchemaError, RengaSecurityError, OSError, ValueError) as exc:
        log.error("Безопасное исправление отклонено: %s", exc)
        return 1


def cmd_validate(args: argparse.Namespace) -> int:
    log = setup_logger(args.log)
    client = RengaClient()
    try:
        verdict = validate_report_and_model(
            client=client,
            report_path=args.report,
            sha256_path=args.sha256,
            model_path=args.model,
            reference_path=args.reference,
            expect_remediated=args.expect_remediated,
            logger=log,
        )
        return 0 if verdict.is_valid else 2
    except (FileNotFoundError, RengaSecurityError, OSError, ValueError) as exc:
        log.error("Ошибка валидатора: %s", exc)
        return 1


def cmd_backup(args: argparse.Namespace) -> int:
    log = setup_logger(args.log)
    bm = BackupManager(backup_dir=args.backup_dir, logger=log)
    try:
        if args.action == "list":
            entries = bm.list_backups()
            if not entries:
                print("Резервные копии отсутствуют.")
                return 0
            print(f"Доступные резервные копии ({len(entries)}):")
            for e in entries:
                print(
                    f"  {e['version']} | {e['timestamp_utc']} | label={e['label']} | "
                    f"file={Path(e['backup_file']).name} | sha256={e['sha256'][:16]}..."
                )
            return 0

        client = RengaClient()
        model_target = args.model
        if model_target is None:
            proj_path = client.get_project_file_path()
            if proj_path is None:
                log.error("Укажите --model или откройте сохранённый проект в Renga.")
                return 1
            model_target = str(proj_path)

        bm.create_backup(model_target, label=args.label, client=client)
        return 0
    except (FileNotFoundError, RengaSecurityError, OSError, ValueError) as exc:
        log.error("Ошибка управления резервными копиями: %s", exc)
        return 1


def cmd_rollback(args: argparse.Namespace) -> int:
    log = setup_logger(args.log)
    bm = BackupManager(backup_dir=args.backup_dir, logger=log)
    client = RengaClient() if not args.no_renga else None
    try:
        bm.rollback(
            target_model_path=args.model,
            version=args.version,
            client=client,
            reopen_in_renga=not args.no_reopen,
        )
        return 0
    except (FileNotFoundError, RengaSecurityError, OSError, ValueError) as exc:
        log.error("Ошибка отката модели: %s", exc)
        return 1


def _print_banner(title: str) -> None:
    line = "=" * 78
    print(f"\n{line}\n  {title}\n{line}")


def cmd_demo(args: argparse.Namespace) -> int:
    """Full 5-step 'ДО / ПОСЛЕ' demonstration matching Section 'Демонстрация ДО\\ПОСЛЕ во время защиты'."""
    log = setup_logger(args.log)
    client = RengaClient()
    model_path = Path(args.model).resolve()
    report_path = Path(args.report).resolve()
    sha_path = Path(args.sha256).resolve()
    bm = BackupManager(backup_dir=args.backup_dir, logger=log)

    try:
        # Ensure baseline backup exists before starting demonstration
        existing_backups = bm.list_backups()
        baseline = next((b for b in existing_backups if b["label"] == "baseline-original"), None)
        if baseline is None:
            orig_copy = Path(args.backup_dir).resolve() / "security_audit_model.original.rnp"
            src_for_baseline = orig_copy if orig_copy.is_file() else model_path
            baseline = bm.create_backup(src_for_baseline, label="baseline-original", client=client)
        else:
            # Ensure demo starts from clean "ДО" baseline state
            bm.rollback(
                target_model_path=model_path,
                version=baseline["version"],
                client=client,
                reopen_in_renga=True,
            )

        # ------------------------------------------------------------------
        # STEP 1: Stage 1 + Stage 2 ("ДО" State)
        # ------------------------------------------------------------------
        _print_banner("ШАГ 1/5. СОСТОЯНИЕ «ДО»: ЭТАП 1 (ИНВЕНТАРИЗАЦИЯ) + ЭТАП 2 (ПОИСК УЯЗВИМОСТЕЙ)")
        before_audit = run_security_audit(
            client=client,
            report_path=report_path,
            sha256_path=sha_path,
            model_path=model_path,
            logger=log,
        )
        print("\nСодержимое report.json (ДО исправления):")
        print(report_path.read_text(encoding="utf-8"))

        ref_file = model_path.parent / "answer_key.json"
        val_before = validate_report_and_model(
            client=client,
            report_path=report_path,
            sha256_path=sha_path,
            reference_path=ref_file if ref_file.is_file() else None,
            expect_remediated=False,
            logger=log,
        )
        print(f"Проверка валидатором состояния «ДО»: {'OK' if val_before.is_valid else 'FAIL'}")

        # ------------------------------------------------------------------
        # STEP 2: Stage 3 (SHA-256 Integrity & Tampering Detection)
        # ------------------------------------------------------------------
        _print_banner("ШАГ 2/5. ЭТАП 3: КАНОНИЧЕСКИЙ SHA-256 И ПЕРЕХВАТ КОМПРОМЕТАЦИИ ОТЧЁТА")
        ok_intact, digest = verify_report_integrity(report_path, sha_path, logger=log)
        print(f"Эталонный канонический SHA-256: {digest} (целостность подтверждена: {ok_intact})")

        with tempfile.TemporaryDirectory() as tmpdir:
            tampered_report = Path(tmpdir) / "report_tampered.json"
            tampered_sha = Path(tmpdir) / "report.sha256"
            shutil.copy2(sha_path, tampered_sha)
            # Simulate attacker removing vulnerable object 100016 from report.json
            tampered_data = json.loads(report_path.read_text(encoding="utf-8"))
            if tampered_data["vulnerable_objects"]:
                tampered_data["vulnerable_objects"] = tampered_data["vulnerable_objects"][1:]
            else:
                tampered_data["top_secret"].append({"id": 999999, "name": "Fake"})
            tampered_report.write_bytes(
                json.dumps(tampered_data, ensure_ascii=False, indent=2).encode("utf-8")
            )
            print("\nСимуляция атаки: злоумышленник вручную удалил уязвимый объект из report.json...")
            ok_tampered, _ = verify_report_integrity(tampered_report, tampered_sha, logger=log)
            print(f"Результат проверки подменённого отчёта: ok={ok_tampered} (подмена заблокирована!)")

        # ------------------------------------------------------------------
        # STEP 3: Stage 4 (Safe Transactional Remediation, Logs & Idempotency)
        # ------------------------------------------------------------------
        _print_banner("ШАГ 3/5. ЭТАП 4: БЕЗОПАСНОЕ ИСПРАВЛЕНИЕ В ТРАНЗАКЦИИ IOperation И СОСТОЯНИЕ «ПОСЛЕ»")
        rem_first = run_safe_remediation(
            client=client,
            report_path=report_path,
            sha256_path=sha_path,
            create_backup=True,
            backup_dir=args.backup_dir,
            save_after_apply=args.save,
            logger=log,
        )
        print(
            f"\nПервый запуск Remediation: обновлено объектов={rem_first.updated_count}, "
            f"пропущено={rem_first.skipped_idempotent_count}"
        )

        print("\nПовторный запуск Remediation (демонстрация ИДЕМПОТЕНТНОСТИ по ГОСТ пп. 5.3, 5.5):")
        rem_second = run_safe_remediation(
            client=client,
            report_path=report_path,
            sha256_path=sha_path,
            create_backup=False,
            backup_dir=args.backup_dir,
            save_after_apply=False,
            logger=log,
        )
        print(
            f"Второй запуск Remediation: обновлено объектов={rem_second.updated_count}, "
            f"идемпотентно пропущено={rem_second.skipped_idempotent_count}"
        )

        # Verify model state "ПОСЛЕ" via validator and fresh post-remediation scan
        val_after = validate_report_and_model(
            client=client,
            report_path=report_path,
            sha256_path=sha_path,
            expect_remediated=True,
            logger=log,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            after_report = Path(tmpdir) / "report_after.json"
            after_sha = Path(tmpdir) / "report_after.sha256"
            after_audit = run_security_audit(
                client=client,
                report_path=after_report,
                sha256_path=after_sha,
                logger=log,
            )
            print("\nКонтрольный скан модели «ПОСЛЕ» исправления:")
            print(after_report.read_text(encoding="utf-8"))

        # ------------------------------------------------------------------
        # STEP 4: Exception Handling & Live Model Drift Detection Examples
        # ------------------------------------------------------------------
        _print_banner("ШАГ 4/5. ДЕМОНСТРАЦИЯ ПЕРЕХВАТА ИСКЛЮЧЕНИЙ И КОНТРОЛЯ РУЧНЫХ ИЗМЕНЕНИЙ В МОДЕЛИ")
        print("Пример 4.1 — Валидатор фиксирует расхождение старого отчёта с уже исправленной моделью:")
        drift_check = validate_report_and_model(
            client=client,
            report_path=report_path,
            sha256_path=sha_path,
            expect_remediated=False,
            logger=log,
        )
        print(f"  Обнаруженные расхождения: {drift_check.findings}")

        with tempfile.TemporaryDirectory() as tmpdir:
            # Example 4.2: Forged report trying to modify non-Top_Secret object 100023 (Confidential) with recalculated hash
            forged_report = Path(tmpdir) / "forged_report.json"
            forged_sha = Path(tmpdir) / "forged_report.sha256"
            forged_payload = {
                "top_secret": [{"id": 100023, "name": "Стена: 200,00 мм"}],
                "vulnerable_objects": [
                    {"id": 100023, "name": "Стена: 200,00 мм", "issue": "Missing Encryption"}
                ],
            }
            forged_report.write_bytes(
                json.dumps(forged_payload, ensure_ascii=False, indent=2).encode("utf-8")
            )
            write_canonical_sha256(forged_report, forged_sha)
            print("\nПример 4.2 — Попытка подсунуть отчёт с пересчитанным SHA-256 на объект ID=100023 (Confidential != Top_Secret):")
            try:
                run_safe_remediation(
                    client=client,
                    report_path=forged_report,
                    sha256_path=forged_sha,
                    create_backup=False,
                    logger=log,
                )
            except RengaSecurityError as exc:
                print(f"  [ЗАБЛОКИРОВАНО ВАЛИДАЦИЕЙ МОДЕЛИ]: {exc}")

            # Example 4.3: Broken JSON file
            broken_json = Path(tmpdir) / "broken.json"
            broken_sha = Path(tmpdir) / "broken.sha256"
            broken_json.write_bytes(b"{broken json")
            broken_sha.write_bytes(b"0" * 64)
            print("\nПример 4.3 — Обработка повреждённого JSON-файла:")
            ok_broken, msg_broken = verify_report_integrity(broken_json, broken_sha, logger=log)
            print(f"  Корректно перехвачено без падения: ok={ok_broken}, причина: {msg_broken}")

        # ------------------------------------------------------------------
        # STEP 5: Summary Table "ДО / ПОСЛЕ"
        # ------------------------------------------------------------------
        _print_banner("ШАГ 5/5. ИТОГОВАЯ СВОДКА «ДО / ПОСЛЕ»")
        print(f"  Модель Renga:                   {model_path}")
        print(f"  Всего объектов в модели:        {before_audit.total_objects_scanned}")
        print(f"  Объектов {SECURITY_LEVEL_PROP_NAME}=Top_Secret: {len(before_audit.report_data['top_secret'])}")
        print(f"  Уязвимых объектов «ДО»:         {len(before_audit.report_data['vulnerable_objects'])}")
        for ch in rem_first.changes:
            print(
                f"    • ID={ch.object_id} ({ch.object_name}): "
                f"{ENCRYPTION_STATUS_PROP_NAME} было={ch.before_value!r} -> стало={ch.after_value!r}"
            )
        print(f"  Уязвимых объектов «ПОСЛЕ»:      {len(after_audit.report_data['vulnerable_objects'])}")
        print(f"  Валидация модели «ПОСЛЕ»:       {'УСПЕШНО' if val_after.is_valid else 'ОШИБКА'}")
        print(f"  Лог аудита ГОСТ Р 56939-2024:   {Path(args.log).resolve()}")
        print(f"  Манифест резервных копий:       {bm.manifest_path}")

        if args.restore_original:
            print("\nОпция --restore-original активна: откат модели к исходному состоянию baseline-original...")
            bm.rollback(
                target_model_path=model_path,
                version=baseline["version"],
                client=client,
                reopen_in_renga=True,
            )

        return 0
    except Exception as exc:
        log.error("Ошибка во время демонстрации: %s", exc)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="renga_security.py",
        description="Renga SDK: Security Quest — BIM Security Audit, Integrity & Safe Remediation CLI",
    )
    parser.add_argument(
        "--log",
        default=str(DEFAULT_LOG_PATH),
        help="Путь к лог-файлу аудита (по умолчанию: security_audit.log)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = sub.add_parser("audit", help="Этапы 1–3: аудит модели, генерация report.json и report.sha256")
    p_audit.add_argument("--model", help="Путь к .rnp файлу (если не указан — используется открытый проект в Renga)")
    p_audit.add_argument("--report", default="report.json", help="Путь к выходному JSON-отчёту")
    p_audit.add_argument("--sha256", default="report.sha256", help="Путь к файлу хеша SHA-256")
    p_audit.set_defaults(func=cmd_audit)

    # hash
    p_hash = sub.add_parser("hash", help="Этап 3: канонизировать report.json и вычислить report.sha256")
    p_hash.add_argument("--report", default="report.json", help="Путь к JSON-отчёту")
    p_hash.add_argument("--sha256", default="report.sha256", help="Путь к файлу хеша SHA-256")
    p_hash.set_defaults(func=cmd_hash)

    # verify
    p_verify = sub.add_parser("verify", help="Этап 3: проверить целостность report.json по report.sha256")
    p_verify.add_argument("--report", default="report.json", help="Путь к JSON-отчёту")
    p_verify.add_argument("--sha256", default="report.sha256", help="Путь к файлу хеша SHA-256")
    p_verify.add_argument("--quiet", action="store_true", help="Выводить в stdout только предупреждение безопасности")
    p_verify.set_defaults(func=cmd_verify)

    # remediate
    p_rem = sub.add_parser("remediate", help="Этап 4: безопасное назначение Encryption_Status=AES-256 в транзакции IOperation")
    p_rem.add_argument("--model", help="Путь к .rnp файлу (опционально)")
    p_rem.add_argument("--report", default="report.json", help="Путь к проверенному report.json")
    p_rem.add_argument("--sha256", default="report.sha256", help="Путь к файлу report.sha256")
    p_rem.add_argument("--backup-dir", default="backups", help="Каталог резервных копий .rnp")
    p_rem.add_argument("--no-backup", action="store_true", help="Не создавать резервную копию .rnp перед изменением")
    p_rem.add_argument("--save", action="store_true", help="Сохранить проект на диск (IProject.Save) после Apply()")
    p_rem.set_defaults(func=cmd_remediate)

    # validate
    p_val = sub.add_parser("validate", help="Бонус: валидация целостности и синхронности report.json и живой модели .rnp")
    p_val.add_argument("--model", help="Путь к .rnp файлу (опционально)")
    p_val.add_argument("--report", default="report.json", help="Путь к report.json")
    p_val.add_argument("--sha256", default="report.sha256", help="Путь к report.sha256")
    p_val.add_argument("--reference", help="Опциональный эталонный JSON (например, answer_key.json)")
    p_val.add_argument("--expect-remediated", action="store_true", help="Проверять состояние ПОСЛЕ устранения (0 уязвимых)")
    p_val.set_defaults(func=cmd_validate)

    # backup
    p_bak = sub.add_parser("backup", help="Бонус: создание и просмотр резервных копий модели .rnp")
    p_bak.add_argument("action", choices=["create", "list"], help="Действие: create или list")
    p_bak.add_argument("--model", help="Путь к .rnp файлу")
    p_bak.add_argument("--label", default="manual", help="Метка версии резервной копии")
    p_bak.add_argument("--backup-dir", default="backups", help="Каталог резервных копий")
    p_bak.set_defaults(func=cmd_backup)

    # rollback
    p_rb = sub.add_parser("rollback", help="Бонус: откат модели .rnp к выбранной версии резервной копии")
    p_rb.add_argument("--model", help="Путь к целевому .rnp файлу (по умолчанию из манифеста)")
    p_rb.add_argument("--version", help="Идентификатор версии (например, v001; по умолчанию последняя)")
    p_rb.add_argument("--backup-dir", default="backups", help="Каталог резервных копий")
    p_rb.add_argument("--no-renga", action="store_true", help="Восстановить файл без обращения к COM Renga")
    p_rb.add_argument("--no-reopen", action="store_true", help="Не открывать проект заново после отката")
    p_rb.set_defaults(func=cmd_rollback)

    # demo
    p_demo = sub.add_parser("demo", help="Бонус: полная наглядная демонстрация «ДО / ПОСЛЕ» по 5 пунктам защиты")
    p_demo.add_argument("--model", default="security_audit_model.rnp", help="Путь к модели .rnp")
    p_demo.add_argument("--report", default="report.json", help="Путь к report.json")
    p_demo.add_argument("--sha256", default="report.sha256", help="Путь к report.sha256")
    p_demo.add_argument("--backup-dir", default="backups", help="Каталог резервных копий")
    p_demo.add_argument("--save", action="store_true", help="Сохранять исправления на диск в .rnp")
    p_demo.add_argument("--restore-original", action="store_true", help="Откатить модель к исходному состоянию в конце демо")
    p_demo.set_defaults(func=cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
