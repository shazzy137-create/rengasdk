"""Bonus Stage: Versioned .rnp BIM Model Backup & Cryptographically Verified Rollback."""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .renga_client import RengaClient


def compute_file_sha256(file_path: Path | str) -> str:
    """Compute SHA-256 hex digest of a binary file (.rnp)."""
    h = hashlib.sha256()
    with Path(file_path).open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


class BackupManager:
    """Manages versioned backups and safe rollbacks of Renga .rnp project files."""

    MANIFEST_NAME = "manifest.json"

    def __init__(
        self,
        backup_dir: Path | str = Path("backups"),
        logger: logging.Logger | None = None,
    ) -> None:
        self.backup_dir = Path(backup_dir).resolve()
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.backup_dir / self.MANIFEST_NAME
        self.log = logger or logging.getLogger("renga_security")

    def _load_manifest(self) -> list[dict[str, Any]]:
        if not self.manifest_path.is_file():
            return []
        raw = self.manifest_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        return data if isinstance(data, list) else []

    def _save_manifest(self, entries: list[dict[str, Any]]) -> None:
        text = json.dumps(entries, ensure_ascii=False, indent=2) + "\n"
        self.manifest_path.write_bytes(text.encode("utf-8"))

    def list_backups(self) -> list[dict[str, Any]]:
        return self._load_manifest()

    def create_backup(
        self,
        model_path: Path | str,
        label: str = "manual",
        client: RengaClient | None = None,
    ) -> dict[str, Any]:
        """Create a versioned backup copy of model_path with SHA-256 verification.

        Handles Renga's exclusive Windows file lock (.rnp) by saving/closing and reopening when needed.
        """
        src = Path(model_path).resolve()
        if not src.is_file():
            raise FileNotFoundError(f"Исходный файл модели для резервного копирования не найден: {src}")

        entries = self._load_manifest()
        next_num = len(entries) + 1
        version_id = f"v{next_num:03d}"
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_label = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in label)
        backup_filename = f"{src.stem}.{version_id}.{ts}.{safe_label}{src.suffix}"
        dst = self.backup_dir / backup_filename

        reopen_after_copy = False
        try:
            shutil.copy2(src, dst)
            src_hash = compute_file_sha256(src)
        except PermissionError:
            # Renga holds an exclusive SHARE_NONE lock on the currently open .rnp file on Windows
            if client is None or not client.has_open_project():
                raise
            open_path = client.get_project_file_path()
            if open_path is None or open_path.resolve() != src:
                raise
            proj = client.get_project()
            if callable(getattr(proj, "HasUnsavedChanges", None)) and proj.HasUnsavedChanges():
                client.save_project()
            self.log.info(
                "[BACKUP] Временное освобождение файловой блокировки Renga для снятия точной копии %s...",
                src.name,
            )
            client.close_project(discard_changes=True)
            reopen_after_copy = True
            for attempt in range(10):
                try:
                    shutil.copy2(src, dst)
                    src_hash = compute_file_sha256(src)
                    break
                except PermissionError:
                    if attempt == 9:
                        raise
                    time.sleep(0.2)
        finally:
            if reopen_after_copy and client is not None:
                client.open_project(src)

        dst_hash = compute_file_sha256(dst)
        if src_hash != dst_hash:
            dst.unlink(missing_ok=True)
            raise OSError("Ошибка верификации резервной копии: несовпадение SHA-256 после копирования.")

        entry: dict[str, Any] = {
            "version": version_id,
            "timestamp_utc": ts,
            "label": label,
            "source_file": str(src),
            "backup_file": str(dst),
            "size_bytes": dst.stat().st_size,
            "sha256": dst_hash,
        }
        entries.append(entry)
        self._save_manifest(entries)

        self.log.info(
            "[BACKUP] Создана резервная копия %s (%s): %s | SHA-256=%s",
            version_id,
            label,
            dst.name,
            dst_hash,
        )
        return entry

    def rollback(
        self,
        target_model_path: Path | str | None = None,
        version: str | None = None,
        client: RengaClient | None = None,
        reopen_in_renga: bool = True,
    ) -> dict[str, Any]:
        """Restore .rnp model from a specific backup version (or latest backup if version is None)."""
        entries = self._load_manifest()
        if not entries:
            raise FileNotFoundError(
                f"Манифест резервных копий пуст или отсутствует: {self.manifest_path}"
            )

        if version is None:
            selected = entries[-1]
        else:
            matched = [e for e in entries if e["version"] == version]
            if not matched:
                available = ", ".join(e["version"] for e in entries)
                raise ValueError(
                    f"Версия резервной копии '{version}' не найдена. Доступные версии: {available}"
                )
            selected = matched[-1]

        backup_file = Path(selected["backup_file"]).resolve()
        if not backup_file.is_file():
            raise FileNotFoundError(f"Файл резервной копии отсутствует на диске: {backup_file}")

        actual_hash = compute_file_sha256(backup_file)
        if actual_hash != selected["sha256"]:
            raise ValueError(
                f"Нарушена целостность файла резервной копии {backup_file.name}: "
                f"ожидался SHA-256 {selected['sha256']}, получен {actual_hash}"
            )

        dst = (
            Path(target_model_path).resolve()
            if target_model_path is not None
            else Path(selected["source_file"]).resolve()
        )

        # Close project in Renga first so Windows file lock / in-memory state is cleanly refreshed
        if client is not None and client.has_open_project():
            open_path = client.get_project_file_path()
            if open_path is None or open_path.resolve() == dst:
                self.log.info("[ROLLBACK] Закрытие открытого проекта в Renga перед восстановлением...")
                client.close_project(discard_changes=True)

        tmp_dst = dst.with_suffix(dst.suffix + ".restoring")
        shutil.copy2(backup_file, tmp_dst)
        tmp_dst.replace(dst)

        restored_hash = compute_file_sha256(dst)
        if restored_hash != selected["sha256"]:
            raise OSError("Ошибка проверки SHA-256 восстановленного файла модели.")

        self.log.info(
            "[ROLLBACK] Модель успешно откачена к версии %s (%s) -> %s",
            selected["version"],
            selected["label"],
            dst,
        )

        if client is not None and reopen_in_renga:
            client.open_project(dst)
            self.log.info("[ROLLBACK] Восстановленная модель повторно открыта в Renga.")

        return selected
