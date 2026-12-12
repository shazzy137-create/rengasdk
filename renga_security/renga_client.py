"""Safe Renga COM API wrapper strictly using Property interfaces (IPropertyManager / IPropertyContainer)."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import pywintypes
    import win32com.client

    COM_ERROR_TYPES: tuple[type[BaseException], ...] = (pywintypes.com_error,)
except ImportError:  # pragma: no cover - fallback when pywin32 is mocked in unit tests
    win32com = None  # type: ignore[assignment]
    COM_ERROR_TYPES = ()


PROPERTY_TYPE_STRING = 2
PROPERTY_TYPE_ENUMERATION = 8

SECURITY_LEVEL_PROP_NAME = "Security_Level"
ENCRYPTION_STATUS_PROP_NAME = "Encryption_Status"
TOP_SECRET_VALUE = "Top_Secret"
TARGET_ENCRYPTION_VALUE = "AES-256"
MISSING_ENCRYPTION_ISSUE = "Missing Encryption"


class RengaSecurityError(Exception):
    """Base domain exception for Renga Security Quest."""


class RengaConnectionError(RengaSecurityError):
    """Raised when Renga COM server cannot be reached or an API call fails."""


class RengaProjectNotOpenError(RengaSecurityError):
    """Raised when an operation requires an open Renga project, but none is open."""


class RengaValidationError(RengaSecurityError):
    """Raised when pre-remediation security validation fails."""


@dataclass(frozen=True)
class PropertyReading:
    """Represents a single user property instance reading on a model object."""

    property_id: str
    property_type: int
    is_assigned: bool
    has_value: bool
    value: str | None


def format_object_name(object_id: int, raw_name: str | None) -> str:
    """Return object name or fallback 'Object_<id>' if empty/whitespace."""
    if raw_name is None or str(raw_name).strip() == "":
        return f"Object_{object_id}"
    return str(raw_name)


def is_value_missing_encryption(value: str | None, has_value: bool, is_assigned: bool) -> bool:
    """Return True if Encryption_Status is unassigned, has no value, is empty/whitespace, or equals 'None' (case-insensitive)."""
    if not is_assigned or not has_value or value is None:
        return True
    stripped = str(value).strip()
    if stripped == "" or stripped.lower() == "none":
        return True
    return False


def evaluate_encryption_readings(readings: list[PropertyReading]) -> tuple[bool, str]:
    """Evaluate all candidate Encryption_Status readings for an object.

    Returns:
        (is_vulnerable, human_readable_current_state)
    """
    if not readings:
        return True, "<свойство отсутствует в проекте>"

    # If any assigned Encryption_Status property has a valid non-empty, non-'None' value -> protected
    for r in readings:
        if not is_value_missing_encryption(r.value, r.has_value, r.is_assigned):
            return False, str(r.value)

    # Otherwise object is vulnerable; pick the most informative state label for audit log
    for r in readings:
        if r.is_assigned and r.has_value and r.value is not None:
            if str(r.value).strip() == "":
                return True, f"{r.value!r} (<пустая строка/пробелы>)"
            return True, str(r.value)
    for r in readings:
        if r.is_assigned and not r.has_value:
            return True, "<не задано (HasValue=False)>"
    return True, "<не назначено объекту>"


class RengaClient:
    """Wrapper over Renga COM API (IApplication, IProject, IModel, IPropertyManager, IPropertyContainer, IOperation)."""

    PROG_ID = "Renga.Application.1"

    def __init__(self, app: Any | None = None) -> None:
        self._app = app

    @property
    def app(self) -> Any:
        if self._app is None:
            if win32com is None:
                raise RengaConnectionError("Пакет pywin32 (win32com) не установлен в текущем окружении Python.")
            try:
                self._app = win32com.client.Dispatch(self.PROG_ID)
            except Exception as exc:
                raise RengaConnectionError(f"Не удалось подключиться к COM-серверу {self.PROG_ID}: {exc}") from exc
        return self._app

    def get_version_string(self) -> str:
        try:
            v = self.app.Version
            return f"{v.Major}.{v.Minor}.{v.Patch}.{v.BuildNumber}"
        except Exception as exc:
            raise RengaConnectionError(f"Ошибка чтения версии Renga: {exc}") from exc

    def has_open_project(self) -> bool:
        try:
            has_proj_attr = getattr(self.app, "HasProject", None)
            if callable(has_proj_attr):
                if not has_proj_attr():
                    return False
            return self.app.Project is not None
        except Exception as exc:
            raise RengaConnectionError(f"Ошибка проверки открытого проекта в Renga: {exc}") from exc

    def open_project(self, file_path: Path | str) -> None:
        resolved = Path(file_path).resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"Файл модели Renga не найден: {resolved}")
        try:
            self.app.Visible = True
            if self.has_open_project():
                current = self.get_project_file_path()
                if current is not None and current.resolve() == resolved:
                    return
                close_res = self.app.CloseProject(True)
                if close_res != 0:
                    raise RengaConnectionError(f"Не удалось закрыть текущий проект Renga (код {close_res}).")
            try:
                res = self.app.OpenProject(str(resolved))
            except Exception as open_exc:
                # Renga 9.4 may raise RPC_E_SERVERFAULT (-2147417851) during UI scene reload while actually opening the project
                recovered = False
                for _ in range(10):
                    time.sleep(0.25)
                    try:
                        if self.has_open_project():
                            opened_path = self.get_project_file_path()
                            if opened_path is not None and opened_path.resolve() == resolved:
                                _ = self.app.Project.Model.GetObjects().Count
                                recovered = True
                                break
                    except Exception:
                        continue
                if not recovered:
                    raise RengaConnectionError(
                        f"Ошибка COM при открытии проекта {resolved}: {open_exc}"
                    ) from open_exc
                res = 0
            if res != 0:
                raise RengaConnectionError(f"Renga OpenProject вернул код ошибки {res} для файла {resolved}")
        except (FileNotFoundError, RengaSecurityError):
            raise
        except Exception as exc:
            raise RengaConnectionError(f"Ошибка COM при открытии проекта {resolved}: {exc}") from exc

    def close_project(self, discard_changes: bool = True) -> None:
        try:
            if self.has_open_project():
                res = self.app.CloseProject(bool(discard_changes))
                if res != 0:
                    raise RengaConnectionError(f"Renga CloseProject вернул код ошибки {res}")
        except RengaSecurityError:
            raise
        except Exception as exc:
            raise RengaConnectionError(f"Ошибка COM при закрытии проекта: {exc}") from exc

    def get_project(self) -> Any:
        if not self.has_open_project():
            raise RengaProjectNotOpenError("В Renga в данный момент не открыт ни один проект.")
        return self.app.Project

    def get_project_file_path(self) -> Path | None:
        project = self.get_project()
        try:
            has_file = getattr(project, "HasFile", None)
            if callable(has_file) and not has_file():
                return None
            raw = project.FilePath
            return Path(raw).resolve() if raw else None
        except Exception as exc:
            raise RengaConnectionError(f"Ошибка получения пути к файлу проекта: {exc}") from exc

    def save_project(self) -> None:
        project = self.get_project()
        try:
            res = project.Save()
            if res != 0:
                raise RengaConnectionError(f"Renga IProject.Save() вернул код ошибки {res}")
        except RengaSecurityError:
            raise
        except Exception as exc:
            raise RengaConnectionError(f"Ошибка COM при сохранении проекта: {exc}") from exc

    def find_property_ids_by_name(self, project: Any, target_name: str) -> list[tuple[str, int]]:
        """Find all (property_id_guid_str, property_type) in IPropertyManager matching target_name."""
        try:
            pm = project.PropertyManager
            count = int(pm.PropertyCount)
            matches: list[tuple[str, int]] = []
            for idx in range(count):
                pid = str(pm.GetPropertyIdS(idx))
                pname = str(pm.GetPropertyNameS(pid))
                if pname == target_name:
                    ptype = int(pm.GetPropertyTypeS(pid))
                    matches.append((pid, ptype))
            return matches
        except Exception as exc:
            raise RengaConnectionError(
                f"Ошибка COM при поиске пользовательского свойства '{target_name}' в IPropertyManager: {exc}"
            ) from exc

    def read_object_properties(self, model_object: Any, prop_specs: list[tuple[str, int]]) -> list[PropertyReading]:
        """Read all candidate property instances for an IModelObject via IPropertyContainer."""
        if not prop_specs:
            return []
        try:
            container = model_object.GetProperties()
            readings: list[PropertyReading] = []
            for pid, ptype in prop_specs:
                contains = bool(container.ContainsS(pid))
                if not contains:
                    readings.append(
                        PropertyReading(
                            property_id=pid,
                            property_type=ptype,
                            is_assigned=False,
                            has_value=False,
                            value=None,
                        )
                    )
                    continue
                prop = container.GetS(pid)
                if prop is None:
                    readings.append(
                        PropertyReading(
                            property_id=pid,
                            property_type=ptype,
                            is_assigned=False,
                            has_value=False,
                            value=None,
                        )
                    )
                    continue
                has_val = bool(prop.HasValue())
                val: str | None = None
                if has_val:
                    if ptype == PROPERTY_TYPE_STRING:
                        val = prop.GetStringValue()
                    elif ptype == PROPERTY_TYPE_ENUMERATION:
                        val = prop.GetEnumerationValue()
                    else:
                        val = str(prop.GetStringValue())
                readings.append(
                    PropertyReading(
                        property_id=pid,
                        property_type=ptype,
                        is_assigned=True,
                        has_value=has_val,
                        value=val,
                    )
                )
            return readings
        except Exception as exc:
            obj_id = getattr(model_object, "Id", "?")
            raise RengaConnectionError(
                f"Ошибка COM при чтении IPropertyContainer объекта ID={obj_id}: {exc}"
            ) from exc

    def select_primary_property_id(
        self,
        project: Any,
        prop_specs: list[tuple[str, int]],
    ) -> tuple[str, int] | None:
        """Select the primary active property GUID when multiple properties share the same name.

        Ranks candidates by:
        1. Number of model objects where HasValue() is True and string value is non-empty;
        2. Number of model objects where HasValue() is True;
        3. Number of model objects where ContainsS(pid) is True;
        4. Original registration order in IPropertyManager.
        """
        if not prop_specs:
            return None
        if len(prop_specs) == 1:
            return prop_specs[0]

        objects = project.Model.GetObjects()
        count = int(objects.Count)
        stats: dict[str, list[int]] = {pid: [0, 0, 0] for pid, _ in prop_specs}

        for idx in range(count):
            obj = objects.GetByIndex(idx)
            readings = self.read_object_properties(obj, prop_specs)
            for r in readings:
                if r.is_assigned:
                    stats[r.property_id][2] += 1
                if r.has_value:
                    stats[r.property_id][1] += 1
                    if r.value is not None and str(r.value).strip() != "":
                        stats[r.property_id][0] += 1

        best = max(
             enumerate(prop_specs),
            key=lambda item: (
                stats[item[1][0]][0],
                stats[item[1][0]][1],
                stats[item[1][0]][2],
                -item[0],
            ),
        )
        return best[1]

    def ensure_string_property_assigned(
        self,
        project: Any,
        property_id: str | None,
        property_name: str,
        entity_type_s: str,
    ) -> str:
        """Ensure string property exists in IPropertyManager and is assigned to entity_type_s (must be inside IOperation)."""
        pm = project.PropertyManager
        pid = property_id
        if pid is None:
            pid = "{" + str(uuid.uuid4()).upper() + "}"
            pm.RegisterPropertyS(pid, property_name, PROPERTY_TYPE_STRING)
        if not pm.IsPropertyAssignedToTypeS(pid, entity_type_s):
            pm.AssignPropertyToTypeS(pid, entity_type_s)
        return pid

    def is_object_top_secret(self, model_object: Any, sec_specs: list[tuple[str, int]]) -> bool:
        """Return True if any Security_Level property on model_object has value 'Top_Secret'."""
        readings = self.read_object_properties(model_object, sec_specs)
        return any(
            r.is_assigned and r.has_value and r.value == TOP_SECRET_VALUE
            for r in readings
        )
