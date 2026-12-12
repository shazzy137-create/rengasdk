"""Read the Top_Secret inventory from an open Renga project."""

import argparse
import logging
from pathlib import Path
from typing import TypedDict

import pythoncom
from win32com.client import Dispatch


logger = logging.getLogger(__name__)


class InventoryItem(TypedDict):
    id: int
    name: str
    encryption_status: str | None


def _find_open_project(project_path: Path | None):
    requested_path = project_path.resolve() if project_path is not None else None
    running_objects = pythoncom.GetRunningObjectTable()
    context = pythoncom.CreateBindCtx(0)
    projects = []
    for moniker in running_objects.EnumRunning():
        if not moniker.GetDisplayName(context, None).startswith("!Renga Application,"):
            continue
        application = Dispatch(
            running_objects.GetObject(moniker).QueryInterface(pythoncom.IID_IDispatch)
        )
        project = application.Project
        if project is None:
            continue
        if requested_path is not None:
            if project.FilePath and Path(project.FilePath).resolve() == requested_path:
                return project
        else:
            projects.append(project)

    if len(projects) > 1:
        raise ValueError("Открыто несколько проектов Renga. Укажите файл через --project.")
    return projects[0] if projects else None


def _read_string(properties, property_ids: list[str], name: str, object_id: int) -> str | None:
    values = set()
    for property_id in property_ids:
        prop = properties.GetS(property_id)
        if prop is not None and prop.HasValue():
            values.add(prop.GetStringValue())

    if len(values) > 1:
        raise ValueError(f"Объект {object_id} содержит разные значения свойства {name}.")
    return next(iter(values), None)


def get_top_secret_objects(project_path: str | Path | None = None) -> list[InventoryItem]:
    """Return IDs, names and raw encryption statuses for the second stage."""
    project = _find_open_project(Path(project_path) if project_path is not None else None)
    if project is None:
        logger.warning("Откройте нужный проект в Renga и повторите запуск.")
        return []

    manager = project.PropertyManager
    property_ids: dict[str, list[str]] = {"Security_Level": [], "Encryption_Status": []}
    for index in range(manager.PropertyCount):
        property_id = manager.GetPropertyIdS(index)
        name = manager.GetPropertyNameS(property_id)
        if name in property_ids:
            property_ids[name].append(property_id)

    security_level_ids = property_ids["Security_Level"]
    if not security_level_ids:
        logger.warning("В проекте отсутствует свойство Security_Level.")
        return []

    encryption_status_ids = property_ids["Encryption_Status"]
    objects = project.Model.GetObjects()
    inventory: list[InventoryItem] = []
    for index in range(objects.Count):
        model_object = objects.GetByIndex(index)
        properties = model_object.GetProperties()
        object_id = model_object.Id
        if _read_string(properties, security_level_ids, "Security_Level", object_id) == "Top_Secret":
            inventory.append({
                "id": object_id,
                "name": model_object.Name or "",
                "encryption_status": _read_string(
                    properties, encryption_status_ids, "Encryption_Status", object_id
                ),
            })
    return sorted(inventory, key=lambda item: item["id"])


def main() -> int:
    parser = argparse.ArgumentParser(description="Инвентаризация объектов Top_Secret в Renga")
    parser.add_argument("--project", type=Path, help="Путь к открытому файлу .rnp")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        inventory = get_top_secret_objects(args.project)
    except (pythoncom.com_error, ValueError, OSError) as exc:
        logger.error("Инвентаризация прервана. %s", exc)
        return 1

    for item in inventory:
        logger.info("%s %s", item["id"], item["name"] or f"Object_{item['id']}")
    logger.info("Найдено объектов Top_Secret — %d", len(inventory))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
