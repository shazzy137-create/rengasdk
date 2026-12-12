"""Automated Unit & Live Renga COM Integration Tests for Renga SDK: Security Quest."""

from __future__ import annotations

import io
import json
import logging
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from typing import Any, Iterator

from renga_security.auditor import run_security_audit
from renga_security.backup import BackupManager
from renga_security.integrity import (
    SECURITY_ALERT_MESSAGE,
    IntegrityCompromisedError,
    ReportSchemaError,
    UTF8_BOM,
    canonicalize_json_data,
    compute_canonical_sha256_from_data,
    validate_report_schema,
    verify_report_integrity,
    write_canonical_sha256,
    write_report_json,
)
from renga_security.logger import close_logger, setup_logger
from renga_security.remediator import run_safe_remediation
from renga_security.renga_client import (
    PROPERTY_TYPE_STRING,
    RengaClient,
    RengaConnectionError,
    RengaValidationError,
)
from renga_security.validator import validate_report_and_model


# ==============================================================================
# Mock Renga COM Objects for Deterministic Unit & Edge-Case Testing
# ==============================================================================


class MockVersion:
    Major = 9
    Minor = 4
    Patch = 0
    BuildNumber = 34553


class MockProperty:
    def __init__(self, pid: str, name: str, ptype: int = PROPERTY_TYPE_STRING, value: str | None = None, has_val: bool = False, fail_on_set: bool = False) -> None:
        self.IdS = pid
        self.Name = name
        self.Type = ptype
        self._value = value
        self._has_val = has_val
        self.fail_on_set = fail_on_set

    def HasValue(self) -> bool:
        return self._has_val

    def GetStringValue(self) -> str:
        return self._value or ""

    def SetStringValue(self, val: str) -> None:
        if self.fail_on_set:
            raise RuntimeError("Simulated COM error in IProperty.SetStringValue")
        self._value = val
        self._has_val = True


class MockPropertyContainer:
    def __init__(self, props: dict[str, MockProperty]) -> None:
        self._props = props

    def ContainsS(self, pid: str) -> bool:
        return pid in self._props

    def GetS(self, pid: str) -> MockProperty | None:
        return self._props.get(pid)


class MockModelObject:
    def __init__(self, obj_id: int, name: str | None, type_s: str, props: dict[str, MockProperty]) -> None:
        self.Id = obj_id
        self.Name = name
        self.ObjectTypeS = type_s
        self._props = props

    def GetProperties(self) -> MockPropertyContainer:
        return MockPropertyContainer(self._props)


class MockObjectCollection:
    def __init__(self, objects: list[MockModelObject]) -> None:
        self._objects = objects

    @property
    def Count(self) -> int:
        return len(self._objects)

    def GetByIndex(self, idx: int) -> MockModelObject:
        return self._objects[idx]

    def GetIds(self) -> tuple[int, ...]:
        return tuple(o.Id for o in self._objects)

    def GetById(self, obj_id: int) -> MockModelObject | None:
        return next((o for o in self._objects if o.Id == obj_id), None)


class MockModel:
    def __init__(self, objects: list[MockModelObject]) -> None:
        self._col = MockObjectCollection(objects)

    def GetObjects(self) -> MockObjectCollection:
        return self._col


class MockOperation:
    def __init__(self, project: "MockProject") -> None:
        self._project = project
        self.started = False
        self.applied = False
        self.rolled_back = False
        self._snapshot: dict[tuple[int, str], tuple[str | None, bool]] = {}

    def Start(self) -> None:
        self.started = True
        self._project._active_op = True
        # Snapshot property states so Rollback restores exact pre-transaction state
        for obj in self._project._objects:
            for pid, prop in obj._props.items():
                self._snapshot[(obj.Id, pid)] = (prop._value, prop._has_val)

    def Apply(self) -> None:
        self.applied = True
        self._project._active_op = False

    def Rollback(self) -> None:
        self.rolled_back = True
        self._project._active_op = False
        for obj in self._project._objects:
            for pid, prop in list(obj._props.items()):
                if (obj.Id, pid) in self._snapshot:
                    val, hv = self._snapshot[(obj.Id, pid)]
                    prop._value = val
                    prop._has_val = hv


class MockPropertyManager:
    def __init__(self, definitions: list[tuple[str, str, int]], assigned_types: dict[str, set[str]], objects: list[MockModelObject]) -> None:
        self._defs = list(definitions)
        self._assigned = {pid: set(ts) for pid, ts in assigned_types.items()}
        self._objects = objects

    @property
    def PropertyCount(self) -> int:
        return len(self._defs)

    def GetPropertyIdS(self, index: int) -> str:
        return self._defs[index][0]

    def GetPropertyNameS(self, pid: str) -> str:
        return next(name for p, name, _ in self._defs if p == pid)

    def GetPropertyTypeS(self, pid: str) -> int:
        return next(pt for p, _, pt in self._defs if p == pid)

    def RegisterPropertyS(self, pid: str, name: str, ptype: int) -> None:
        self._defs.append((pid, name, ptype))
        self._assigned.setdefault(pid, set())

    def IsPropertyAssignedToTypeS(self, pid: str, entity_type: str) -> bool:
        return entity_type in self._assigned.get(pid, set())

    def AssignPropertyToTypeS(self, pid: str, entity_type: str) -> None:
        self._assigned.setdefault(pid, set()).add(entity_type)
        name = self.GetPropertyNameS(pid)
        for obj in self._objects:
            if obj.ObjectTypeS == entity_type and pid not in obj._props:
                obj._props[pid] = MockProperty(pid, name)


class MockProject:
    def __init__(self, objects: list[MockModelObject], definitions: list[tuple[str, str, int]], assigned_types: dict[str, set[str]], file_path: str | None = None) -> None:
        self._objects = objects
        self.Model = MockModel(objects)
        self.PropertyManager = MockPropertyManager(definitions, assigned_types, objects)
        self.FilePath = file_path or ""
        self._active_op = False
        self.last_operation: MockOperation | None = None

    def HasFile(self) -> bool:
        return bool(self.FilePath)

    def HasActiveOperation(self) -> bool:
        return self._active_op

    def CreateOperation(self) -> MockOperation:
        self.last_operation = MockOperation(self)
        return self.last_operation

    def Save(self) -> int:
        return 0


class MockApp:
    def __init__(self, project: MockProject | None = None) -> None:
        self.Version = MockVersion()
        self.Project = project
        self.Visible = True

    def HasProject(self) -> bool:
        return self.Project is not None

    def CloseProject(self, discard: bool) -> int:
        return 0

    def OpenProject(self, path: str) -> int:
        return 0


# ==============================================================================
# Test Cases
# ==============================================================================


class TestSecurityQuestUnit(unittest.TestCase):
    """Unit tests covering Stages 1-4 and Bonus edge cases."""

    SEC_DECOY = "{00000000-0000-0000-0000-000000000001}"
    SEC_MAIN = "{00000000-0000-0000-0000-000000000002}"
    ENC_MAIN = "{00000000-0000-0000-0000-000000000003}"
    WALL_TYPE = "{4329112A-6B65-48D9-9DA8-ABF1F8F36327}"
    DOOR_TYPE = "{11111111-2222-3333-4444-555555555555}"

    @contextmanager
    def _temp_env(self) -> Iterator[tuple[str, logging.Logger]]:
        with tempfile.TemporaryDirectory() as tmp:
            logger = setup_logger(Path(tmp) / "test.log", verbose=False)
            try:
                yield tmp, logger
            finally:
                close_logger(logger)

    def test_stage1_no_crash_when_project_closed_or_property_missing(self) -> None:
        with self._temp_env() as (tmp, log):
            # Case A: Project is closed
            closed_client = RengaClient(app=MockApp(project=None))
            res_closed = run_security_audit(
                closed_client,
                report_path=Path(tmp) / "r1.json",
                sha256_path=Path(tmp) / "r1.sha256",
                logger=log,
            )
            self.assertFalse(res_closed.project_open)
            self.assertEqual(res_closed.report_data, {"top_secret": [], "vulnerable_objects": []})

            # Case B: Project open, but Security_Level property is missing in IPropertyManager
            obj = MockModelObject(101, "Стена", self.WALL_TYPE, {})
            proj = MockProject([obj], definitions=[], assigned_types={})
            open_client = RengaClient(app=MockApp(project=proj))
            r2 = Path(tmp) / "r2.json"
            s2 = Path(tmp) / "r2.sha256"
            res_missing = run_security_audit(open_client, r2, s2, logger=log)
            self.assertTrue(res_missing.project_open)
            self.assertFalse(res_missing.security_property_present)
            self.assertEqual(res_missing.report_data, {"top_secret": [], "vulnerable_objects": []})
            self.assertTrue(r2.is_file() and s2.is_file())

    def test_stage2_edge_cases_and_fallback_name(self) -> None:
        """Test all 3 vulnerability conditions, empty-name fallback Object_<id>, and duplicate property definitions."""
        with self._temp_env() as (tmp, log):
            objects = [
                # 1. Encryption_Status not assigned to object & empty object name -> Object_10
                MockModelObject(
                    10,
                    "   ",
                    self.DOOR_TYPE,
                    {self.SEC_MAIN: MockProperty(self.SEC_MAIN, "Security_Level", value="Top_Secret", has_val=True)},
                ),
                # 2. Encryption_Status whitespace string -> vulnerable
                MockModelObject(
                    11,
                    "Серверная",
                    self.WALL_TYPE,
                    {
                        self.SEC_DECOY: MockProperty(self.SEC_DECOY, "Security_Level", has_val=False),
                        self.SEC_MAIN: MockProperty(self.SEC_MAIN, "Security_Level", value="Top_Secret", has_val=True),
                        self.ENC_MAIN: MockProperty(self.ENC_MAIN, "Encryption_Status", value="   ", has_val=True),
                    },
                ),
                # 3. Encryption_Status == 'nOnE' (case-insensitive) -> vulnerable
                MockModelObject(
                    12,
                    "Шлюз КИИ",
                    self.WALL_TYPE,
                    {
                        self.SEC_MAIN: MockProperty(self.SEC_MAIN, "Security_Level", value="Top_Secret", has_val=True),
                        self.ENC_MAIN: MockProperty(self.ENC_MAIN, "Encryption_Status", value="nOnE", has_val=True),
                    },
                ),
                # 4. Encryption_Status == 'AES-256' -> protected
                MockModelObject(
                    13,
                    "Хранилище ключей",
                    self.WALL_TYPE,
                    {
                        self.SEC_MAIN: MockProperty(self.SEC_MAIN, "Security_Level", value="Top_Secret", has_val=True),
                        self.ENC_MAIN: MockProperty(self.ENC_MAIN, "Encryption_Status", value="AES-256", has_val=True),
                    },
                ),
                # 5. Confidential with None encryption -> ignored (not Top_Secret)
                MockModelObject(
                    14,
                    "Офис",
                    self.WALL_TYPE,
                    {
                        self.SEC_MAIN: MockProperty(self.SEC_MAIN, "Security_Level", value="Confidential", has_val=True),
                        self.ENC_MAIN: MockProperty(self.ENC_MAIN, "Encryption_Status", value="None", has_val=True),
                    },
                ),
            ]
            defs = [
                (self.SEC_DECOY, "Security_Level", PROPERTY_TYPE_STRING),
                (self.SEC_MAIN, "Security_Level", PROPERTY_TYPE_STRING),
                (self.ENC_MAIN, "Encryption_Status", PROPERTY_TYPE_STRING),
            ]
            assigned = {
                self.SEC_DECOY: {self.WALL_TYPE},
                self.SEC_MAIN: {self.WALL_TYPE, self.DOOR_TYPE},
                self.ENC_MAIN: {self.WALL_TYPE},  # intentionally NOT assigned to DOOR_TYPE
            }
            proj = MockProject(objects, defs, assigned)
            client = RengaClient(app=MockApp(proj))

            rep_path = Path(tmp) / "report.json"
            sha_path = Path(tmp) / "report.sha256"
            res = run_security_audit(client, rep_path, sha_path, logger=log)

            self.assertFalse(rep_path.read_bytes().startswith(UTF8_BOM))
            self.assertEqual([x["id"] for x in res.report_data["top_secret"]], [10, 11, 12, 13])
            self.assertEqual(res.report_data["top_secret"][0]["name"], "Object_10")
            self.assertEqual([x["id"] for x in res.report_data["vulnerable_objects"]], [10, 11, 12])
            for v in res.report_data["vulnerable_objects"]:
                self.assertEqual(v["issue"], "Missing Encryption")

            # Remediate including unassigned DOOR_TYPE property (auto-assigns inside IOperation)
            rem = run_safe_remediation(client, rep_path, sha_path, create_backup=False, logger=log)
            self.assertEqual(rem.updated_count, 3)
            for oid in (10, 11, 12, 13):
                obj = proj.Model.GetObjects().GetById(oid)
                assert obj is not None
                self.assertEqual(obj.GetProperties().GetS(self.ENC_MAIN).GetStringValue(), "AES-256")

    def test_stage3_canonical_sha256_and_tamper_alerts(self) -> None:
        sample_a = {
            "vulnerable_objects": [{"name": "Стена", "issue": "Missing Encryption", "id": 1}],
            "top_secret": [{"name": "Стена", "id": 1}],
        }
        sample_b = {
            "top_secret": [{"id": 1, "name": "Стена"}],
            "vulnerable_objects": [{"id": 1, "name": "Стена", "issue": "Missing Encryption"}],
        }
        # Different key orders in memory MUST produce identical canonical UTF-8 bytes & SHA-256
        self.assertEqual(canonicalize_json_data(sample_a), canonicalize_json_data(sample_b))
        self.assertNotIn(b" : ", canonicalize_json_data(sample_a))
        digest = compute_canonical_sha256_from_data(sample_a)
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, digest.lower())

        with self._temp_env() as (tmp, log):
            rep = Path(tmp) / "report.json"
            sha = Path(tmp) / "report.sha256"
            write_report_json(rep, sample_b)
            write_canonical_sha256(rep, sha)

            ok, _ = verify_report_integrity(rep, sha, logger=log)
            self.assertTrue(ok)

            # Tamper 1: modify value -> must output exact [SECURITY ALERT] Отчет был скомпрометирован!
            rep.write_bytes(
                json.dumps({"top_secret": [], "vulnerable_objects": []}).encode("utf-8")
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                ok_mod, _ = verify_report_integrity(rep, sha, logger=log)
            self.assertFalse(ok_mod)
            self.assertEqual(buf.getvalue().strip(), SECURITY_ALERT_MESSAGE)

            # Tamper 2: prepend UTF-8 BOM
            write_report_json(rep, sample_b)
            rep.write_bytes(UTF8_BOM + rep.read_bytes())
            buf_bom = io.StringIO()
            with redirect_stdout(buf_bom):
                ok_bom, _ = verify_report_integrity(rep, sha, logger=log)
            self.assertFalse(ok_bom)
            self.assertEqual(buf_bom.getvalue().strip(), SECURITY_ALERT_MESSAGE)

            # Tamper 3: duplicate key injection attack
            rep.write_bytes(
                b'{"top_secret":[],"vulnerable_objects":[],"vulnerable_objects":[{"id":1,"name":"A","issue":"Missing Encryption"}]}'
            )
            buf_dup = io.StringIO()
            with redirect_stdout(buf_dup):
                ok_dup, _ = verify_report_integrity(rep, sha, logger=log)
            self.assertFalse(ok_dup)
            self.assertEqual(buf_dup.getvalue().strip(), SECURITY_ALERT_MESSAGE)

    def test_stage4_transaction_rollback_on_com_error_and_validation_blocks(self) -> None:
        with self._temp_env() as (tmp, log):
            p1 = MockProperty(self.ENC_MAIN, "Encryption_Status", value="None", has_val=True)
            p2_fail = MockProperty(
                self.ENC_MAIN, "Encryption_Status", value="None", has_val=True, fail_on_set=True
            )
            objects = [
                MockModelObject(
                    1,
                    "Obj1",
                    self.WALL_TYPE,
                    {
                        self.SEC_MAIN: MockProperty(self.SEC_MAIN, "Security_Level", value="Top_Secret", has_val=True),
                        self.ENC_MAIN: p1,
                    },
                ),
                MockModelObject(
                    2,
                    "Obj2",
                    self.WALL_TYPE,
                    {
                        self.SEC_MAIN: MockProperty(self.SEC_MAIN, "Security_Level", value="Top_Secret", has_val=True),
                        self.ENC_MAIN: p2_fail,
                    },
                ),
            ]
            defs = [
                (self.SEC_MAIN, "Security_Level", PROPERTY_TYPE_STRING),
                (self.ENC_MAIN, "Encryption_Status", PROPERTY_TYPE_STRING),
            ]
            proj = MockProject(objects, defs, {self.SEC_MAIN: {self.WALL_TYPE}, self.ENC_MAIN: {self.WALL_TYPE}})
            client = RengaClient(app=MockApp(proj))

            rep = Path(tmp) / "report.json"
            sha = Path(tmp) / "report.sha256"
            run_security_audit(client, rep, sha, logger=log)

            # Obj2 throws mid-transaction -> IOperation.Rollback() MUST fire and Obj1 MUST stay 'None'!
            with self.assertRaises(RengaConnectionError):
                run_safe_remediation(client, rep, sha, create_backup=False, logger=log)

            assert proj.last_operation is not None
            self.assertTrue(proj.last_operation.started)
            self.assertFalse(proj.last_operation.applied)
            self.assertTrue(proj.last_operation.rolled_back)
            self.assertEqual(p1.GetStringValue(), "None")

            # Validation block: downgrading Obj1 Security_Level to Public before remediation must reject!
            p2_fail.fail_on_set = False
            objects[0]._props[self.SEC_MAIN].SetStringValue("Public")
            with self.assertRaises(RengaValidationError):
                run_safe_remediation(client, rep, sha, create_backup=False, logger=log)

    def test_bonus_backup_rollback_and_model_drift_validator(self) -> None:
        with self._temp_env() as (tmp, log):
            dummy_rnp = Path(tmp) / "model.rnp"
            dummy_rnp.write_bytes(b"ORIGINAL_RNP_BINARY_V1")

            bm = BackupManager(backup_dir=Path(tmp) / "backups", logger=log)
            b1 = bm.create_backup(dummy_rnp, label="initial")
            dummy_rnp.write_bytes(b"MODIFIED_RNP_BINARY_V2")
            self.assertNotEqual(dummy_rnp.read_bytes(), b"ORIGINAL_RNP_BINARY_V1")

            bm.rollback(target_model_path=dummy_rnp, version=b1["version"], client=None, reopen_in_renga=False)
            self.assertEqual(dummy_rnp.read_bytes(), b"ORIGINAL_RNP_BINARY_V1")

            # Test validator detecting an EXTRA Top_Secret object added manually to the model after audit
            objects = [
                MockModelObject(
                    1,
                    "Стена 1",
                    self.WALL_TYPE,
                    {
                        self.SEC_MAIN: MockProperty(self.SEC_MAIN, "Security_Level", value="Top_Secret", has_val=True),
                        self.ENC_MAIN: MockProperty(self.ENC_MAIN, "Encryption_Status", value="AES-256", has_val=True),
                    },
                )
            ]
            defs = [
                (self.SEC_MAIN, "Security_Level", PROPERTY_TYPE_STRING),
                (self.ENC_MAIN, "Encryption_Status", PROPERTY_TYPE_STRING),
            ]
            proj = MockProject(objects, defs, {self.SEC_MAIN: {self.WALL_TYPE}, self.ENC_MAIN: {self.WALL_TYPE}})
            client = RengaClient(app=MockApp(proj))
            rep = Path(tmp) / "rep.json"
            sha = Path(tmp) / "rep.sha256"
            run_security_audit(client, rep, sha, logger=log)

            #Initially valid
            v_ok = validate_report_and_model(client, rep, sha, logger=log)
            self.assertTrue(v_ok.is_valid)

            # Simulate user manually adding a new Top_Secret object in Renga without updating report
            objects.append(
                MockModelObject(
                    99,
                    "Секретная дверь",
                    self.WALL_TYPE,
                    {
                        self.SEC_MAIN: MockProperty(self.SEC_MAIN, "Security_Level", value="Top_Secret", has_val=True),
                        self.ENC_MAIN: MockProperty(self.ENC_MAIN, "Encryption_Status", value="None", has_val=True),
                    },
                )
            )
            v_drift = validate_report_and_model(client, rep, sha, logger=log)
            self.assertFalse(v_drift.is_valid)
            self.assertEqual(len(v_drift.extra_top_secret_in_model), 1)
            self.assertEqual(v_drift.extra_top_secret_in_model[0]["id"], 99)


class TestLiveRengaIntegration(unittest.TestCase):
    """End-to-end integration test against live Renga COM and security_audit_model.rnp."""

    WORKSPACE = Path(__file__).resolve().parent.parent
    MODEL_PATH = WORKSPACE / "security_audit_model.rnp"
    ORIG_BACKUP = WORKSPACE / "backups" / "security_audit_model.original.rnp"
    ANSWER_KEY = WORKSPACE / "answer_key.json"

    def test_live_end_to_end_audit_remediate_idempotency_and_validate(self) -> None:
        if not self.MODEL_PATH.is_file():
            self.skipTest("Файл security_audit_model.rnp отсутствует.")

        client = RengaClient()
        tmp_dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp_dir.cleanup)
        tmp = tmp_dir.name
        if True:
            log = setup_logger(Path(tmp) / "live_test.log", verbose=False)
            self.addCleanup(close_logger, log)
            bm = BackupManager(backup_dir=Path(tmp) / "backups", logger=log)
            src_rnp = self.ORIG_BACKUP if self.ORIG_BACKUP.is_file() else self.MODEL_PATH
            base_entry = bm.create_backup(src_rnp, label="test-baseline", client=client)

            # Ensure clean baseline state in live Renga
            bm.rollback(
                target_model_path=self.MODEL_PATH,
                version=base_entry["version"],
                client=client,
                reopen_in_renga=True,
            )

            rep = Path(tmp) / "report.json"
            sha = Path(tmp) / "report.sha256"

            try:
                # Stage 1-3 Audit
                audit_res = run_security_audit(client, rep, sha, logger=log)
                self.assertTrue(audit_res.project_open)
                ts_ids = [x["id"] for x in audit_res.report_data["top_secret"]]
                vuln_ids = [x["id"] for x in audit_res.report_data["vulnerable_objects"]]
                self.assertEqual(ts_ids, [100016, 100017, 100019, 100021])
                self.assertEqual(vuln_ids, [100016, 100017])

                # Validate against live model and answer_key.json
                v_before = validate_report_and_model(
                    client,
                    rep,
                    sha,
                    reference_path=self.ANSWER_KEY if self.ANSWER_KEY.is_file() else None,
                    logger=log,
                )
                self.assertTrue(v_before.is_valid, f"Findings: {v_before.findings}")

                # Stage 4 Remediation (Run 1)
                rem1 = run_safe_remediation(
                    client,
                    rep,
                    sha,
                    create_backup=True,
                    backup_dir=Path(tmp) / "backups",
                    save_after_apply=False,
                    logger=log,
                )
                self.assertEqual(rem1.updated_count, 2)
                self.assertEqual(rem1.skipped_idempotent_count, 0)

                # Stage 4 Remediation (Run 2 - Idempotency!)
                rem2 = run_safe_remediation(
                    client,
                    rep,
                    sha,
                    create_backup=False,
                    save_after_apply=False,
                    logger=log,
                )
                self.assertEqual(rem2.updated_count, 0)
                self.assertEqual(rem2.skipped_idempotent_count, 2)

                # Post-remediation audit -> 0 vulnerabilities
                rep_after = Path(tmp) / "report_after.json"
                sha_after = Path(tmp) / "report_after.sha256"
                audit_after = run_security_audit(client, rep_after, sha_after, logger=log)
                self.assertEqual(len(audit_after.report_data["top_secret"]), 4)
                self.assertEqual(len(audit_after.report_data["vulnerable_objects"]), 0)
            finally:
                # Restore clean open state in Renga without unsaved test mutations
                bm.rollback(
                    target_model_path=self.MODEL_PATH,
                    version=base_entry["version"],
                    client=client,
                    reopen_in_renga=True,
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
