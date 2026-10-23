"""Collector contract tests using owned bytes and deterministic in-memory transport."""
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from haku_android.collect import collect
from fixtures import controlled_dex

PACKAGE = "com.jacklee.haku.fixture"
UID = 10234


def object_item(data, *, origin="in_memory", returned=True):
    digest = hashlib.sha256(data).hexdigest()
    return {"path": f"objects/{digest}.dex", "sha256": digest, "bytes": len(data),
            "origin": origin, "loaderConstructorReturned": returned}


def manifest(files=(), errors=(), *, pid=1234):
    return {"schema": "haku.capture.v1", "package": PACKAGE, "uid": UID,
            "moduleLoaded": True, "pid": pid, "process": PACKAGE,
            "moduleVersion": "test", "buildId": "controlled-fixture",
            "files": deepcopy(list(files)), "errors": deepcopy(list(errors))}


class FakeDevice:
    """Implements only the collector's package/reader/pull transport contract."""
    def __init__(self, sessions, objects=None):
        self.sessions = deepcopy(sessions)
        self.objects = dict(objects or {})
        self.reads = []
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr("classes.dex", controlled_dex())
            archive.writestr("fixture-note.txt", "Owned test ZIP; installation is outside this test.")
        self.apk_bytes = output.getvalue()

    def package(self, package, user):
        if package != PACKAGE or user != 0:
            raise AssertionError("unexpected selected package/user")
        return {"package": package, "uid": UID, "userId": user,
                "dataDir": f"/data/user/0/{package}",
                "apkPaths": ["/data/app/controlled/base.apk"]}

    def reader_path(self):
        return "/data/app/haku/lib/arm64/libhaku_reader.so"

    def root_reader(self, reader, action, *args):
        if action == "info":
            return json.dumps({"schema": "haku.reader.v1"}).encode()
        if action == "list":
            entries = []
            for run, value in self.sessions.items():
                raw = json.dumps(value).encode()
                entries.append({"run": run, "path": "manifest.json", "bytes": len(raw)})
            return json.dumps(entries).encode()
        if action != "read":
            raise AssertionError("unexpected reader action")
        package, directory, uid, run, path = args
        if package != PACKAGE or uid != UID or directory != f"/data/user/0/{PACKAGE}":
            raise AssertionError("unexpected reader identity")
        self.reads.append((run, path))
        if path == "manifest.json":
            return json.dumps(self.sessions[run]).encode()
        return self.objects[(run, path)]

    def run(self, arguments, timeout=30):
        if arguments[:2] != ["pull", "/data/app/controlled/base.apk"]:
            raise AssertionError("unexpected transport call")
        Path(arguments[2]).write_bytes(self.apk_bytes)
        return b"owned fixture copied"


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="haku-collector-test-")
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name) / "new-export"
        self.data = controlled_dex()

    def device(self, data=None, *, errors=(), returned=True, origin="in_memory"):
        data = self.data if data is None else data
        item = object_item(data, returned=returned, origin=origin)
        return FakeDevice({"2000-1234": manifest([item], errors)},
                          {("2000-1234", item["path"]): data})

    def export(self, device, **options):
        return collect(device, PACKAGE, self.output, **options)

    def assert_failure_report(self):
        saved = json.loads((self.output / "report.json").read_text())
        self.assertEqual(saved["status"], "FAILED")
        self.assertEqual(saved["runtimeExport"]["status"], "FAILED")
        self.assertFalse((self.output / "export.zip").exists())
        self.assertFalse((self.output / "export.zip.partial").exists())

    def test_valid_original_export_and_archive_integrity(self):
        device = self.device()
        report = self.export(device)
        self.assertEqual(report["packageExport"]["status"], "VALIDATED")
        self.assertEqual(report["runtimeExport"]["status"], "VALIDATED")
        self.assertEqual(report["runtimeExport"]["validated"], 1)
        self.assertFalse(report["completeApplication"])
        session = report["sessions"][0]
        self.assertEqual(session["status"], "VALIDATED")
        self.assertEqual(session["files"][0]["classAcceptance"], "not_observed")
        with zipfile.ZipFile(self.output / "export.zip") as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(archive.read("package/base.apk"), device.apk_bytes)
            path = "capture-v1/2000-1234/" + object_item(self.data)["path"]
            self.assertEqual(archive.read(path), self.data)
        self.assertFalse((self.output / "export.zip.partial").exists())

    def test_empty_inventory_is_no_capture(self):
        report = self.export(FakeDevice({}))
        self.assertEqual(report["runtimeExport"]["status"], "NO_CAPTURE")
        self.assertEqual(report["runtimeExport"]["validated"], 0)
        self.assertEqual(report["sessions"], [])

    def test_empty_receipt_without_failures_is_no_capture(self):
        report = self.export(FakeDevice({"2000-1234": manifest()}))
        self.assertEqual(report["sessions"][0]["status"], "NO_CAPTURE")
        self.assertEqual(report["runtimeExport"]["status"], "NO_CAPTURE")

    def test_empty_dex_object_is_failed_not_no_capture(self):
        report = self.export(self.device(b""))
        self.assertEqual(report["sessions"][0]["status"], "FAILED")
        self.assertEqual(report["runtimeExport"]["status"], "FAILED")
        self.assertEqual(report["runtimeExport"]["rejected"], 1)

    def test_corrupt_original_is_preserved_and_failed(self):
        corrupted = self.data[:-1] + bytes([self.data[-1] ^ 1])
        report = self.export(self.device(corrupted))
        self.assertEqual(report["sessions"][0]["status"], "FAILED")
        self.assertEqual(report["runtimeExport"]["status"], "FAILED")
        validation = report["sessions"][0]["files"][0]["validation"]
        self.assertFalse(validation["valid"])
        self.assertEqual(validation["detail"], "sha1_mismatch")
        self.assertEqual((self.output / "capture-v1/2000-1234" /
                          object_item(corrupted)["path"]).read_bytes(), corrupted)

    def test_error_only_receipt_is_failed(self):
        report = self.export(FakeDevice({"2000-1234": manifest(errors=[{"stage": "memory_load_failed"}])}))
        self.assertEqual(report["sessions"][0]["status"], "FAILED")
        self.assertEqual(report["runtimeExport"]["status"], "FAILED")
        self.assertEqual(report["runtimeExport"]["captureErrors"], 1)

    def test_constructor_rejection_is_failed_even_with_valid_bytes(self):
        report = self.export(self.device(returned=False))
        self.assertEqual(report["runtimeExport"]["status"], "FAILED")
        self.assertEqual(report["runtimeExport"]["validated"], 0)
        self.assertEqual(report["runtimeExport"]["rejected"], 1)

    def test_valid_bytes_plus_capture_error_is_partial(self):
        report = self.export(self.device(errors=[{"stage": "queue_full"}]))
        self.assertEqual(report["sessions"][0]["status"], "PARTIAL")
        self.assertEqual(report["runtimeExport"]["status"], "PARTIAL")

    def test_apk_origin_alone_is_no_runtime_capture(self):
        report = self.export(self.device(origin="apk_base"))
        self.assertEqual(report["runtimeExport"]["status"], "NO_CAPTURE")
        self.assertEqual(report["runtimeExport"]["validated"], 0)

    def test_content_hash_mismatch_aborts_without_success_archive(self):
        device = self.device()
        key = ("2000-1234", object_item(self.data)["path"])
        device.objects[key] = self.data[:-1] + bytes([self.data[-1] ^ 1])
        with self.assertRaisesRegex(ValueError, "length or SHA256 mismatch"):
            self.export(device)
        self.assert_failure_report()

    def test_manifest_hash_disagrees_with_safe_filename(self):
        device = self.device()
        device.sessions["2000-1234"]["files"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "unsafe or inconsistent"):
            self.export(device)
        self.assert_failure_report()

    def test_unsafe_object_paths_never_reach_reader(self):
        for path in ("../outside.dex", "/absolute.dex", "objects/../outside.dex", "objects/" + "0" * 64 + ".dex/extra"):
            with self.subTest(path=path), tempfile.TemporaryDirectory() as temporary:
                device = self.device()
                device.sessions["2000-1234"]["files"][0]["path"] = path
                with self.assertRaisesRegex(ValueError, "unsafe or inconsistent"):
                    collect(device, PACKAGE, Path(temporary) / "export")
                self.assertEqual(device.reads, [("2000-1234", "manifest.json")])

    def test_unsafe_session_identifier_is_rejected_before_output(self):
        device = FakeDevice({"../escape": manifest()})
        with self.assertRaisesRegex(ValueError, "unsafe session"):
            self.export(device)
        self.assertFalse(self.output.exists())
        self.assertEqual(device.reads, [])

    def test_latest_empty_session_is_not_masked_by_old_success(self):
        item = object_item(self.data)
        device = FakeDevice({"1000-1": manifest([item], pid=1), "2000-2": manifest(pid=2)},
                            {("1000-1", item["path"]): self.data})
        report = self.export(device)
        self.assertEqual([entry["run"] for entry in report["sessions"]], ["2000-2"])
        self.assertEqual(report["runtimeExport"]["status"], "NO_CAPTURE")
        self.assertEqual(report["runtimeExport"]["validated"], 0)
        self.assertEqual(device.reads, [("2000-2", "manifest.json")])

    def test_latest_failure_is_not_masked_by_old_success(self):
        item = object_item(self.data)
        device = FakeDevice({"1000-1": manifest([item], pid=1),
                             "2000-2": manifest(errors=[{"stage": "snapshot_limit"}], pid=2)},
                            {("1000-1", item["path"]): self.data})
        report = self.export(device)
        self.assertEqual(report["runtimeExport"]["status"], "FAILED")
        self.assertEqual(report["runtimeExport"]["validated"], 0)
        self.assertEqual([entry["pid"] for entry in report["sessions"]], [2])

    def test_duplicate_object_contradictory_size_is_rechecked(self):
        device = self.device()
        first = device.sessions["2000-1234"]["files"][0]
        second = {**first, "origin": "dex_path", "bytes": first["bytes"] - 1}
        device.sessions["2000-1234"]["files"].append(second)
        with self.assertRaisesRegex(ValueError, "length or SHA256 mismatch"):
            self.export(device)
        self.assertEqual(device.reads.count(("2000-1234", first["path"])), 1)
        self.assert_failure_report()

    def test_duplicate_matching_object_is_read_once_and_keeps_observations(self):
        device = self.device()
        first = device.sessions["2000-1234"]["files"][0]
        device.sessions["2000-1234"]["files"].append({**first, "origin": "dex_path"})
        report = self.export(device)
        self.assertEqual(report["runtimeExport"]["status"], "VALIDATED")
        self.assertEqual(report["runtimeExport"]["validated"], 2)
        self.assertEqual(device.reads.count(("2000-1234", first["path"])), 1)
        self.assertEqual(len(report["sessions"][0]["files"]), 2)


if __name__ == "__main__":
    unittest.main()
