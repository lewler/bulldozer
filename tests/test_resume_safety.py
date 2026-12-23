import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from classes.process_resume import drop_stale_torrents, inspect_process_resume_status
from classes.split_run_state import (
    bind_runtime_split_state,
    get_split_state_path,
    initialize_split_state,
    load_split_state,
    mark_split_folder_completed,
    mark_split_folder_processed,
    split_state_matches_source,
    split_state_source_changed,
)
from tests.test_torrent_file import write_torrent


class ResumeSafetyTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.source = self.root / "library" / "Show"
        self.source.mkdir(parents=True)
        (self.source / "raw one.mp3").write_bytes(b"one")
        self.staging = self.root / "staging"
        self.folder = self.staging / "Show (2025)"
        self.folder.mkdir(parents=True)
        (self.folder / "2025-01-01 One.mp3").write_bytes(b"one")
        self.config = {"client": {"active": False}}
        self.state_path = get_split_state_path(self.staging, "Show")
        state = initialize_split_state(self.state_path, self.source, "yearly", [self.folder])
        bind_runtime_split_state(self.config, self.state_path, state)
        self.podcast = SimpleNamespace(folder_path=self.folder, metadata=SimpleNamespace(has_data=False))

    def inspect(self):
        return inspect_process_resume_status(
            self.podcast, self.config, announce_url="https://t/announce/key", base_dir=str(self.staging)
        )

    def test_organized_but_never_uploaded_folder_is_not_reported_as_uploaded(self):
        mark_split_folder_processed(self.config, self.folder)

        status = self.inspect()

        self.assertTrue(status.processed)
        self.assertFalse(status.upload_exists)

    def test_completed_upload_is_reported_as_uploaded(self):
        mark_split_folder_processed(self.config, self.folder)
        mark_split_folder_completed(self.config, self.folder, result=SimpleNamespace(details_url="https://t/torrents/1"))

        status = self.inspect()

        self.assertTrue(status.upload_exists)
        self.assertEqual(status.upload_details_url, "https://t/torrents/1")
        self.assertTrue(load_split_state(self.state_path)["completed_folders"]["Show (2025)"]["content_fingerprint"])

    def test_folder_whose_files_changed_is_processed_again(self):
        mark_split_folder_processed(self.config, self.folder)
        (self.folder / "raw two.mp3").write_bytes(b"two")

        status = self.inspect()

        self.assertFalse(status.processed)
        self.assertTrue(status.content_changed)

    def test_freshly_staged_tree_is_not_treated_as_processed_because_of_old_artifacts(self):
        folder = self.staging / "Other Show"
        folder.mkdir()
        (folder / "raw.mp3").write_bytes(b"raw")
        (self.staging / "Other Show.txt").write_text("report from the previous run")
        podcast = SimpleNamespace(folder_path=folder, metadata=SimpleNamespace(has_data=False))

        def inspect(fresh):
            config = {"client": {"active": False}, "_staging_runtime": {"active": True, "fresh": fresh}}
            return inspect_process_resume_status(podcast, config, announce_url=None, base_dir=str(self.staging))

        self.assertFalse(inspect(fresh=True).processed)
        self.assertTrue(inspect(fresh=False).processed)

    def test_torrents_that_no_longer_describe_the_folder_are_dropped(self):
        local = write_torrent(self.staging / "Show (2025).torrent", self.folder)
        tracker = write_torrent(self.staging / "Show (2025).tracker.torrent", self.folder)
        status = self.inspect()
        self.assertTrue(status.local_torrent_exists)
        self.assertEqual(status.tracker_torrent_path, tracker)

        self.assertEqual(drop_stale_torrents(status, self.folder), (False, False))

        (self.folder / "2025-02-01 Added Later.mp3").write_bytes(b"new")
        self.assertEqual(drop_stale_torrents(status, self.folder), (True, True))
        self.assertFalse(status.local_torrent_exists)
        self.assertIsNone(status.tracker_torrent_path)
        self.assertTrue(local.exists())

    def test_state_from_another_source_folder_is_not_inherited(self):
        mark_split_folder_completed(self.config, self.folder, result=SimpleNamespace(details_url="https://t/torrents/1"))
        other_source = self.root / "elsewhere" / "Show"
        other_source.mkdir(parents=True)

        self.assertFalse(split_state_matches_source(load_split_state(self.state_path), other_source))
        state = initialize_split_state(self.state_path, other_source, "yearly", [self.folder])

        self.assertEqual(state["completed_folders"], {})

    def test_added_episode_in_the_source_is_noticed(self):
        self.assertFalse(split_state_source_changed(load_split_state(self.state_path)))

        (self.source / "raw two.mp3").write_bytes(b"two")

        self.assertTrue(split_state_source_changed(load_split_state(self.state_path)))
        self.assertIsNone(split_state_source_changed({"source_path": str(self.source)}))


if __name__ == "__main__":
    unittest.main()


class NonSplitUploadMemoryTest(unittest.TestCase):
    def test_upload_of_an_ordinary_folder_is_remembered_next_to_it(self):
        from classes.split_run_state import get_split_folder_record, mark_split_folder_completed

        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir) / "Show"
            folder.mkdir()
            result = SimpleNamespace(
                details_url="https://tracker.example/torrents/1", download_url=None, tracker_torrent_path=None
            )

            mark_split_folder_completed({"_runtime": {}}, folder, result=result)

            record = get_split_folder_record({"_runtime": {}}, folder)
            self.assertTrue(record["completed_at"])
            self.assertEqual(record["details_url"], "https://tracker.example/torrents/1")
            self.assertIsNone(get_split_folder_record({"_runtime": {}}, Path(temp_dir) / "Other Show"))

            # Staged from another library under the same name: not the folder that was uploaded.
            other_library = {"_runtime": {}, "_staging_runtime": {
                "active": True, "source_path": str(Path(temp_dir) / "elsewhere" / "Show"), "staged_path": str(folder),
            }}
            self.assertIsNone(get_split_folder_record(other_library, folder))
            self.assertEqual([path.name for path in folder.iterdir()], [], "nothing is written into the torrent's folder")


class StaleTorrentClientTest(unittest.TestCase):
    def test_client_holding_the_outdated_torrent_does_not_count_as_holding_the_new_one(self):
        from classes.process_resume import ProcessResumeStatus

        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir) / "Show"
            folder.mkdir()
            (folder / "one.mp3").write_bytes(b"one")
            torrent = write_torrent(Path(temp_dir) / "Show.torrent", folder)
            (folder / "two.mp3").write_bytes(b"two")
            status = ProcessResumeStatus(
                label_text="Show", processed=True, report_path=Path(temp_dir) / "Show.txt", report_exists=False,
                local_torrent_path=torrent, local_torrent_exists=True, tracker_torrent_path=None,
                upload_exists=False, upload_details_url=None, client_present=True,
            )

            self.assertEqual(drop_stale_torrents(status, folder), (True, False))

            self.assertFalse(status.client_present)

    def test_client_record_is_not_trusted_when_no_torrent_exists_for_the_folder(self):
        from classes.split_run_state import mark_split_folder_client_injected

        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir) / "Show"
            folder.mkdir()
            (folder / "one.mp3").write_bytes(b"one")
            config = {"client": {"active": False}, "_runtime": {}}
            mark_split_folder_client_injected(config, folder)
            podcast = SimpleNamespace(folder_path=folder, metadata=SimpleNamespace(has_data=False))

            status = inspect_process_resume_status(podcast, config, announce_url="https://t/announce/key", base_dir=temp_dir)

            self.assertFalse(status.client_present)
