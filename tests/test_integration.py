"""
Runs the real `bulldozer` entry point on small podcast folders.

Only the outside world is replaced: mktorrent (a stand-in that writes a real
bencoded torrent), the dependency check, user input and the calendar year.
"""
import contextlib
import hashlib
import importlib.util
import io
import os
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest.mock import patch

import json
from types import SimpleNamespace

import yaml

from classes.torrent_file import torrent_matches_folder
from classes.uploaders.unit3d_web import UploadResult
from tests.test_torrent_file import bencode

REPO_ROOT = Path(__file__).resolve().parent.parent
ANNOUNCE_URL = "https://tracker.invalid/announce/SECRETPASSKEY"

# One silent MPEG-1 Layer III frame: 128 kbit/s, 44.1 kHz, 417 bytes.
MP3_FRAME = b"\xff\xfb\x90\x64" + b"\x00" * 413


def write_mp3(path, frames=40):
    path.write_bytes(MP3_FRAME * frames)


def load_bulldozer_module():
    loader = SourceFileLoader("bulldozer_integration_test_module", str(REPO_ROOT / "bulldozer"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def fake_mktorrent(calls):
    def run(command, **_kwargs):
        calls.append(command)
        output = Path(command[command.index("-o") + 1])
        folder = Path(command[-1])
        files = [
            {"length": path.stat().st_size, "path": list(path.relative_to(folder).parts)}
            for path in sorted(folder.rglob("*"))
            if path.is_file()
        ]
        info = {
            "name": folder.name,
            "piece length": 32768,
            "pieces": hashlib.sha1(b"x").digest(),
            "private": 1,
            "files": files,
        }
        output.write_bytes(bencode({"announce": ANNOUNCE_URL, "info": info}))
        return "", 0

    return run


class BulldozerRunTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(REPO_ROOT)  # config.default.yaml and templates/ are read from the working directory
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)
        self.library = self.root / "library"
        self.library.mkdir()
        self.mktorrent_calls = []
        self.prompts = []
        self.answers = {"create the torrent now": "y"}
        self.submits = []
        self.preflights = []

    def make_config(self, **overrides):
        config = yaml.safe_load((REPO_ROOT / "config.default.yaml").read_text())
        config.update(
            {
                "announce_url": ANNOUNCE_URL,
                "output_dir": str(self.root / "out"),
                "rename_folder": False,
                "include_mediainfo": False,
                "split": False,
                "file_naming": "date_first",
            }
        )
        config["itunes"] = {"active": False}
        config["database"] = {"active": False, "file": str(self.root / "podcasts.db")}
        config["staging"].update(overrides.pop("staging", {}))
        config.update(overrides)
        return config

    def make_show(self, name="Test Show", episodes=None):
        folder = self.library / name
        folder.mkdir()
        if episodes is None:
            episodes = [
                "2025-03-01 The 100 Best Phase 2 Route 66",
                "2025-06-01 Episode 5 - Interview Part 1",
                "2025-06-01 Episode 6 - Interview Part 2",
                "2026-02-01 New Year $100 Special",
            ]
        for index, episode in enumerate(episodes):
            write_mp3(folder / f"{name} - {episode}.mp3", frames=40 + index)
        return folder

    def upload_config(self, **overrides):
        return self.make_config(
            staging={"path": str(self.root / "stage")},
            upload={"active": False, "ask": True, "base_url": "https://tracker.invalid"},
            **overrides,
        )

    def fake_uploader(self):
        """Stands in for the tracker only: the real UploadManager decides when to submit."""
        test = self

        class FakeUploader:
            def __init__(self, podcast, config, upload_context, torrent_path):
                self.podcast = podcast
                self.upload_context = upload_context
                self.torrent_path = Path(torrent_path)

            def run_preflight(self, dry_run=False):
                test.preflights.append(dry_run)
                return SimpleNamespace()

            def submit(self, preparation):
                test.submits.append(
                    (self.torrent_path.name, torrent_matches_folder(self.torrent_path, self.podcast.folder_path))
                )
                return UploadResult(
                    success=True,
                    status_message="Uploaded",
                    details_url=f"https://tracker.invalid/torrents/{len(test.submits)}",
                )

            def cleanup(self):
                pass

        return FakeUploader

    def run_bulldozer(self, config, folder, **kwargs):
        module = load_bulldozer_module()
        module.config = config
        with patch("classes.upload_manager.Unit3DWebUploader", self.fake_uploader()), patch(
            "classes.upload_manager.UploadContextBuilder"
        ) as context_builder, patch("classes.upload_manager.UploadManager._print_preflight"):
            context_builder.return_value.build.return_value = SimpleNamespace(name=Path(folder).name)
            return self._run_main(module, folder, **kwargs)

    def _run_main(self, module, folder, **kwargs):

        def scripted_input(prompt=""):
            self.prompts.append(prompt)
            for needle, answer in self.answers.items():
                if needle.lower() in prompt.lower():
                    return answer
            return ""

        output = io.StringIO()
        with patch.object(module, "check_and_install_podcast_dl", return_value=True), patch.object(
            module, "check_and_install_mktorrent", return_value=True
        ), patch("classes.torrent_creator.run_command", side_effect=fake_mktorrent(self.mktorrent_calls)), patch(
            "builtins.input", side_effect=scripted_input
        ), patch(
            "classes.file_organizer.get_current_year", return_value=2026
        ), contextlib.redirect_stdout(
            output
        ):
            module.main(str(folder), False, **kwargs)
        return output.getvalue()

    @staticmethod
    def audio_names(folder):
        return sorted(path.name for path in Path(folder).rglob("*.mp3"))

    def test_untagged_files_are_organized_and_get_a_matching_torrent(self):
        folder = self.make_show()

        self.run_bulldozer(self.make_config(), folder)

        self.assertEqual(
            self.audio_names(folder),
            [
                "2025-03-01 The 100 Best Phase 2 Route 66.mp3",
                "2025-06-01 Ep. 5 - Interview Part 1.mp3",
                "2025-06-01 Ep. 6 - Interview Part 2.mp3",
                "2026-02-01 New Year $100 Special.mp3",
            ],
        )
        torrent = self.library / "Test Show.torrent"
        self.assertTrue(torrent_matches_folder(torrent, folder))
        self.assertEqual(len(self.mktorrent_calls), 1)

    def test_default_naming_keeps_the_podcast_name_in_front(self):
        folder = self.make_show()
        config = self.make_config(split="yearly")
        del config["file_naming"]  # what a config written for 0.7.4 looks like

        self.run_bulldozer(config, folder)

        self.assertEqual(
            self.audio_names(self.library),
            [
                "Test Show - 2025-03-01 The 100 Best Phase 2 Route 66.mp3",
                "Test Show - 2025-06-01 Episode 5 - Interview Part 1.mp3",
                "Test Show - 2025-06-01 Episode 6 - Interview Part 2.mp3",
                "Test Show - 2026-02-01 New Year $100 Special.mp3",
            ],
        )
        self.assertTrue(
            torrent_matches_folder(self.library / "Test Show (2025).torrent", self.library / "Test Show (2025)")
        )

    def test_rerun_reuses_the_torrent_until_the_files_change(self):
        folder = self.make_show()
        config = self.make_config()
        self.run_bulldozer(config, folder)

        self.run_bulldozer(self.make_config(), folder)
        self.assertEqual(len(self.mktorrent_calls), 1)

        write_mp3(folder / "2026-03-01 Brand New.mp3", frames=77)
        output = self.run_bulldozer(self.make_config(), folder)

        self.assertIn("no longer matches", output)
        self.assertEqual(len(self.mktorrent_calls), 2)
        self.assertTrue(torrent_matches_folder(self.library / "Test Show.torrent", folder))

    def test_declining_to_recreate_an_outdated_torrent_leaves_no_torrent_to_use(self):
        folder = self.make_show()
        self.run_bulldozer(self.make_config(), folder)
        write_mp3(folder / "2026-03-01 Brand New.mp3", frames=77)
        module = load_bulldozer_module()
        module.config = self.make_config()
        module.config["_runtime"] = {}
        podcast = type("P", (), {"name": "Test Show", "folder_path": folder})()

        with patch("builtins.input", return_value="n"), contextlib.redirect_stdout(io.StringIO()):
            result = module.create_torrent(podcast, ANNOUNCE_URL, None, None, replace_existing=True)

        self.assertIsNone(result)

    def test_torrent_that_does_not_match_the_folder_is_never_handed_on(self):
        folder = self.make_show()
        self.run_bulldozer(self.make_config(), folder)
        write_mp3(folder / "2026-03-01 Brand New.mp3", frames=77)
        module = load_bulldozer_module()
        module.config = self.make_config()
        module.config["_runtime"] = {}
        podcast = type("P", (), {"name": "Test Show", "folder_path": folder})()

        with patch("builtins.input", return_value="n"), contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(module.create_torrent(podcast, ANNOUNCE_URL, None, None))

        with patch("builtins.input", return_value="y"), contextlib.redirect_stdout(io.StringIO()), patch(
            "classes.torrent_creator.run_command", side_effect=fake_mktorrent(self.mktorrent_calls)
        ):
            torrent = module.create_torrent(podcast, ANNOUNCE_URL, None, None)

        self.assertTrue(torrent_matches_folder(torrent, folder))

    def test_yearly_split_creates_one_folder_and_torrent_per_year(self):
        folder = self.make_show()

        self.run_bulldozer(self.make_config(split="yearly"), folder)

        self.assertEqual(
            self.audio_names(self.library / "Test Show (2025)"),
            [
                "2025-03-01 The 100 Best Phase 2 Route 66.mp3",
                "2025-06-01 Ep. 5 - Interview Part 1.mp3",
                "2025-06-01 Ep. 6 - Interview Part 2.mp3",
            ],
        )
        self.assertEqual(self.audio_names(self.library / "Test Show (2026)"), ["2026-02-01 New Year $100 Special.mp3"])
        for year in (2025, 2026):
            self.assertTrue(
                torrent_matches_folder(
                    self.library / f"Test Show ({year}).torrent", self.library / f"Test Show ({year})"
                )
            )

    def test_last_full_year_split_never_deletes_episodes_of_a_current_folder(self):
        folder = self.make_show(name="Test Show --CURRENT--")
        before = len(self.audio_names(folder))
        self.answers.update({"proceed with split": "y", "overwrite": "y", "replace it": "y"})

        self.run_bulldozer(self.make_config(split="last_full_year"), folder, name="Test Show")

        remaining = [path for path in self.library.rglob("*.mp3")]
        self.assertEqual(len(remaining), before)

    def test_last_full_year_split_moves_this_years_episodes_aside(self):
        folder = self.make_show()
        self.answers["split"] = "y"

        self.run_bulldozer(self.make_config(split="last_full_year"), folder)

        self.assertEqual(
            self.audio_names(self.library / "Test Show --CURRENT--"), ["2026-02-01 New Year $100 Special.mp3"]
        )
        self.assertEqual(len(list(self.library.rglob("*.mp3"))), 4)

    def test_staged_yearly_run_resumes_and_restages_when_the_source_changes(self):
        folder = self.make_show()
        stage = self.root / "stage"

        def config():
            return self.make_config(split="yearly", staging={"active": True, "path": str(stage), "mode": "hardlink"})

        self.run_bulldozer(config(), folder)
        self.assertEqual(len(self.audio_names(folder)), 4, "the source folder must stay untouched")
        self.assertTrue(all(name.startswith("Test Show - ") for name in self.audio_names(folder)))
        self.assertTrue(torrent_matches_folder(stage / "Test Show (2025).torrent", stage / "Test Show (2025)"))
        self.assertTrue(torrent_matches_folder(stage / "Test Show (2026).torrent", stage / "Test Show (2026)"))
        self.assertEqual(len(self.mktorrent_calls), 2)

        state = json.loads((stage / ".Test Show.bulldozer-split-state.json").read_text())
        self.assertEqual(sorted(state["completed_folders"]), ["Test Show (2025)", "Test Show (2026)"])
        self.assertTrue(all(record["processed_at"] for record in state["completed_folders"].values()))

        resumed_config = config()
        output = self.run_bulldozer(resumed_config, folder)
        self.assertTrue(resumed_config["_staging_runtime"]["active"], "a resumed run still protects the source library")
        self.assertTrue(resumed_config["_staging_runtime"]["protect_source_content"])
        self.assertEqual(len(self.mktorrent_calls), 2, "an unchanged rerun reuses both torrents")
        self.assertIn("Year 2025 has already been processed", output)
        self.assertNotIn("Organizing episode files", output)

        write_mp3(folder / "Test Show - 2026-03-01 Brand New.mp3", frames=77)
        self.run_bulldozer(config(), folder)

        self.assertEqual(
            self.audio_names(stage / "Test Show (2026)"),
            ["2026-02-01 New Year $100 Special.mp3", "2026-03-01 Brand New.mp3"],
        )
        self.assertTrue(torrent_matches_folder(stage / "Test Show (2026).torrent", stage / "Test Show (2026)"))
        self.assertTrue(torrent_matches_folder(stage / "Test Show (2025).torrent", stage / "Test Show (2025)"))

    def test_staging_leaves_unrelated_folders_in_the_staging_root_alone(self):
        folder = self.make_show()
        stage = self.root / "stage"
        (stage / "Other Show").mkdir(parents=True)
        (stage / "Other Show" / "keep.mp3").write_bytes(b"keep")
        config = self.make_config(staging={"active": True, "path": str(stage), "mode": "hardlink"})

        self.run_bulldozer(config, folder)

        self.assertTrue((stage / "Other Show" / "keep.mp3").exists())
        self.assertTrue(torrent_matches_folder(stage / "Test Show.torrent", stage / "Test Show"))

    def test_upload_dry_run_never_submits(self):
        folder = self.make_show()

        self.run_bulldozer(self.upload_config(), folder, upload_dry_run=True)

        self.assertEqual(self.preflights, [True])
        self.assertEqual(self.submits, [])
        self.assertEqual(list((self.root / "stage").glob(".*bulldozer-state.json")), [])

    def test_upload_is_not_repeated_on_rerun_even_when_the_folder_was_renamed(self):
        folder = self.make_show()
        self.answers["rename the folder"] = "y"

        self.run_bulldozer(self.upload_config(rename_folder=True), folder, upload=True)
        self.assertEqual(len(self.submits), 1)
        self.assertTrue(self.submits[0][1], "the uploaded torrent describes the uploaded folder")
        self.assertNotEqual(self.submits[0][0], "Test Show.torrent", "the folder was renamed before the upload")

        for answer in ("n", "y"):  # keep or replace the folder left by the first run
            self.answers["would you like to delete it"] = answer
            output = self.run_bulldozer(self.upload_config(rename_folder=True), folder, upload=True)
            self.assertIn("already been uploaded", output)
            self.assertEqual(len(self.submits), 1)
        # One torrent per folder name; the renamed folder's torrent was found again and reused.
        self.assertEqual(len(self.mktorrent_calls), 2)

    def test_changed_files_are_never_uploaded_with_the_old_torrent(self):
        folder = self.make_show()
        self.answers["rename the folder"] = "y"
        self.run_bulldozer(self.upload_config(rename_folder=True), folder, upload=True)

        write_mp3(folder / "Test Show - 2026-03-01 Brand New.mp3", frames=77)
        self.answers.update(
            {"would you like to delete it": "y", "create the torrent now": "n", "handle completed steps": "redo_all"}
        )
        output = self.run_bulldozer(self.upload_config(rename_folder=True), folder, upload=True)

        self.assertTrue(all(matches for _name, matches in self.submits), self.submits)
        self.assertEqual(len(self.submits), 1, "without a new torrent there is nothing to upload")
        self.assertIn("differ from what was uploaded earlier", output)

    def test_last_full_year_upload_covers_both_folders_once(self):
        folder = self.make_show()
        self.answers["split"] = "y"

        self.run_bulldozer(self.upload_config(split="last_full_year"), folder, upload=True)
        first_run = sorted(name for name, _matches in self.submits)

        self.run_bulldozer(self.upload_config(split="last_full_year"), folder, upload=True)

        self.assertEqual(first_run, ["Test Show --CURRENT--.torrent", "Test Show.torrent"])
        self.assertEqual(len(self.submits), 2, "nothing is uploaded a second time")
        self.assertTrue(all(matches for _name, matches in self.submits))

    def test_last_full_year_upload_is_not_repeated_after_the_folders_were_renamed(self):
        folder = self.make_show()
        self.answers.update({"split": "y", "rename the folder": "y"})
        config = lambda: self.upload_config(split="last_full_year", rename_folder=True)

        self.run_bulldozer(config(), folder, upload=True)
        self.assertEqual(len(self.submits), 2)

        for answer in ("n", "y"):  # keep or replace the renamed folders left by the first run
            self.answers.update({"would you like to delete it": answer, "replace it": answer})
            self.run_bulldozer(config(), folder, upload=True)
            self.assertEqual(len(self.submits), 2, self.submits)

    def test_yearly_upload_run_resumes_without_uploading_again(self):
        folder = self.make_show()

        self.run_bulldozer(self.upload_config(split="yearly"), folder, upload=True)
        self.assertEqual(
            sorted(self.submits), [("Test Show (2025).torrent", True), ("Test Show (2026).torrent", True)]
        )

        output = self.run_bulldozer(self.upload_config(split="yearly"), folder, upload=True)
        self.assertEqual(len(self.submits), 2)
        self.assertIn("Resuming yearly split run", output)
        self.assertIn("Year 2025 has already been uploaded", output)

    def test_folder_without_audio_is_reported_and_left_alone(self):
        folder = self.library / "Empty Show"
        folder.mkdir()
        (folder / "notes.txt").write_text("nothing to see")

        output = self.run_bulldozer(self.make_config(), folder)

        self.assertIn("No usable audio files", output)
        self.assertTrue((folder / "notes.txt").exists())
        self.assertEqual(self.mktorrent_calls, [])


if __name__ == "__main__":
    unittest.main()
