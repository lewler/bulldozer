import errno
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from classes.staging_manager import StagingManager, is_bulldozer_owned


def make_source(root, name="Show"):
    source = root / "library" / name
    source.mkdir(parents=True)
    (source / "episode1.mp3").write_bytes(b"episode-1")
    (source / "Show.rss").write_text("<rss/>", encoding="utf-8")
    return source


class StagingSafetyTest(unittest.TestCase):
    def manager(self, staging_root, **overrides):
        staging = {"active": True, "path": str(staging_root), "mode": "hardlink", "overwrite": True}
        staging.update(overrides)
        return StagingManager({"staging": staging})

    def test_existing_folder_it_did_not_create_is_not_deleted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root)
            seed = root / "seed"
            (seed / "Show").mkdir(parents=True)
            (seed / "Show" / "seeding.mp3").write_bytes(b"other data")

            with patch("classes.staging_manager.is_interactive_terminal", return_value=False):
                with self.assertRaises(FileExistsError):
                    self.manager(seed).prepare(source)

            self.assertEqual((seed / "Show" / "seeding.mp3").read_bytes(), b"other data")

    def test_existing_folder_is_replaced_only_after_an_explicit_yes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root)
            seed = root / "seed"
            (seed / "Show").mkdir(parents=True)
            (seed / "Show" / "old.mp3").write_bytes(b"old")

            with patch("classes.staging_manager.is_interactive_terminal", return_value=True), \
                patch("classes.staging_manager.ask_yes_no", return_value=True) as ask_yes_no:
                staged = self.manager(seed).prepare(source)

            self.assertFalse(ask_yes_no.call_args.kwargs.get("default_yes", False))
            self.assertFalse((staged / "old.mp3").exists())
            self.assertTrue((staged / "episode1.mp3").exists())

    def test_restaging_its_own_tree_needs_no_prompt(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root)
            seed = root / "seed"

            staged = self.manager(seed).prepare(source)
            self.assertTrue(is_bulldozer_owned(staged))
            (staged / "leftover.txt").write_text("from the previous run")

            with patch("classes.staging_manager.ask_yes_no") as ask_yes_no:
                staged = self.manager(seed).prepare(source)

            ask_yes_no.assert_not_called()
            self.assertFalse((staged / "leftover.txt").exists())
            self.assertTrue((staged / "episode1.mp3").exists())

    def test_names_that_escape_the_staging_root_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root)
            other = root / "library" / "Other Show"
            other.mkdir()
            (other / "keep.mp3").write_bytes(b"keep")
            seed = root / "library" / "Show" / "staging"

            for name in ("..", ".", "../Other Show", "/etc", "a/b"):
                with self.assertRaises(ValueError, msg=name):
                    self.manager(root / "seed").prepare(source, display_name=name)

            self.assertTrue((other / "keep.mp3").exists())
            self.assertTrue((source / "episode1.mp3").exists())
            self.assertFalse(seed.exists())

    def test_source_inside_the_staging_root_is_used_in_place_and_never_deleted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root)  # <root>/library/Show

            with patch("classes.staging_manager.announce") as announce:
                staged = self.manager(root).prepare(source, display_name="library")

            self.assertEqual(staged, source.resolve())
            self.assertEqual(announce.call_args.args[1], "warning")
            self.assertTrue((source / "episode1.mp3").exists())

    def test_failed_hardlink_across_filesystems_keeps_the_previous_staged_tree(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root)
            seed = root / "seed"
            staged = self.manager(seed).prepare(source)
            (staged / "previous-run.txt").write_text("still here")

            with patch("classes.staging_manager.os.link", side_effect=OSError(errno.EXDEV, "Invalid cross-device link")):
                with self.assertRaises(OSError) as raised:
                    self.manager(seed).prepare(source)

            self.assertIn("staging.mode", str(raised.exception))
            self.assertTrue((staged / "previous-run.txt").exists())
            self.assertEqual([path.name for path in seed.iterdir() if "staging-tmp" in path.name], [])

    def test_marker_left_behind_by_a_renamed_staged_folder_does_not_cover_a_new_folder(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root)
            seed = root / "seed"
            staged = self.manager(seed).prepare(source)
            staged.rename(seed / "Show (Complete)")  # what the folder-rename prompt does
            (seed / "Show").mkdir()
            (seed / "Show" / "unrelated.mp3").write_bytes(b"someone else's download")

            self.assertFalse(is_bulldozer_owned(seed / "Show"))
            with patch("classes.staging_manager.is_interactive_terminal", return_value=False):
                with self.assertRaises(FileExistsError):
                    self.manager(seed).prepare(source)

            self.assertTrue((seed / "Show" / "unrelated.mp3").exists())

    def test_marker_does_not_cover_a_new_folder_that_got_the_same_inode(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root)
            seed = root / "seed"
            staged = self.manager(seed).prepare(source)
            marker = seed / ".Show.bulldozer-staged"
            if marker.read_text().split()[1] == "-":
                self.skipTest("this file system cannot store the ownership token")

            shutil.rmtree(staged)  # the user deletes the staged folder ...
            staged.mkdir()  # ... and something else creates one with the same name
            stat = staged.stat()
            recorded = marker.read_text().split("\n", 1)
            token = recorded[0].split()[1]
            # Worst case: the file system reused the inode number.
            marker.write_text(f"{stat.st_dev}:{stat.st_ino} {token}\n{recorded[1]}")

            self.assertFalse(is_bulldozer_owned(staged))

    def test_staging_root_inside_the_source_is_refused(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root)

            with self.assertRaises(ValueError):
                self.manager(source / "staging").prepare(source)
            self.assertFalse((source / "staging").exists(), "nothing is created inside the library folder")

    def test_long_folder_names_can_be_staged(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root, name="S" * 240)

            staged = self.manager(root / "seed").prepare(source)

            self.assertTrue((staged / "episode1.mp3").exists())

    def test_fresh_flag_is_set_only_when_a_tree_was_built(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = make_source(root)
            manager = self.manager(root / "seed")

            manager.prepare(source)
            self.assertTrue(manager.config["_staging_runtime"]["fresh"])

            manager.bind_existing(source, root / "seed")
            runtime = manager.config["_staging_runtime"]
            self.assertTrue(runtime["active"])
            self.assertFalse(runtime["fresh"])
            self.assertTrue(runtime["protect_source_content"])


if __name__ == "__main__":
    unittest.main()
