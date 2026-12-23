import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from classes.file_organizer import FileOrganizer, safe_rename
from classes.staging_manager import is_bulldozer_owned, mark_bulldozer_owned


class FileOrganizerStagingTest(unittest.TestCase):
    def test_update_file_metadata_skips_hardlink_staging_to_protect_source(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast_folder = Path(temp_dir) / "Podcast"
            podcast_folder.mkdir()
            (podcast_folder / "episode1.mp3").write_bytes(b"episode")

            organizer = FileOrganizer(
                SimpleNamespace(folder_path=podcast_folder),
                {
                    "file_metadata_replacements": [{"fields": ["title"], "pattern": "a", "replacement": "b"}],
                    "_staging_runtime": {
                        "active": True,
                        "mode": "hardlink",
                        "protect_source_content": True,
                    },
                },
            )

            with patch("classes.file_organizer.EasyID3") as easy_id3, patch("classes.file_organizer.MP4") as mp4:
                organizer.update_file_metadata()

            easy_id3.assert_not_called()
            mp4.assert_not_called()


class FileOrganizerSortableFilenameTest(unittest.TestCase):
    def make_podcast(self, temp_dir, rss_titles=None):
        podcast_folder = Path(temp_dir) / "The WAN Show"
        podcast_folder.mkdir()
        analyzer = SimpleNamespace(
            update_file_path=Mock(),
            file_dates={},
            original_files={},
        )
        return SimpleNamespace(
            folder_path=podcast_folder,
            name="The WAN Show",
            analyzer=analyzer,
            rss=SimpleNamespace(get_episodes=Mock(return_value=rss_titles or [])),
        )

    def test_apply_sortable_audio_filename_uses_plain_date_prefix_without_brackets(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast = self.make_podcast(temp_dir)
            organizer = FileOrganizer(podcast, {})
            file_path = podcast.folder_path / "JIBO IS DEAD!! - The WAN Show Nov 30 2018.mp3"
            file_path.write_text("episode")

            new_path = organizer.apply_sortable_audio_filename(file_path, "2018-11-30")

            self.assertEqual(new_path.name, "2018-11-30 JIBO IS DEAD!!.mp3")
            self.assertTrue(new_path.exists())
            self.assertFalse(file_path.exists())

    def test_apply_sortable_audio_filename_strips_episode_number_when_date_is_unique(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast = self.make_podcast(temp_dir)
            organizer = FileOrganizer(podcast, {})
            podcast.analyzer.file_dates = {"2019-06-08": [podcast.folder_path / "old.mp3"]}
            file_path = podcast.folder_path / "2019-06-08 Ep. 07 - Let's Talk About The Mac Stand... - WAN Show.mp3"
            file_path.write_text("episode")

            new_path = organizer.apply_sortable_audio_filename(file_path, "2019-06-08")

            self.assertEqual(new_path.name, "2019-06-08 Let's Talk About The Mac Stand... - WAN Show.mp3")
            self.assertTrue(new_path.exists())
            self.assertFalse(file_path.exists())

    def test_assign_episode_numbers_from_rss_uses_plain_date_prefix_without_brackets(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast = self.make_podcast(temp_dir, rss_titles=["Bent iPad Pros"])
            organizer = FileOrganizer(podcast, {"trailer_patterns": ["trailer"], "file_naming": "date_first"})
            file_path = podcast.folder_path / "Bent iPad Pros - The WAN Show Dec 21 2018.mp3"
            file_path.write_text("episode")

            organizer.assign_episode_numbers_from_rss({"2018-12-21": [file_path]})

            new_path = podcast.folder_path / "2018-12-21 Ep. 1 - Bent iPad Pros.mp3"
            self.assertTrue(new_path.exists())
            podcast.analyzer.update_file_path.assert_called_once_with(file_path, new_path)


class FileOrganizerSplitTest(unittest.TestCase):
    def make_podcast(self, temp_dir):
        podcast_folder = Path(temp_dir) / "Sample Podcast"
        podcast_folder.mkdir()
        old_file = podcast_folder / "2025 episode.mp3"
        current_file = podcast_folder / "2026 episode.mp3"
        old_file.write_text("old")
        current_file.write_text("current")

        analyzer = SimpleNamespace(
            earliest_year=2025,
            last_episode_date="2026-02-01",
            file_dates={
                "2025-08-01": [old_file],
                "2026-02-01": [current_file],
            },
            remove_file=Mock(),
        )
        podcast = SimpleNamespace(
            completed=False,
            name="Sample Podcast",
            folder_path=podcast_folder,
            analyzer=analyzer,
            analyze_files=None,
            metadata=SimpleNamespace(duplicate=Mock()),
            image=SimpleNamespace(duplicate=Mock()),
            rss=SimpleNamespace(duplicate=Mock()),
            split_folder_paths=None,
        )

        def analyze_files():
            rebased = {}
            for date, files in analyzer.file_dates.items():
                rebased[date] = [podcast.folder_path / file_path.name for file_path in files]
            analyzer.file_dates = rebased

        podcast.analyze_files = Mock(side_effect=analyze_files)
        return podcast, old_file, current_file

    def patch_current_year(self, year):
        return patch("classes.file_organizer.get_current_year", return_value=year)

    def test_check_split_does_not_prompt_when_not_interactive(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, old_file, current_file = self.make_podcast(temp_dir)
            organizer = FileOrganizer(podcast, {"split": False})

            with self.patch_current_year(2026), \
                patch("classes.file_organizer.is_interactive_terminal", return_value=False), \
                patch("classes.file_organizer.choose_option") as choose_option:
                organizer.check_split()

            choose_option.assert_not_called()
            self.assertTrue(old_file.exists())
            self.assertTrue(current_file.exists())
            self.assertFalse((podcast.folder_path.parent / "Sample Podcast --CURRENT--").exists())

    def test_check_split_leaves_folder_untouched_when_user_skips(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, old_file, current_file = self.make_podcast(temp_dir)
            organizer = FileOrganizer(podcast, {"split": False})

            with self.patch_current_year(2026), \
                patch("classes.file_organizer.is_interactive_terminal", return_value=True), \
                patch("classes.file_organizer.choose_option", return_value="skip") as choose_option:
                organizer.check_split()

            choose_option.assert_called_once()
            self.assertTrue(old_file.exists())
            self.assertTrue(current_file.exists())
            self.assertFalse((podcast.folder_path.parent / "Sample Podcast --CURRENT--").exists())

    def test_check_split_uses_interactive_selection_for_last_full_year(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, old_file, current_file = self.make_podcast(temp_dir)
            organizer = FileOrganizer(podcast, {"split": False})

            with self.patch_current_year(2026), \
                patch("classes.file_organizer.is_interactive_terminal", return_value=True), \
                patch("classes.file_organizer.choose_option", return_value="last_full_year") as choose_option:
                split_paths = organizer.check_split()

            current_folder = podcast.folder_path.parent / "Sample Podcast --CURRENT--"

            choose_option.assert_called_once()
            self.assertEqual(split_paths, [podcast.folder_path, current_folder])
            self.assertTrue(old_file.exists())
            self.assertFalse(current_file.exists())
            self.assertTrue((current_folder / "2026 episode.mp3").exists())
            podcast.analyzer.remove_file.assert_called_once_with(current_file)
            podcast.metadata.duplicate.assert_called_once_with(current_folder)
            podcast.image.duplicate.assert_called_once_with(current_folder)
            podcast.rss.duplicate.assert_called_once_with(current_folder)

    def test_check_split_skips_prompt_for_single_year_packs(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, old_file, current_file = self.make_podcast(temp_dir)
            podcast.analyzer.earliest_year = 2026
            organizer = FileOrganizer(podcast, {"split": False})

            with self.patch_current_year(2026), \
                patch("classes.file_organizer.is_interactive_terminal", return_value=True), \
                patch("classes.file_organizer.choose_option") as choose_option:
                organizer.check_split()

            choose_option.assert_not_called()
            self.assertTrue(old_file.exists())
            self.assertTrue(current_file.exists())

    def test_check_split_defaults_to_yearly_during_upload_automation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, _, _ = self.make_podcast(temp_dir)
            organizer = FileOrganizer(
                podcast,
                {
                    "split": False,
                    "upload": {"active": True},
                    "client": {"active": True},
                },
            )

            with self.patch_current_year(2026), \
                patch("classes.file_organizer.is_interactive_terminal", return_value=True), \
                patch("classes.file_organizer.choose_option", return_value="yearly") as choose_option:
                organizer.check_split()

            self.assertEqual(choose_option.call_args.kwargs["default"], "yearly")

    def test_check_split_yearly_replaces_existing_targets(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, old_file, current_file = self.make_podcast(temp_dir)
            organizer = FileOrganizer(podcast, {"split": False})
            stale_start_year = podcast.folder_path.parent / "Sample Podcast (2025)"
            stale_current_year = podcast.folder_path.parent / "Sample Podcast (2026)"
            stale_start_year.mkdir()
            stale_current_year.mkdir()
            (stale_start_year / "stale.txt").write_text("old")
            (stale_current_year / "stale.txt").write_text("old")

            with self.patch_current_year(2026), \
                patch("classes.file_organizer.is_interactive_terminal", return_value=True), \
                patch("classes.file_organizer.choose_option", return_value="yearly"), \
                patch("classes.file_organizer.ask_yes_no", return_value=True) as ask_yes_no:
                split_paths = organizer.check_split()

            self.assertEqual(split_paths, [stale_start_year, stale_current_year])
            self.assertTrue((stale_start_year / "2025 episode.mp3").exists())
            self.assertTrue((stale_current_year / "2026 episode.mp3").exists())
            self.assertFalse((stale_start_year / "stale.txt").exists())
            self.assertFalse((stale_current_year / "stale.txt").exists())
            self.assertEqual(ask_yes_no.call_count, 2)

    def test_check_split_yearly_auto_replaces_existing_targets_during_staging(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, _, _ = self.make_podcast(temp_dir)
            organizer = FileOrganizer(
                podcast,
                {
                    "split": False,
                    "staging": {"active": True, "overwrite": True},
                    "_staging_runtime": {"active": True},
                },
            )
            stale_start_year = podcast.folder_path.parent / "Sample Podcast (2025)"
            stale_current_year = podcast.folder_path.parent / "Sample Podcast (2026)"
            stale_start_year.mkdir()
            stale_current_year.mkdir()
            (stale_start_year / "stale.txt").write_text("old")
            (stale_current_year / "stale.txt").write_text("old")
            mark_bulldozer_owned(stale_start_year)
            mark_bulldozer_owned(stale_current_year)

            with self.patch_current_year(2026), \
                patch("classes.file_organizer.is_interactive_terminal", return_value=True), \
                patch("classes.file_organizer.choose_option", return_value="yearly"), \
                patch("classes.file_organizer.ask_yes_no") as ask_yes_no:
                split_paths = organizer.check_split()

            self.assertEqual(split_paths, [stale_start_year, stale_current_year])
            self.assertTrue((stale_start_year / "2025 episode.mp3").exists())
            self.assertTrue((stale_current_year / "2026 episode.mp3").exists())
            ask_yes_no.assert_not_called()

    def test_check_split_yearly_asks_before_replacing_folders_it_did_not_stage(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, _, _ = self.make_podcast(temp_dir)
            organizer = FileOrganizer(
                podcast,
                {
                    "split": "yearly",
                    "staging": {"active": True, "overwrite": True},
                    "_staging_runtime": {"active": True},
                },
            )
            foreign = podcast.folder_path.parent / "Sample Podcast (2026)"
            foreign.mkdir()
            (foreign / "seeding.mp3").write_text("someone's data")

            with self.patch_current_year(2026), \
                patch("classes.file_organizer.ask_yes_no", return_value=False) as ask_yes_no:
                split_paths = organizer.check_split()

            ask_yes_no.assert_called_once()
            self.assertTrue((foreign / "seeding.mp3").exists())
            # The declined year is not queued and its episode stays with the first year.
            self.assertEqual(split_paths, [podcast.folder_path])
            self.assertTrue((podcast.folder_path / "2026 episode.mp3").exists())

    def test_check_split_yearly_never_deletes_a_source_already_named_for_its_first_year(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, old_file, current_file = self.make_podcast(temp_dir)
            source = podcast.folder_path.parent / "Sample Podcast (2025)"
            podcast.folder_path.rename(source)
            podcast.folder_path = source
            podcast.analyzer.file_dates = {
                "2025-08-01": [source / old_file.name],
                "2026-02-01": [source / current_file.name],
            }
            organizer = FileOrganizer(podcast, {"split": "yearly"})

            with self.patch_current_year(2026), \
                patch("classes.file_organizer.ask_yes_no", return_value=True) as ask_yes_no:
                split_paths = organizer.check_split()

            ask_yes_no.assert_not_called()
            year_folder = source.parent / "Sample Podcast (2026)"
            self.assertEqual(split_paths, [source, year_folder])
            self.assertTrue((source / old_file.name).exists())
            self.assertTrue((year_folder / current_file.name).exists())

    def test_check_split_yearly_skips_years_without_episodes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, old_file, current_file = self.make_podcast(temp_dir)
            podcast.analyzer.earliest_year = 2023
            early_file = podcast.folder_path / "2023 episode.mp3"
            early_file.write_text("early")
            unknown_file = podcast.folder_path / "undated.mp3"
            unknown_file.write_text("undated")
            podcast.analyzer.file_dates = {
                "2023-03-01": [early_file],
                "2025-08-01": [old_file],
                "2026-02-01": [current_file],
                "Unknown": [unknown_file],
            }
            organizer = FileOrganizer(podcast, {"split": "yearly"})

            with self.patch_current_year(2026):
                split_paths = organizer.check_split()

            parent = podcast.folder_path.parent
            self.assertEqual(
                [path.name for path in split_paths],
                ["Sample Podcast (2023)", "Sample Podcast (2025)", "Sample Podcast (2026)"],
            )
            self.assertFalse((parent / "Sample Podcast (2024)").exists())
            self.assertTrue((parent / "Sample Podcast (2023)" / "undated.mp3").exists())

    def test_check_split_marks_year_folders_created_inside_a_staged_tree(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            podcast, _, _ = self.make_podcast(temp_dir)
            mark_bulldozer_owned(podcast.folder_path)
            organizer = FileOrganizer(podcast, {"split": "yearly", "_staging_runtime": {"active": True}})

            with self.patch_current_year(2026):
                split_paths = organizer.check_split()

            self.assertEqual(len(split_paths), 2)
            for path in split_paths:
                self.assertTrue(is_bulldozer_owned(path), path)
            self.assertFalse(is_bulldozer_owned(Path(temp_dir) / "Sample Podcast"))


class FileOrganizerRenameSafetyTest(unittest.TestCase):
    def make_organizer(self, temp_dir, name="Show", config=None, file_dates=None):
        folder = Path(temp_dir) / name
        folder.mkdir()
        analyzer = SimpleNamespace(update_file_path=Mock(), file_dates=file_dates or {}, original_files={})
        podcast = SimpleNamespace(
            folder_path=folder,
            name=name,
            analyzer=analyzer,
            rss=SimpleNamespace(get_episodes=Mock(return_value=[])),
        )
        return FileOrganizer(podcast, config or {}), folder

    def sortable_name(self, organizer, folder, filename, date):
        file_path = folder / filename
        file_path.write_text(filename)
        return organizer.apply_sortable_audio_filename(file_path, date).name

    def test_words_and_numbers_inside_a_title_are_kept(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir)
            cases = {
                "2026-01-01 The 100 Best Phase 2 Route 66.mp3": "2026-01-01 The 100 Best Phase 2 Route 66.mp3",
                "2026-01-02 Star Wars Episode 1 Review.mp3": "2026-01-02 Star Wars Episode 1 Review.mp3",
                "2026-01-03 The Heist Part 2.mp3": "2026-01-03 The Heist Part 2.mp3",
                "2026-01-04 Spider-Man Returns.mp3": "2026-01-04 Spider-Man Returns.mp3",
            }
            for filename, expected in cases.items():
                self.assertEqual(self.sortable_name(organizer, folder, filename, filename[:10]), expected)

    def test_brackets_and_hyphenated_names_survive(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir, name="X")
            cases = {
                "2026-01-01 Interview (Part 1).mp3": "2026-01-01 Interview (Part 1).mp3",
                "2026-01-02 (Bonus) Live Show.mp3": "2026-01-02 (Bonus) Live Show.mp3",
                "2026-01-03 X-Men Retrospective.mp3": "2026-01-03 X-Men Retrospective.mp3",
                "2026-01-04 Planet-X.mp3": "2026-01-04 Planet-X.mp3",
                "X - 2026-01-05 The Start.mp3": "2026-01-05 The Start.mp3",
                "X: 2026-01-06 The Middle.mp3": "2026-01-06 The Middle.mp3",
            }
            for filename, expected in cases.items():
                self.assertEqual(self.sortable_name(organizer, folder, filename, expected[:10]), expected)

    def test_name_that_is_only_a_date_becomes_just_the_date(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir)
            cases = {
                "2026-01-05.mp3": "2026-01-05.mp3",
                "2026-01-06 January 6, 2026.mp3": "2026-01-06.mp3",
                "[2026-01-07].mp3": "2026-01-07.mp3",
            }
            for filename, expected in cases.items():
                self.assertEqual(self.sortable_name(organizer, folder, filename, expected[:10]), expected)

    def test_title_starting_with_an_ellipsis_keeps_it(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir)
            self.assertEqual(
                self.sortable_name(organizer, folder, "2026-01-08 ...And Justice for All.mp3", "2026-01-08"),
                "2026-01-08 ...And Justice for All.mp3",
            )

    def test_podcast_name_is_only_removed_as_a_delimited_prefix_or_suffix(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir, name="Serial")
            self.assertEqual(
                self.sortable_name(organizer, folder, "2026-01-01 Serial Killers Among Us.mp3", "2026-01-01"),
                "2026-01-01 Serial Killers Among Us.mp3",
            )
            self.assertEqual(
                self.sortable_name(organizer, folder, "Serial - 2026-01-02 The Alibi.mp3", "2026-01-02"),
                "2026-01-02 The Alibi.mp3",
            )

    def test_same_day_episodes_that_normalize_alike_do_not_overwrite_each_other(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir)
            first = folder / "2026-01-02 Interview.mp3"
            second = folder / "Show - 2026-01-02 Interview.mp3"
            first.write_text("first")
            second.write_text("second")

            with patch("classes.file_organizer.announce"):
                result = organizer.apply_sortable_audio_filename(second, "2026-01-02")

            self.assertEqual(result, second)
            self.assertEqual(first.read_text(), "first")
            self.assertEqual(second.read_text(), "second")

    def test_leading_episode_number_is_kept_when_the_date_is_shared(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir)
            first = folder / "2026-01-02 Episode 5 - Interview Part 1.mp3"
            second = folder / "2026-01-02 Episode 6 - Interview Part 2.mp3"
            organizer.podcast.analyzer.file_dates = {"2026-01-02": [first, second]}

            self.assertEqual(self.sortable_name(organizer, folder, first.name, "2026-01-02"), "2026-01-02 Ep. 5 - Interview Part 1.mp3")
            self.assertEqual(self.sortable_name(organizer, folder, second.name, "2026-01-02"), "2026-01-02 Ep. 6 - Interview Part 2.mp3")

    def test_safe_rename_refuses_to_replace_another_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "a.mp3"
            target = Path(temp_dir) / "b.mp3"
            source.write_text("a")
            target.write_text("b")

            with patch("classes.file_organizer.announce"):
                self.assertEqual(safe_rename(source, target), source)

            self.assertEqual(target.read_text(), "b")
            self.assertEqual(safe_rename(source, Path(temp_dir) / "c.mp3"), Path(temp_dir) / "c.mp3")

    def test_pad_episode_numbers_ignores_numbers_that_follow_ordinary_words(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir)
            (folder / "2026-01-01 The 2024 Review.mp3").write_text("a")
            (folder / "2026-01-02 Ep 5 - Hello.mp3").write_text("b")
            (folder / "2026-01-03 Ep 12 - World.mp3").write_text("c")

            organizer.pad_episode_numbers()

            self.assertEqual(
                sorted(path.name for path in folder.iterdir()),
                ["2026-01-01 The 2024 Review.mp3", "2026-01-02 Ep 05 - Hello.mp3", "2026-01-03 Ep 12 - World.mp3"],
            )
            organizer.podcast.analyzer.update_file_path.assert_called_once_with(
                folder / "2026-01-02 Ep 5 - Hello.mp3", folder / "2026-01-02 Ep 05 - Hello.mp3"
            )

    def test_assign_episode_numbers_accepts_the_pre_0_7_5_format_placeholders(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(
                temp_dir,
                config={"conflicing_dates_replacement": "{prefix} - {date} Ep. {episode} - {suffix}"},
            )
            organizer.podcast.rss.get_episodes.return_value = ["Hello World"]
            file_path = folder / "2026-01-02 Hello World.mp3"
            file_path.write_text("episode")

            organizer.assign_episode_numbers_from_rss({"2026-01-02": [file_path]})

            self.assertTrue((folder / "Show - 2026-01-02 Ep. 1 - Hello World.mp3").exists())


class FileNamingStyleTest(unittest.TestCase):
    def make_organizer(self, temp_dir, config=None):
        folder = Path(temp_dir) / "Show"
        folder.mkdir()
        podcast = SimpleNamespace(
            folder_path=folder,
            name="Show",
            analyzer=SimpleNamespace(update_file_path=Mock(), file_dates={}, original_files={}),
            rss=SimpleNamespace(get_episodes=Mock(return_value=["Hello World", "Second Part"])),
        )
        return FileOrganizer(podcast, config or {}), folder

    def renamed(self, organizer, folder, filename, date):
        file_path = folder / filename
        file_path.write_text(filename)
        pattern = re.compile(r'^(.* - )(\d{4}-\d{2}-\d{2}) (.*?)( - )((Ep\.?|Episode|E)?\s*(\d+))(\.\w+)$')
        return organizer.rename_file(file_path, pattern, date).name

    def test_default_style_keeps_the_podcast_name_in_front(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir)
            name = "Show - 2026-01-02 Hello World.mp3"
            self.assertEqual(self.renamed(organizer, folder, name, "2026-01-02"), name)

    def test_date_first_style_is_opt_in(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir, {"file_naming": "date_first"})
            self.assertEqual(
                self.renamed(organizer, folder, "Show - 2026-01-02 Hello World.mp3", "2026-01-02"),
                "2026-01-02 Hello World.mp3",
            )

    def test_default_style_numbers_same_day_episodes_the_0_7_4_way(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            organizer, folder = self.make_organizer(temp_dir)
            files = [folder / "Show - 2026-01-02 Hello World.mp3", folder / "Show - 2026-01-02 Second Part.mp3"]
            for file_path in files:
                file_path.write_text("episode")

            organizer.assign_episode_numbers_from_rss({"2026-01-02": files})

            self.assertEqual(
                sorted(path.name for path in folder.iterdir()),
                ["Show - 2026-01-02 Ep. 1 - Second Part.mp3", "Show - 2026-01-02 Ep. 2 - Hello World.mp3"],
            )

    def test_settings_follow_the_style_unless_set_explicitly(self):
        from classes.utils import get_naming_setting

        self.assertTrue(get_naming_setting({}, "episode_template").startswith("{{podcast_title}} - "))
        self.assertTrue(get_naming_setting({"file_naming": "date_first"}, "episode_template").startswith("{{release_year}}"))
        self.assertTrue(
            get_naming_setting({"podcast_dl": {"episode_template": None}}, "episode_template").startswith("{{podcast_title}}")
        )
        self.assertEqual(get_naming_setting({"podcast_dl": {"episode_template": "{{title}}"}}, "episode_template"), "{{title}}")
        self.assertTrue(get_naming_setting({"file_naming": "nonsense"}, "episode_template").startswith("{{podcast_title}}"))


if __name__ == "__main__":
    unittest.main()
