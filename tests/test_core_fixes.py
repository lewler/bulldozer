import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests

from classes import utils
from classes.client_manager import QBittorrentClient
from classes.rss import Rss
from classes.scrapers.podnews import Podnews
from classes.torrent_creator import TorrentCreator

FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:itunes="http://www.itunes.com/dtds/podcast-1.0.dtd" xmlns:podcast="https://podcastindex.org/namespace/1.0">
  <channel>
    <title>Show</title>
    <itunes:image href="https://example.org/cover.jpg"/>
    <itunes:category text="Comedy"/>
    <item><title>Keep me</title><itunes:episode>2</itunes:episode><pubDate>Tue, 02 Jan 2024 10:00:00 +0000</pubDate></item>
    <item><title/><pubDate>Mon, 01 Jan 2024 10:00:00 +0000</pubDate></item>
    <item><title>Drop this one</title><podcast:season>1</podcast:season><pubDate>Mon, 01 Jan 2024 09:00:00 +0000</pubDate></item>
  </channel>
</rss>
"""


class RunCommandTest(unittest.TestCase):
    def test_arguments_are_passed_literally_and_never_through_a_shell(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            marker = Path(temp_dir) / "injected"
            hostile = f'Show $(touch "{marker}") `touch "{marker}"` "quoted" $100'

            with patch("classes.utils.spinner") as spinner:
                spinner.return_value.__enter__.return_value = Mock()
                output, return_code = utils.run_command([sys.executable, "-c", "import sys; print(sys.argv[1])", hostile])

            self.assertEqual(return_code, 0)
            self.assertEqual(output, hostile)
            self.assertFalse(marker.exists())

    def test_secret_arguments_are_kept_out_of_the_log(self):
        with patch("classes.utils.spinner") as spinner, patch("classes.utils.log") as log:
            spinner.return_value.__enter__.return_value = Mock()
            utils.run_command([sys.executable, "-c", "pass", "https://t/announce/PASSKEY"], secrets=["https://t/announce/PASSKEY"])

        logged = " ".join(str(call.args[0]) for call in log.call_args_list)
        self.assertNotIn("PASSKEY", logged)
        self.assertIn("<redacted>", logged)


class TorrentCreatorTest(unittest.TestCase):
    def test_failed_mktorrent_does_not_report_a_torrent(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir) / 'Cash $100 "Show"'
            folder.mkdir()
            creator = TorrentCreator(SimpleNamespace(folder_path=folder), "https://t/announce/PASSKEY", None, "SRC")

            with patch("classes.torrent_creator.run_command", return_value=("boom", 1)) as run_command, \
                patch("classes.torrent_creator.announce"):
                result = creator.create_torrent(18)

            self.assertIsNone(result)
            command = run_command.call_args.args[0]
            self.assertEqual(command[0], "mktorrent")
            self.assertEqual(command[-1], str(folder))
            self.assertEqual(run_command.call_args.kwargs["secrets"], ["https://t/announce/PASSKEY"])


    def test_failed_mktorrent_keeps_the_previous_torrent(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir) / "Show"
            folder.mkdir()
            creator = TorrentCreator(SimpleNamespace(folder_path=folder), "https://t/announce/PASSKEY", None, "SRC")
            creator.get_torrent_path().write_bytes(b"previous torrent")

            with patch("classes.torrent_creator.run_command", return_value=("boom", 1)), \
                patch("classes.torrent_creator.announce"):
                result = creator.create_torrent(18, replace_existing=True)

            self.assertIsNone(result)
            self.assertEqual(creator.get_torrent_path().read_bytes(), b"previous torrent")
            self.assertEqual([path.name for path in Path(temp_dir).iterdir() if path.name.endswith(".tmp")], [])


class RssRewriteTest(unittest.TestCase):
    def make_rss(self, temp_dir, **podcast_options):
        folder = Path(temp_dir) / "Show"
        (folder / "Metadata").mkdir(parents=True)
        (folder / "Metadata" / "Show.rss").write_text(FEED, encoding="utf-8")
        options = {"match_titles": None, "after_date": None, "before_date": None, "latest_episode_only": False}
        options.update(podcast_options)
        podcast = SimpleNamespace(name="Show", folder_path=folder, **options)
        return Rss(podcast, None, {}, False), folder / "Metadata" / "Show.rss"

    def assert_prefixes_kept(self, rss_path):
        text = rss_path.read_text(encoding="utf-8")
        self.assertIn("<itunes:image", text)
        self.assertIn("<itunes:category", text)
        self.assertNotIn("ns0:", text)
        ET.fromstring(text)
        return text

    def test_match_titles_keeps_namespace_prefixes_and_survives_an_empty_title(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            rss, rss_path = self.make_rss(temp_dir, match_titles="keep")

            rss.check_titles()

            text = self.assert_prefixes_kept(rss_path)
            self.assertIn("Keep me", text)
            self.assertNotIn("Drop this one", text)
            self.assertIn("<itunes:episode>2</itunes:episode>", text)

    def test_date_and_latest_filters_keep_namespace_prefixes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            rss, rss_path = self.make_rss(temp_dir, latest_episode_only=True)
            rss.filter_by_date()
            self.assertEqual(self.assert_prefixes_kept(rss_path).count("<item>"), 1)

        with tempfile.TemporaryDirectory() as temp_dir:
            rss, rss_path = self.make_rss(temp_dir, after_date="2024-01-02")
            rss.filter_by_date()
            self.assertEqual(self.assert_prefixes_kept(rss_path).count("<item>"), 1)


    def test_default_namespace_on_a_nested_element_does_not_take_over_the_feed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            rss, rss_path = self.make_rss(temp_dir, latest_episode_only=True)
            feed = rss_path.read_text(encoding="utf-8").replace(
                "<channel>", '<channel><link xmlns="http://www.w3.org/2005/Atom" rel="self" href="https://e.example/f"/>', 1
            )
            rss_path.write_text(feed, encoding="utf-8")

            rss.filter_by_date()

            text = rss_path.read_text(encoding="utf-8")
            self.assertIn("<itunes:image", text)
            root = ET.fromstring(text)
            self.assertEqual(root.tag, "rss")
            self.assertIsNotNone(root.find("./channel/{http://www.w3.org/2005/Atom}link"))
            self.assertEqual(len(root.findall("./channel/item")), 1)


class PodnewsTest(unittest.TestCase):
    def test_error_pages_are_not_cached_or_returned(self):
        for outcome in ({"return_value": Mock(status_code=503, text="busy", content=b"busy")},
                        {"side_effect": requests.Timeout("slow")}):
            with patch("classes.scrapers.podnews.requests.get", **outcome) as get, \
                patch("classes.scrapers.podnews.write_to_cache") as write_to_cache, \
                patch("classes.scrapers.podnews.spinner") as spinner:
                spinner.return_value.__enter__.return_value = Mock()
                result = Podnews("https://podnews.net/search?q=").scrape("https://podnews.net/search?q=x", "key")

            self.assertIsNone(result)
            write_to_cache.assert_not_called()
            self.assertEqual(get.call_args.kwargs["timeout"], utils.HTTP_TIMEOUT)


class QBittorrentSavePathTest(unittest.TestCase):
    def add(self, client_config, folder):
        config = {"url": "http://qb", "username": "u", "password": "p", **client_config}
        client = QBittorrentClient(SimpleNamespace(folder_path=folder), config)
        client._login = Mock()
        client.session.post = Mock(return_value=Mock(status_code=200, text="Ok."))
        with patch("classes.client_manager.compute_v1_torrent_infohash", return_value="abc"), \
            patch("classes.client_manager.announce") as announce:
            torrent = folder.parent / "Show.torrent"
            torrent.write_bytes(b"d4:infod4:name4:Showee")
            client.add_torrent(torrent)
        return client.session.post.call_args.kwargs["data"], announce

    def test_recheck_is_forced_when_the_save_path_is_not_where_the_folder_is(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir) / "staging" / "Show"
            folder.mkdir(parents=True)

            data, announce = self.add({"save_path": "/data/torrents", "skip_checking": True, "paused": True}, folder)

            self.assertEqual(data["savepath"], "/data/torrents")
            self.assertEqual(data["skip_checking"], "false")
            self.assertEqual((data["paused"], data["stopped"]), ("true", "true"))
            self.assertEqual(announce.call_count, 2)

    def test_skip_checking_is_honoured_when_the_paths_agree(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir) / "staging" / "Show"
            folder.mkdir(parents=True)

            data, announce = self.add({"save_path": str(folder.parent), "skip_checking": True}, folder)

            self.assertEqual(data["skip_checking"], "true")
            announce.assert_not_called()


if __name__ == "__main__":
    unittest.main()
