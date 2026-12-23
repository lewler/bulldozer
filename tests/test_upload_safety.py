import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import requests

from classes.podcast_metadata import PodcastMetadata
from classes.upload_context import UploadContextBuilder
from classes.upload_manager import UploadManager
from classes.uploaders.unit3d_web import (
    Unit3DWebUploader,
    UploadPreparation,
    UploadResult,
    extract_success_links,
    extract_upload_form_action,
)

TORRENT_BYTES = b"d4:infod4:name4:Showee"
OTHER_TORRENT_PAGE = '<html><body><a href="/torrents/download/999">Somebody else\'s torrent</a></body></html>'
ERROR_PAGE = (
    '<html><body><div id="ERROR_COPY" style="display: none">The torrent has already been uploaded.<br /></div>'
    '<a href="/torrents/download/999">Latest torrent</a></body></html>'
)
UNRECOGNISED_ERROR_PAGE = (
    '<html><body><p>Something went wrong.</p><a href="/torrents/download/999">Latest torrent</a>'
    '<form action="/torrents"><input type="file" name="torrent"></form></body></html>'
)


class UploadSubmitTest(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)
        self.torrent_path = self.root / "Show.torrent"
        self.torrent_path.write_bytes(TORRENT_BYTES)
        podcast = SimpleNamespace(name="Show", folder_path=self.root / "Show")
        config = {"upload": {"base_url": "https://tracker.example", "ask": False}}
        self.uploader = Unit3DWebUploader(podcast, config, SimpleNamespace(name="Show"), self.torrent_path)
        self.addCleanup(self.uploader.cleanup)
        self.preparation = UploadPreparation(
            payload={"_token": "csrf", "name": "Show"},
            warnings=[],
            category_name="Comedy",
            type_name="Free Audio",
            csrf_token="csrf",
            upload_url="https://tracker.example/torrents",
            torrent_path=self.torrent_path,
        )

    def submit(self, post_response, download_response=None, download_error=None):
        self.uploader.session.post = Mock(return_value=post_response)
        self.uploader.session.get = Mock(return_value=download_response, side_effect=download_error)
        return self.uploader.submit(self.preparation)

    def test_failed_torrent_download_does_not_turn_a_finished_upload_into_a_failure(self):
        uploaded = Mock(status_code=200, url="https://tracker.example/torrents/321", text="<html></html>")

        for kwargs in (
            {"download_response": Mock(ok=False, status_code=503)},
            {"download_error": requests.ConnectionError("connection reset")},
            {"download_response": Mock(ok=True, status_code=200, content=b"<html>Please log in</html>")},
        ):
            result = self.submit(uploaded, **kwargs)

            self.assertTrue(result.success, kwargs)
            self.assertTrue(result.tracker_torrent_download_failed)
            self.assertIsNone(result.tracker_torrent_path)
            self.assertEqual(result.details_url, "https://tracker.example/torrents/321")
        self.assertEqual(list(self.root.glob("*.tracker.torrent")), [])

    def test_successful_upload_saves_the_tracker_torrent(self):
        uploaded = Mock(status_code=200, url="https://tracker.example/torrents/321", text="<html></html>")

        result = self.submit(uploaded, download_response=Mock(ok=True, status_code=200, content=TORRENT_BYTES))

        self.assertTrue(result.success)
        self.assertFalse(result.tracker_torrent_download_failed)
        self.assertEqual(result.tracker_torrent_path.read_bytes(), TORRENT_BYTES)

    def test_error_page_listing_other_torrents_is_not_a_success(self):
        result = self.submit(Mock(status_code=200, url="https://tracker.example/torrents/create", text=ERROR_PAGE))

        self.assertFalse(result.success)
        self.assertEqual(result.validation_errors, ["The torrent has already been uploaded."])
        self.uploader.session.get.assert_not_called()

    def test_upload_form_shown_again_is_not_a_success(self):
        result = self.submit(Mock(status_code=200, url="https://tracker.example/upload", text=UNRECOGNISED_ERROR_PAGE))

        self.assertFalse(result.success)
        self.uploader.session.get.assert_not_called()

    def test_http_error_is_a_failure_even_when_the_page_links_to_a_torrent(self):
        result = self.submit(Mock(status_code=500, url="https://tracker.example/torrents", text=OTHER_TORRENT_PAGE))

        self.assertFalse(result.success)
        self.assertIn("HTTP 500", result.status_message)

    def test_redirect_to_the_new_torrent_counts_even_if_that_page_fails_to_load(self):
        result = self.submit(
            Mock(status_code=500, url="https://tracker.example/torrents/321", text="Server Error"),
            download_response=Mock(status_code=200, content=TORRENT_BYTES),
        )

        self.assertTrue(result.success)
        self.assertEqual(result.details_url, "https://tracker.example/torrents/321")

    def test_tracker_configured_as_http_may_send_its_form_to_https(self):
        form = '<form action="https://tracker.example/torrents"><input type="file" name="torrent"></form>'

        self.assertEqual(
            extract_upload_form_action("http://tracker.example", form), "https://tracker.example/torrents"
        )
        with self.assertRaises(ValueError):
            extract_upload_form_action("http://tracker.example", form.replace("tracker.example", "evil.example"))

    def test_success_links_can_ignore_the_page_body(self):
        url = "https://tracker.example/upload"
        self.assertEqual(extract_success_links("https://tracker.example", url, OTHER_TORRENT_PAGE, search_html=False), (None, None))
        self.assertEqual(
            extract_success_links("https://tracker.example", url, OTHER_TORRENT_PAGE)[0],
            "https://tracker.example/torrents/999",
        )

    def test_upload_form_posting_to_another_site_is_refused(self):
        form = '<form action="{action}"><input type="file" name="torrent"></form>'

        self.assertEqual(
            extract_upload_form_action("https://tracker.example", form.format(action="/torrents")),
            "https://tracker.example/torrents",
        )
        for action in ("https://evil.example/collect", "//evil.example/collect", "http://tracker.example/torrents"):
            with self.assertRaises(ValueError, msg=action):
                extract_upload_form_action("https://tracker.example", form.format(action=action))


class TrackerConfigTest(unittest.TestCase):
    def test_upload_without_a_configured_tracker_is_refused_clearly(self):
        podcast = SimpleNamespace(name="Show", folder_path=Path("/tmp/Show"))
        for upload_config in ({}, {"base_url": None}, {"base_url": ""}):
            with self.assertRaisesRegex(ValueError, "upload.base_url"):
                Unit3DWebUploader(podcast, {"upload": upload_config}, SimpleNamespace(name="Show"), Path("/tmp/Show.torrent"))


class PublicFetchTest(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        root = Path(temp_dir.name)
        (root / "Show.torrent").write_bytes(TORRENT_BYTES)
        podcast = SimpleNamespace(name="Show", folder_path=root / "Show")
        config = {"upload": {"base_url": "https://tracker.example"}}
        self.uploader = Unit3DWebUploader(podcast, config, SimpleNamespace(name="Show"), root / "Show.torrent")
        self.addCleanup(self.uploader.cleanup)
        self.uploader.session.get = Mock(side_effect=AssertionError("tracker session must not fetch third-party URLs"))

    @staticmethod
    def response(status=200, body=b"", headers=None):
        response = Mock(status_code=status, ok=status < 400, headers=headers or {})
        response.is_redirect = status in (301, 302, 303, 307, 308)
        response.is_permanent_redirect = False
        response.iter_content = Mock(return_value=[body] if body else [])
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        return response

    def resolve_to(self, mapping):
        def fake_getaddrinfo(host, port, **kwargs):
            return [(None, None, None, "", (mapping[host], port))]
        return patch("classes.public_http.socket.getaddrinfo", side_effect=fake_getaddrinfo)

    def test_private_and_non_http_urls_are_not_fetched(self):
        self.uploader.public_session.get = Mock()
        hosts = {"router.lan": "192.168.1.1", "metadata.internal": "169.254.169.254", "localhost": "127.0.0.1",
                 "cdn.example": "93.184.216.34"}
        with self.resolve_to(hosts):
            for url in ("http://router.lan/cover.jpg", "http://metadata.internal/latest", "http://localhost:8080/x",
                        "file:///etc/passwd", "ftp://example.org/cover.jpg",
                        "http://cdn.example\\@localhost/x", "http://user:pw@cdn.example/x", "http://cdn.example/a b",
                        "http://cdn.example/\tx"):
                self.assertIsNone(self.uploader._download_remote_image(url, "cover"), url)
                self.assertEqual(self.uploader._extract_page_image_candidates(url), [], url)
        self.uploader.public_session.get.assert_not_called()

    def test_redirect_to_a_private_address_is_not_followed(self):
        redirect = self.response(302, headers={"Location": "http://router.lan/admin"})
        self.uploader.public_session.get = Mock(return_value=redirect)
        with self.resolve_to({"cdn.example": "93.184.216.34", "router.lan": "192.168.1.1"}):
            self.assertIsNone(self.uploader._download_remote_image("https://cdn.example/cover.jpg", "cover"))
        self.assertEqual(self.uploader.public_session.get.call_count, 1)

    def test_public_image_is_downloaded_without_following_redirects_automatically(self):
        self.uploader.public_session.get = Mock(side_effect=[
            self.response(301, headers={"Location": "/real/cover.jpg"}),
            self.response(200, body=b"jpeg-bytes", headers={"Content-Type": "image/jpeg"}),
        ])
        with self.resolve_to({"cdn.example": "93.184.216.34"}):
            path = self.uploader._download_remote_image("https://cdn.example/cover.jpg", "cover")

        self.assertEqual(path.read_bytes(), b"jpeg-bytes")
        calls = self.uploader.public_session.get.call_args_list
        self.assertEqual(calls[1].args[0], "https://cdn.example/real/cover.jpg")
        self.assertTrue(all(call.kwargs["allow_redirects"] is False for call in calls))

    def test_connection_that_lands_on_a_private_address_is_refused_before_any_request(self):
        import socket
        import threading

        from classes.public_http import new_public_session

        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        self.addCleanup(server.close)
        received = []

        def serve():
            try:
                connection, _ = server.accept()
                connection.settimeout(2)
                try:
                    received.append(connection.recv(1024))
                except OSError:
                    received.append(b"")
                connection.close()
            except OSError:
                pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        # The name check is bypassed here, as a DNS answer that changed in between would do.
        with self.assertRaises(requests.ConnectionError):
            new_public_session().get(f"http://127.0.0.1:{server.getsockname()[1]}/secret", timeout=5)
        thread.join(5)

        self.assertEqual(received, [b""], "no request bytes reach the non-public host")

    def test_public_session_ignores_proxy_settings_from_the_environment(self):
        self.assertFalse(self.uploader.public_session.trust_env)

    def test_cover_image_from_a_feed_is_only_downloaded_from_public_addresses(self):
        from classes.podcast_image import PodcastImage

        image = PodcastImage.__new__(PodcastImage)
        with tempfile.TemporaryDirectory() as temp_dir, self.resolve_to({"router.lan": "192.168.1.1"}), \
            patch("classes.podcast_image.new_public_session") as session:
            target = Path(temp_dir) / "cover.jpg"
            self.assertFalse(image.download_image("http://router.lan/cover.jpg", target))
            session.return_value.get.assert_not_called()
            self.assertFalse(target.exists())

    def test_oversized_image_is_skipped(self):
        big = self.response(200, body=b"x" * 1024, headers={"Content-Type": "image/jpeg"})
        self.uploader.public_session.get = Mock(return_value=big)
        with self.resolve_to({"cdn.example": "93.184.216.34"}), \
            patch("classes.uploaders.unit3d_web.MAX_REMOTE_IMAGE_BYTES", 100):
            self.assertIsNone(self.uploader._download_remote_image("https://cdn.example/cover.jpg", "cover"))


class UploadManagerInjectionTest(unittest.TestCase):
    def run_manager(self, result, client_config=None):
        podcast = SimpleNamespace(folder_path=Path("/tmp/Show"), metadata=SimpleNamespace(has_data=True))
        config = {"upload": {"ask": False}, "client": client_config or {"active": True}}
        manager = UploadManager(podcast, config, Path("/tmp/Show.torrent"))
        uploader = Mock()
        uploader.submit.return_value = result
        with patch("classes.upload_manager.UploadContextBuilder"), \
            patch("classes.upload_manager.Unit3DWebUploader", return_value=uploader), \
            patch("classes.upload_manager.announce"), \
            patch.object(manager, "_print_preflight"), \
            patch("classes.upload_manager.ClientManager") as client_manager:
            client_manager.return_value.run.return_value = None
            returned = manager.run()
        return returned, client_manager

    def test_local_torrent_is_not_injected_when_the_tracker_torrent_download_failed(self):
        result = UploadResult(success=True, status_message="ok", tracker_torrent_download_failed=True)

        returned, client_manager = self.run_manager(result)

        self.assertIs(returned, result)
        client_manager.return_value.run.assert_not_called()

    def test_tracker_torrent_is_injected_after_a_normal_upload(self):
        result = UploadResult(success=True, status_message="ok", tracker_torrent_path=Path("/tmp/Show.tracker.torrent"))

        _, client_manager = self.run_manager(result)

        client_manager.return_value.run.assert_called_once_with(Path("/tmp/Show.tracker.torrent"))


class FeedUrlPrivacyTest(unittest.TestCase):
    PRIVATE_FEEDS = [
        "https://api.substack.com/feed/podcast/1/private/0f8fad5b-d9cb-469f-a165-70867728950e.rss",
        "https://feed.supportingcast.fm/content/abcdef0123456789.rss",
        "https://feeds.example.com/show?t=TOKEN&uid=5",
    ]

    def make_metadata(self, feed_url, config=None, censor_rss=False):
        podcast = SimpleNamespace(name="Show", rss=SimpleNamespace(censor_rss=censor_rss))
        metadata = PodcastMetadata(podcast, config or {})
        metadata.data = {"feedUrl": feed_url, "link": "https://show.example"}
        podcast.metadata = metadata
        return podcast, metadata

    def test_feed_url_is_not_published_by_default(self):
        for feed_url in self.PRIVATE_FEEDS:
            podcast, metadata = self.make_metadata(feed_url)

            links = metadata.get_links()
            builder = UploadContextBuilder.__new__(UploadContextBuilder)
            builder.podcast = podcast

            self.assertEqual(links, {"Official Website": "https://show.example"})
            self.assertEqual(builder._extract_source_url(), "https://show.example")
            podcast.metadata.data.pop("link")
            self.assertIsNone(builder._extract_source_url())

    def test_feed_url_from_other_sources_is_not_used_as_the_source_link(self):
        feed_url = "https://feeds.example.com/private/SECRETTOKEN/rss"
        podcast, metadata = self.make_metadata(feed_url)
        metadata.data = {"feedUrl": feed_url, "url": feed_url}
        metadata.external_data = {"podcastindex": {"url": feed_url}}
        builder = UploadContextBuilder.__new__(UploadContextBuilder)
        builder.podcast = podcast

        self.assertIsNone(builder._extract_source_url())
        metadata.data = {"title": "Show"}  # the feed is only known to Podcast Index
        self.assertIsNone(builder._extract_source_url())

        podcast, metadata = self.make_metadata(feed_url, config={"publish_feed_url": True})
        metadata.data.pop("link")
        builder.podcast = podcast
        self.assertEqual(builder._extract_source_url(), feed_url)

    def test_feed_url_can_be_published_on_request_but_never_for_censored_feeds(self):
        _, metadata = self.make_metadata("https://feeds.example.com/show.rss", {"publish_feed_url": True})
        self.assertEqual(metadata.get_links()["RSS Feed"], "https://feeds.example.com/show.rss")

        _, metadata = self.make_metadata("https://feeds.example.com/show.rss", {"publish_feed_url": True}, censor_rss=True)
        self.assertNotIn("RSS Feed", metadata.get_links())


class ItunesLookupTest(unittest.TestCase):
    def make_metadata(self, config=None):
        return PodcastMetadata(SimpleNamespace(name="The Obscure Show"), config or {})

    def search(self, metadata, collection_name, interactive, answer=None):
        item = {"collectionName": collection_name, "collectionViewUrl": "https://podcasts.apple.com/x"}
        response = Mock(ok=True)
        response.json.return_value = {"results": [item]}
        with patch("classes.podcast_metadata.requests.get", return_value=response) as get, \
            patch("classes.podcast_metadata.is_interactive_terminal", return_value=interactive), \
            patch("classes.podcast_metadata.ask_yes_no", return_value=answer) as ask_yes_no:
            return metadata._search_itunes_metadata(["The Obscure Show"]), get, ask_yes_no

    def test_show_that_only_shares_common_words_is_not_a_match(self):
        result, _, ask_yes_no = self.search(self.make_metadata(), "The Bill Show", interactive=True, answer=True)

        self.assertIsNone(result)
        ask_yes_no.assert_not_called()

    def test_exact_title_is_accepted_without_asking(self):
        result, _, ask_yes_no = self.search(self.make_metadata(), "The Obscure Show", interactive=False)

        self.assertEqual(result["title"], "The Obscure Show")
        ask_yes_no.assert_not_called()

    def test_inexact_title_needs_confirmation(self):
        metadata = self.make_metadata()

        self.assertIsNone(self.search(metadata, "The Obscure Show Daily", interactive=False)[0])
        self.assertIsNone(self.search(metadata, "The Obscure Show Daily", interactive=True, answer=False)[0])
        self.assertIsNotNone(self.search(metadata, "The Obscure Show Daily", interactive=True, answer=True)[0])

    def test_lookup_can_be_switched_off(self):
        result, get, _ = self.search(self.make_metadata({"itunes": {"active": False}}), "The Obscure Show", interactive=True)

        self.assertIsNone(result)
        get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
