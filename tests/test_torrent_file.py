import tempfile
import unittest
from pathlib import Path

from classes.torrent_file import TorrentParseError, bdecode, is_torrent_data, torrent_matches_folder


def bencode(value):
    if isinstance(value, int):
        return b"i%de" % value
    if isinstance(value, str):
        value = value.encode("utf-8")
    if isinstance(value, bytes):
        return b"%d:%s" % (len(value), value)
    if isinstance(value, list):
        return b"l" + b"".join(bencode(item) for item in value) + b"e"
    if isinstance(value, dict):
        return b"d" + b"".join(bencode(key) + bencode(item) for key, item in sorted(value.items())) + b"e"
    raise TypeError(type(value))


def write_torrent(path, folder):
    files = [
        {"length": file_path.stat().st_size, "path": list(file_path.relative_to(folder).parts)}
        for file_path in sorted(folder.rglob("*"))
        if file_path.is_file()
    ]
    path.write_bytes(bencode({"announce": "https://t/announce", "info": {"name": folder.name, "piece length": 32768, "pieces": "", "files": files}}))
    return path


class TorrentFileTest(unittest.TestCase):
    def test_torrent_made_for_a_differently_named_folder_does_not_match(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            folder = Path(temp_dir) / "Show"
            folder.mkdir()
            (folder / "episode.mp3").write_bytes(b"audio")
            torrent = write_torrent(Path(temp_dir) / "Show.torrent", folder)
            self.assertTrue(torrent_matches_folder(torrent, folder))

            renamed = folder.rename(Path(temp_dir) / "Show (2025)")

            self.assertFalse(torrent_matches_folder(torrent, renamed))

    def test_bdecode_round_trip_and_rejects_garbage(self):
        self.assertEqual(bdecode(bencode({"a": [1, "x"], "b": {"c": -3}})), {b"a": [1, b"x"], b"b": {b"c": -3}})
        for garbage in (b"", b"<html>nope</html>", b"d3:abc", b"i12", b"5:ab", b"d1:ai1eeXX"):
            with self.assertRaises(TorrentParseError, msg=garbage):
                bdecode(garbage)

    def test_is_torrent_data_rejects_html_served_with_200(self):
        self.assertTrue(is_torrent_data(bencode({"info": {"name": "x"}})))
        self.assertFalse(is_torrent_data(b"<!doctype html><title>Login</title>"))
        self.assertFalse(is_torrent_data(bencode({"not-info": 1})))

    def test_torrent_matches_folder_only_while_the_files_are_the_same(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            folder = root / "Show"
            (folder / "Metadata").mkdir(parents=True)
            (folder / "2026-01-01 One.mp3").write_bytes(b"one")
            (folder / "Metadata" / "Show.jpg").write_bytes(b"jpg")
            torrent = write_torrent(root / "Show.torrent", folder)

            self.assertTrue(torrent_matches_folder(torrent, folder))

            (folder / "2026-01-08 Two.mp3").write_bytes(b"two")
            self.assertFalse(torrent_matches_folder(torrent, folder))
            (folder / "2026-01-08 Two.mp3").unlink()

            (folder / "2026-01-01 One.mp3").rename(folder / "Show - 2026-01-01 One.mp3")
            self.assertFalse(torrent_matches_folder(torrent, folder))

            (root / "broken.torrent").write_bytes(b"not a torrent")
            self.assertFalse(torrent_matches_folder(root / "broken.torrent", folder))


if __name__ == "__main__":
    unittest.main()
