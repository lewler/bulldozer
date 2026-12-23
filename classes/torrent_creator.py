# torrent_creator.py
import os
from pathlib import Path
from .utils import run_command, log, ask_yes_no, announce

class TorrentCreator:
    def __init__(self, podcast, announce_url, base_dir, tracker_source=None):
        """
        Initialize the TorrentCreator with the podcast and announce URL.

        :param podcast: The podcast object containing information about the podcast.
        :param announce_url: The announce URL for the torrent.
        :param base_dir: The base directory for the podcast.

        The TorrentCreator class is responsible for creating the torrent file for the podcast.
        """
        self.podcast = podcast
        self.announce_url = announce_url
        self.base_dir = base_dir
        self.tracker_source = tracker_source
        if not self.base_dir:
            self.base_dir = self.podcast.folder_path.parent
        self.base_dir = Path(self.base_dir)

    def get_torrent_path(self):
        return self.base_dir / f'{self.podcast.folder_path.name}.torrent'

    def calculate_piece_size(self, total_size):
        """
        Calculate the piece size for the torrent.

        :param total_size: The total size of the podcast folder.
        :return: The piece size for the torrent.
        """
        n = 15
        max_n = 24

        while n <= max_n:
            piece_size = 2 ** n
            num_pieces = total_size / piece_size
            if num_pieces <= 1000:
                break
            n += 1
        else:
            n = max_n

        log(f"Calculated piece size: {n}", level="debug")

        return n

    def create_torrent(self, piece_size, replace_existing=None):
        """
        Create the torrent file for the podcast.

        :param piece_size: The piece size for the torrent.
        """
        torrent_file_path = self.get_torrent_path()
        if torrent_file_path.exists():
            if replace_existing is None:
                replace_existing = ask_yes_no(f"Torrent file {torrent_file_path} already exists. Replace?")
            if not replace_existing:
                return torrent_file_path
            log(f"Replacing torrent file: {torrent_file_path}", level="debug")
        # mktorrent refuses to overwrite, so it writes next to the final file and
        # the result is swapped in only once it exists. A failed run leaves any
        # previous torrent in place.
        output_path = torrent_file_path.with_name(f".bulldozer-{os.getpid()}.torrent.tmp")
        output_path.unlink(missing_ok=True)
        command = ['mktorrent', '-p']
        if self.tracker_source:
            command += ['-s', str(self.tracker_source)]
        command += [
            '-a', str(self.announce_url),
            '-o', str(output_path),
            '-l', str(piece_size),
            str(self.podcast.folder_path),
        ]
        log(f"Creating torrent file: {torrent_file_path}", level="debug")
        # The announce URL carries the tracker passkey.
        _, return_code = run_command(command, progress_description="Creating torrent file", secrets=[self.announce_url])
        if return_code != 0 or not output_path.exists():
            output_path.unlink(missing_ok=True)
            announce(f"mktorrent failed to create {torrent_file_path}. See the log for its output.", "error")
            return None
        os.replace(output_path, torrent_file_path)
        return torrent_file_path
