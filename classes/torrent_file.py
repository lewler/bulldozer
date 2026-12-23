from __future__ import annotations

from pathlib import Path


class TorrentParseError(ValueError):
    pass


def bdecode(data):
    """
    Decode a bencoded byte string (the .torrent format).
    """
    try:
        value, index = _decode(data, 0)
    except (IndexError, ValueError) as error:
        raise TorrentParseError(f"Invalid bencoded data: {error}") from error
    if index != len(data):
        raise TorrentParseError("Trailing data after bencoded value")
    return value


def _decode(data, index):
    marker = data[index:index + 1]
    if marker == b"i":
        end = data.index(b"e", index)
        return int(data[index + 1:end]), end + 1
    if marker == b"l":
        index += 1
        items = []
        while data[index:index + 1] != b"e":
            item, index = _decode(data, index)
            items.append(item)
        return items, index + 1
    if marker == b"d":
        index += 1
        mapping = {}
        while data[index:index + 1] != b"e":
            key, index = _decode(data, index)
            mapping[key], index = _decode(data, index)
        return mapping, index + 1
    if marker.isdigit():
        colon = data.index(b":", index)
        length = int(data[index:colon])
        start = colon + 1
        end = start + length
        if end > len(data):
            raise ValueError("string runs past the end of the data")
        return data[start:end], end
    raise ValueError(f"unexpected byte at offset {index}")


def is_torrent_data(data):
    """
    Whether the bytes are a torrent file, as opposed to e.g. an HTML error page
    served with HTTP 200.
    """
    try:
        decoded = bdecode(data)
    except TorrentParseError:
        return False
    return isinstance(decoded, dict) and isinstance(decoded.get(b"info"), dict)


def read_torrent_file_list(torrent_path):
    """
    Read the files a torrent describes.

    :return: Set of (path relative to the torrent's root folder, size in bytes).
    """
    decoded = bdecode(Path(torrent_path).read_bytes())
    info = decoded.get(b"info") if isinstance(decoded, dict) else None
    if not isinstance(info, dict):
        raise TorrentParseError(f"{torrent_path} does not contain an info dictionary")

    files = info.get(b"files")
    if files is None:
        # Single-file torrent: the "root" is the file itself.
        return {(_to_text(info.get(b"name", b"")), int(info.get(b"length", 0)))}

    entries = set()
    for entry in files:
        relative_path = "/".join(_to_text(part) for part in entry.get(b"path", []))
        entries.add((relative_path, int(entry.get(b"length", 0))))
    return entries


def read_torrent_root_name(torrent_path):
    """
    The folder name a multi-file torrent expects its files in (None for a single-file torrent).
    """
    decoded = bdecode(Path(torrent_path).read_bytes())
    info = decoded.get(b"info") if isinstance(decoded, dict) else None
    if not isinstance(info, dict):
        raise TorrentParseError(f"{torrent_path} does not contain an info dictionary")
    if info.get(b"files") is None:
        return None
    return _to_text(info.get(b"name", b""))


def read_folder_file_list(folder_path):
    folder_path = Path(folder_path)
    return {
        (file_path.relative_to(folder_path).as_posix(), file_path.stat().st_size)
        for file_path in folder_path.rglob("*")
        if file_path.is_file()
    }


def torrent_matches_folder(torrent_path, folder_path):
    """
    Whether a torrent still describes exactly the files in the folder.

    An unreadable torrent counts as not matching: it cannot be trusted to seed
    or upload the folder.
    """
    try:
        if read_torrent_root_name(torrent_path) not in (None, Path(folder_path).name):
            return False  # made for a folder with another name: clients would look for that folder
        return read_torrent_file_list(torrent_path) == read_folder_file_list(folder_path)
    except (OSError, TorrentParseError):
        return False


def _to_text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)
