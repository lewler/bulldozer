from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .client_manager import ClientManager
from .report import Report
from .split_run_state import find_existing_local_torrent, find_existing_tracker_torrent, get_split_folder_record
from .split_run_state import AUDIO_SUFFIXES, folder_content_fingerprint, is_split_state_bound
from .torrent_creator import TorrentCreator
from .torrent_file import TorrentParseError, read_folder_file_list, read_torrent_file_list, torrent_matches_folder


@dataclass
class ProcessResumeStatus:
    label_text: str
    processed: bool
    report_path: Path
    report_exists: bool
    local_torrent_path: Path | None
    local_torrent_exists: bool
    tracker_torrent_path: Path | None
    upload_exists: bool
    upload_details_url: str | None
    client_present: bool
    client_save_path: str | None = None
    client_infohash: str | None = None
    content_changed: bool = False

    @property
    def any_prior_step(self):
        return any(
            [
                self.processed,
                self.report_exists,
                self.local_torrent_exists,
                self.upload_exists,
                self.client_present,
            ]
        )


def build_redo_plan(step_status, mode, *, upload_requested=False, client_active=False):
    redo_all = mode == "redo_all"
    return {
        "redo_processing": bool(redo_all and step_status.processed),
        "redo_report": bool(redo_all and step_status.report_exists),
        "redo_torrent": bool(redo_all and step_status.local_torrent_exists),
        "redo_upload": bool(redo_all and upload_requested and step_status.upload_exists),
        "redo_client": bool(redo_all and client_active and step_status.client_present),
    }


def inspect_process_resume_status(podcast, config, announce_url=None, base_dir=None, tracker_source=None):
    label_text = build_folder_label(podcast.folder_path.name)
    report = Report(podcast, config)
    report_path = report.get_file_path()
    report_exists = report_path.exists()

    local_torrent_path = None
    local_torrent_exists = False
    if announce_url:
        torrent_creator = TorrentCreator(podcast, announce_url, base_dir, tracker_source)
        local_torrent_path = torrent_creator.get_torrent_path()
        local_torrent_exists = local_torrent_path.exists()
        if not local_torrent_exists:
            state_path = (config.get("_runtime", {}).get("split_state") or {}).get("path")
            if state_path:
                discovered_local_torrent = find_existing_local_torrent(config, state_path, podcast.folder_path.name)
                if discovered_local_torrent:
                    local_torrent_path = discovered_local_torrent
                    local_torrent_exists = True

    folder_record = get_split_folder_record(config, podcast.folder_path) or {}
    tracker_torrent_path = None
    record_tracker_torrent_path = folder_record.get("tracker_torrent_path")
    if record_tracker_torrent_path:
        candidate = Path(record_tracker_torrent_path)
        if candidate.exists():
            tracker_torrent_path = candidate
    if tracker_torrent_path is None:
        state_path = (config.get("_runtime", {}).get("split_state") or {}).get("path")
        if state_path:
            tracker_torrent_path = find_existing_tracker_torrent(config, state_path, podcast.folder_path.name)

    # A record is created as soon as a folder is organized, so its mere existence
    # says nothing about the upload. Only a completed upload (or the torrent the
    # tracker handed back) counts.
    upload_exists = bool(folder_record.get("completed_at")) or bool(tracker_torrent_path)
    upload_details_url = folder_record.get("details_url")

    # "Processed" has to describe the files that are on disk now. A staged tree
    # that was just rebuilt from the source holds raw files again, whatever
    # reports or torrents an earlier run left next to it.
    freshly_staged = bool(
        config.get("_staging_runtime", {}).get("fresh", False)
        or config.get("_runtime", {}).get("fresh_download", False)
    )
    content_changed = False
    recorded_processed = bool(folder_record.get("processed_at"))
    if recorded_processed:
        recorded_fingerprint = folder_record.get("content_fingerprint")
        if recorded_fingerprint and recorded_fingerprint != folder_content_fingerprint(podcast.folder_path):
            content_changed = True
    processed = recorded_processed and not content_changed

    client_present = bool(folder_record.get("client_present", False))
    client_save_path = folder_record.get("client_save_path")
    client_infohash = folder_record.get("client_infohash")
    inspect_torrent_path = tracker_torrent_path or local_torrent_path
    try:
        client_status = ClientManager(podcast, config).inspect(inspect_torrent_path)
    except Exception:
        client_status = None
    if client_status is None and not (inspect_torrent_path and Path(inspect_torrent_path).exists()):
        # No torrent exists for this folder (yet): whatever an earlier run put
        # in the client was made for other files or another folder name.
        client_present = False
    if client_status:
        client_present = client_status.present
        client_save_path = client_status.save_path
        client_infohash = client_status.infohash
    if not recorded_processed and not freshly_staged:
        # Older runs left no record: judge from what they left behind. An upload
        # remembered outside a split run says nothing about the files on disk now.
        upload_implies_processed = upload_exists and is_split_state_bound(config)
        processed = any([report_exists, local_torrent_exists, upload_implies_processed, client_present])
        if processed and local_torrent_exists and _describes_other_files(local_torrent_path, podcast.folder_path):
            # Files were added, removed or replaced since that torrent was made.
            processed = False
            content_changed = True

    return ProcessResumeStatus(
        label_text=label_text,
        processed=processed,
        report_path=report_path,
        report_exists=report_exists,
        local_torrent_path=local_torrent_path,
        local_torrent_exists=local_torrent_exists,
        tracker_torrent_path=tracker_torrent_path,
        upload_exists=upload_exists,
        upload_details_url=upload_details_url,
        client_present=client_present,
        client_save_path=client_save_path,
        client_infohash=client_infohash,
        content_changed=content_changed,
    )


def _describes_other_files(torrent_path, folder_path):
    """
    Whether a readable torrent lists different files than the folder holds.
    (An unreadable one proves nothing about the folder.)
    """
    def audio_only(entries):
        return {entry for entry in entries if Path(entry[0]).suffix.lower() in AUDIO_SUFFIXES}

    try:
        # Episodes only: a stray .DS_Store is no reason to organize the folder again.
        return audio_only(read_torrent_file_list(torrent_path)) != audio_only(read_folder_file_list(folder_path))
    except (OSError, TorrentParseError):
        return False


def drop_stale_torrents(step_status, folder_path):
    """
    Forget torrents that no longer describe the folder.

    Call this once the folder has its final contents (after organizing). A torrent
    made from different files cannot be uploaded for, or seeded from, this folder.

    :return: Tuple of (local torrent was stale, tracker torrent was stale).
    """
    local_stale = False
    tracker_stale = False
    # The client was asked about the tracker torrent when there was one, else the local one.
    client_checked_local = step_status.tracker_torrent_path is None
    if step_status.local_torrent_exists and step_status.local_torrent_path:
        if not torrent_matches_folder(step_status.local_torrent_path, folder_path):
            local_stale = True
            step_status.local_torrent_exists = False
    if step_status.tracker_torrent_path:
        if not torrent_matches_folder(step_status.tracker_torrent_path, folder_path):
            tracker_stale = True
            step_status.tracker_torrent_path = None
    if tracker_stale or (local_stale and client_checked_local):
        # What the client holds is the outdated torrent, not one for these files.
        step_status.client_present = False
    return local_stale, tracker_stale


def build_folder_label(folder_name):
    match = re.search(r"(19|20)\d{2}", folder_name)
    if match:
        return f"year {match.group(0)}"
    return folder_name
