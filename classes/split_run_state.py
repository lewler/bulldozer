from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from .utils import log


AUDIO_SUFFIXES = {".mp3", ".m4a"}


def folder_content_fingerprint(folder_path):
    """
    Fingerprint of the audio files in a folder (names and sizes).

    Stored when a folder is organized so a later run can tell whether "already
    processed" still describes what is on disk.
    """
    folder_path = Path(folder_path)
    if not folder_path.is_dir():
        return None
    entries = sorted(
        f"{file_path.relative_to(folder_path).as_posix()}\0{file_path.stat().st_size}"
        for file_path in folder_path.rglob("*")
        if file_path.is_file() and file_path.suffix.lower() in AUDIO_SUFFIXES
    )
    return hashlib.sha1("\n".join(entries).encode("utf-8")).hexdigest()


def source_snapshot(source_path):
    """
    Cheap summary of the audio in a source folder, used to notice that episodes
    were added or removed since a split run was saved.
    """
    source_path = Path(source_path)
    if not source_path.is_dir():
        return None
    audio_files = [
        file_path
        for file_path in source_path.rglob("*")
        if file_path.is_file() and file_path.suffix.lower() in AUDIO_SUFFIXES
    ]
    return {
        "audio_files": len(audio_files),
        "total_bytes": sum(file_path.stat().st_size for file_path in audio_files),
    }


def get_split_state_path(staging_root, display_name):
    return Path(staging_root) / f".{display_name}.bulldozer-split-state.json"


def load_split_state(state_path):
    path = Path(state_path)
    if not path.exists():
        return None

    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def save_split_state(state_path, state):
    path = Path(state_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")


def initialize_split_state(state_path, source_path, split_mode, split_folder_paths):
    existing_state = load_split_state(state_path) or {}
    if existing_state and not split_state_matches_source(existing_state, source_path):
        # A different show with the same name was split here before; its upload
        # history says nothing about this one.
        existing_state = {}
    state = {
        "version": 1,
        "source_path": str(Path(source_path)),
        "source_snapshot": source_snapshot(source_path),
        "split_mode": split_mode,
        "split_folders": [Path(folder_path).name for folder_path in split_folder_paths],
        "completed_folders": existing_state.get("completed_folders", {}),
        "last_prompt_defaults": existing_state.get("last_prompt_defaults", {}),
    }
    save_split_state(state_path, state)
    return state


def split_state_matches_source(state, source_path):
    saved_source = state.get("source_path")
    if not saved_source:
        return True
    try:
        return Path(saved_source).expanduser().resolve() == Path(source_path).expanduser().resolve()
    except OSError:
        return str(saved_source) == str(source_path)


def split_state_source_changed(state):
    """
    Whether the source folder's audio differs from when the split state was saved.

    :return: True/False, or None when it cannot be told (older state files).
    """
    saved_snapshot = state.get("source_snapshot")
    saved_source = state.get("source_path")
    if not saved_snapshot or not saved_source:
        return None
    current_snapshot = source_snapshot(saved_source)
    if current_snapshot is None:
        return None
    return current_snapshot != saved_snapshot


def get_remaining_split_paths(state_path, state=None):
    state = state or load_split_state(state_path) or {}
    root = Path(state_path).parent
    completed_folders = set((state.get("completed_folders") or {}).keys())
    remaining_paths = []
    for folder_name in state.get("split_folders", []):
        if folder_name in completed_folders:
            continue
        folder_path = root / folder_name
        if folder_path.exists():
            remaining_paths.append(folder_path)
    return remaining_paths


def get_split_folder_paths(state_path, state=None):
    state = state or load_split_state(state_path) or {}
    root = Path(state_path).parent
    existing_paths = []
    missing_paths = []
    for folder_name in state.get("split_folders", []):
        folder_path = root / folder_name
        if folder_path.exists():
            existing_paths.append(folder_path)
        else:
            missing_paths.append(folder_path)
    return existing_paths, missing_paths


def bind_runtime_split_state(config, state_path, state=None):
    runtime = config.setdefault("_runtime", {})
    state = state or load_split_state(state_path) or {}
    runtime["split_state"] = {
        "path": str(Path(state_path)),
        "data": state,
    }
    if state.get("last_prompt_defaults"):
        runtime["upload_prompt_defaults"] = dict(state["last_prompt_defaults"])
    return state


def enable_split_auto_apply(config, redo_plan=None):
    runtime = config.setdefault("_runtime", {})
    runtime["split_auto_apply_remaining"] = True
    runtime["split_auto_apply_redo_plan"] = dict(redo_plan or {})
    return runtime["split_auto_apply_redo_plan"]


def disable_split_auto_apply(config):
    runtime = config.setdefault("_runtime", {})
    runtime["split_auto_apply_remaining"] = False
    runtime["split_auto_apply_redo_plan"] = {}


def is_split_auto_apply_active(config):
    return bool((config.get("_runtime") or {}).get("split_auto_apply_remaining", False))


def get_split_auto_apply_redo_plan(config):
    return dict((config.get("_runtime") or {}).get("split_auto_apply_redo_plan") or {})


FOLDER_RECORD_KEY = "folder"


def get_folder_state_path(config, folder_path):
    """
    Where the run state of a folder outside a split run is kept: a hidden file
    next to the folder. A staged folder is filed under the name it was staged
    as, because organizing may rename it and the next run stages it under the
    original name again.
    """
    staging_runtime = config.get("_staging_runtime") or {}
    anchor = Path(folder_path)
    if staging_runtime.get("active") and staging_runtime.get("staged_path"):
        # The name the folder had before this run renamed it. A "--CURRENT--"
        # folder split off from the staged one keeps a record of its own.
        origins = config.get("_runtime", {}).get("folder_origins") or {}
        anchor = Path(origins.get(str(anchor), str(anchor)))
    return anchor.parent / f".{anchor.name}.bulldozer-state.json"


def record_folder_rename(config, old_path, new_path):
    """
    Remember that a folder was renamed during this run, so its run state can
    still be filed under the name the folder started with.
    """
    if config is None:
        return
    origins = config.setdefault("_runtime", {}).setdefault("folder_origins", {})
    origins[str(new_path)] = origins.get(str(old_path), str(old_path))


def is_split_state_bound(config):
    return bool((config.get("_runtime", {}).get("split_state") or {}).get("path"))


def _bound_state(config, folder_path):
    """
    The state that records what has been done to a folder, and the key of the
    folder's record in it.

    Split runs keep one file for all their folders. Any other folder gets a
    small file of its own, so a rerun knows it was already uploaded.

    :return: Tuple of (state path, state, record key, split runtime or None).
    """
    split_state_runtime = config.get("_runtime", {}).get("split_state") or {}
    state_path = split_state_runtime.get("path")
    if state_path:
        state = split_state_runtime.get("data") or load_split_state(state_path) or {}
        return state_path, state, Path(folder_path).name, split_state_runtime
    state_path = get_folder_state_path(config, folder_path)
    return state_path, load_split_state(state_path) or {}, FOLDER_RECORD_KEY, None


def _store_state(state_path, state, split_state_runtime):
    if split_state_runtime is not None:
        save_split_state(state_path, state)
        split_state_runtime["data"] = state
        return
    try:
        save_split_state(state_path, state)
    except OSError as error:
        log(f"Could not save run state to {state_path}: {error}", "warning")


def _current_source(config, folder_path):
    """
    Where the folder's files come from: the library folder it was staged from,
    or the folder itself when it is processed in place.
    """
    staging_runtime = config.get("_staging_runtime") or {}
    if staging_runtime.get("active") and staging_runtime.get("source_path"):
        return str(Path(staging_runtime["source_path"]).resolve())
    return str(Path(folder_path).resolve())


def get_split_folder_record(config, folder_path):
    _, state, record_key, split_state_runtime = _bound_state(config, folder_path)
    record = (state.get("completed_folders") or {}).get(record_key)
    if record and split_state_runtime is None:
        # A folder's own state file is found by name alone, and another show
        # (or another library's copy) can end up under the same name.
        recorded_source = record.get("source_path")
        if recorded_source and recorded_source != _current_source(config, folder_path):
            return None
    return record


def backfill_completed_folders(config, state_path, state=None):
    state = state or load_split_state(state_path) or {}
    completed_folders = state.setdefault("completed_folders", {})
    changed = False

    for folder_name in state.get("split_folders", []):
        if folder_name in completed_folders:
            continue
        tracker_torrent_path = find_existing_tracker_torrent(config, state_path, folder_name)
        if not tracker_torrent_path:
            continue
        completed_folders[folder_name] = {
            "processed_at": None,
            "completed_at": None,
            "details_url": None,
            "download_url": None,
            "tracker_torrent_path": str(tracker_torrent_path),
            "discovered_from_artifacts": True,
        }
        changed = True

    if changed:
        save_split_state(state_path, state)
    return state


def remember_upload_prompt_defaults(
    config,
    *,
    category_id,
    type_id,
    anonymous,
    personal_release,
    ads_removed,
    extra_keywords,
):
    defaults = {
        "category_id": str(category_id),
        "type_id": str(type_id),
        "anonymous": bool(anonymous),
        "personal_release": bool(personal_release),
        "ads_removed": bool(ads_removed),
        "extra_keywords": list(extra_keywords or []),
    }
    runtime = config.setdefault("_runtime", {})
    runtime["upload_prompt_defaults"] = defaults

    split_state_runtime = runtime.get("split_state") or {}
    state_path = split_state_runtime.get("path")
    if not state_path:
        return defaults

    state = split_state_runtime.get("data") or load_split_state(state_path) or {}
    state["last_prompt_defaults"] = defaults
    save_split_state(state_path, state)
    split_state_runtime["data"] = state
    return defaults


def mark_split_folder_processed(config, folder_path):
    state_path, state, folder_name, split_state_runtime = _bound_state(config, folder_path)
    if split_state_runtime is None:
        # Outside split runs the folder may be downloaded again under the same
        # name, so "already organized" is judged from what is on disk instead.
        return None
    completed_folders = state.setdefault("completed_folders", {})
    record = completed_folders.setdefault(folder_name, {})
    record["processed_at"] = datetime.now(timezone.utc).isoformat()
    record["content_fingerprint"] = folder_content_fingerprint(folder_path)
    _store_state(state_path, state, split_state_runtime)
    return record


def mark_split_folder_completed(config, folder_path, result=None):
    state_path, state, folder_name, split_state_runtime = _bound_state(config, folder_path)
    completed_folders = state.setdefault("completed_folders", {})
    prior_record = completed_folders.get(folder_name, {})
    completed_folders[folder_name] = {
        "processed_at": prior_record.get("processed_at"),
        "content_fingerprint": prior_record.get("content_fingerprint"),
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "details_url": getattr(result, "details_url", None),
        "download_url": getattr(result, "download_url", None),
        "tracker_torrent_path": str(getattr(result, "tracker_torrent_path", "") or ""),
        # What exactly was uploaded, so later runs can tell when the files differ.
        "uploaded_fingerprint": folder_content_fingerprint(folder_path),
        "source_path": _current_source(config, folder_path),
    }
    _store_state(state_path, state, split_state_runtime)
    return completed_folders[folder_name]


def mark_split_folder_client_injected(config, folder_path, client_result=None):
    state_path, state, folder_name, split_state_runtime = _bound_state(config, folder_path)
    completed_folders = state.setdefault("completed_folders", {})
    record = completed_folders.setdefault(folder_name, {})
    record["client_injected_at"] = datetime.now(timezone.utc).isoformat()
    record["client_present"] = True
    if client_result is not None:
        save_path = getattr(client_result, "save_path", None)
        infohash = getattr(client_result, "infohash", None)
        if save_path:
            record["client_save_path"] = str(save_path)
        if infohash:
            record["client_infohash"] = str(infohash)
    _store_state(state_path, state, split_state_runtime)
    return record


def find_existing_tracker_torrent(config, state_path, folder_name):
    upload_host = (
        urlparse(str(config.get("upload", {}).get("base_url", ""))).netloc.replace(":", "_")
        if config.get("upload", {}).get("base_url")
        else None
    )
    filenames = [f"{folder_name}.tracker.torrent"]
    if upload_host:
        filenames.insert(0, f"{folder_name}.{upload_host}.tracker.torrent")

    for root in _build_artifact_search_roots(config, state_path):
        if not root.exists() or not root.is_dir():
            continue
        found = _find_tracker_torrent_under_root(root, filenames, max_depth=3)
        if found:
            return found
    return None


def find_existing_local_torrent(config, state_path, folder_name):
    filenames = [f"{folder_name}.torrent"]
    for root in _build_artifact_search_roots(config, state_path):
        if not root.exists() or not root.is_dir():
            continue
        found = _find_tracker_torrent_under_root(root, filenames, max_depth=3)
        if found:
            return found
    return None


def _build_artifact_search_roots(config, state_path):
    state_root = Path(state_path).parent
    candidate_roots = [state_root]

    for configured_path in (
        config.get("staging", {}).get("path"),
        config.get("client", {}).get("save_path"),
    ):
        if not configured_path:
            continue
        candidate_roots.append(Path(configured_path).expanduser())

    expanded_roots = []
    seen_roots = set()
    for root in candidate_roots:
        try:
            resolved = root.resolve()
        except OSError:
            resolved = Path(root)
        for candidate in (resolved, resolved.parent):
            marker = str(candidate)
            if marker in seen_roots:
                continue
            seen_roots.add(marker)
            expanded_roots.append(candidate)
    return expanded_roots


def _find_tracker_torrent_under_root(root, filenames, max_depth):
    root = Path(root)
    base_depth = len(root.parts)
    lowered_filenames = {filename.casefold() for filename in filenames}

    for current_root, dirnames, filenames_in_dir in os.walk(root):
        current_path = Path(current_root)
        depth = len(current_path.parts) - base_depth
        if depth > max_depth:
            dirnames[:] = []
            continue

        for filename in filenames_in_dir:
            if filename.casefold() in lowered_filenames:
                return current_path / filename
    return None
