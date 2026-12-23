from __future__ import annotations

import errno
import os
import secrets
import shutil
from pathlib import Path

from .split_run_state import get_split_state_path
from .utils import announce, ask_yes_no, is_interactive_terminal, log

# Audio is hardlinked (no extra disk space); everything else is small and is
# copied so that edits to the staged RSS/metadata/images never reach the source.
HARDLINKED_SUFFIXES = {".mp3", ".m4a", ".m4b", ".mp4", ".flac", ".ogg", ".opus", ".wav", ".aac"}


def ownership_marker_path(folder_path):
    """
    Marker that records a folder was created by Bulldozer staging.

    It lives next to the folder, not inside it, so it never ends up in a torrent.
    """
    folder_path = Path(folder_path)
    return folder_path.parent / f".{folder_path.name}.bulldozer-staged"


OWNERSHIP_ATTRIBUTE = "user.bulldozer.staged"
NO_TOKEN = "-"


def _folder_identity(folder_path):
    stat = Path(folder_path).stat()
    return f"{stat.st_dev}:{stat.st_ino}"


def _write_folder_token(folder_path, token):
    """
    Tag the folder itself with the marker's token (an extended attribute, so the
    folder's contents stay untouched). Returns False where that is not supported.
    """
    if not hasattr(os, "setxattr"):
        return False
    try:
        os.setxattr(folder_path, OWNERSHIP_ATTRIBUTE, token.encode("ascii"))
        return True
    except OSError:
        return False


def _read_folder_token(folder_path):
    try:
        return os.getxattr(folder_path, OWNERSHIP_ATTRIBUTE).decode("ascii", errors="replace")
    except (OSError, AttributeError):
        return None


def is_bulldozer_owned(folder_path):
    """
    Whether this exact folder was created by Bulldozer staging.

    The marker next to the folder is tied to the folder itself, not to its name:
    it records the folder's device and inode plus a random token that is also
    stored on the folder. After the staged folder is renamed, moved or deleted,
    a different folder that later appears under the old name is not ours to
    delete - even when the file system hands it the same inode number.

    Where the file system cannot store the token, only device and inode are compared.
    """
    try:
        recorded = ownership_marker_path(folder_path).read_text(encoding="utf-8").split()
        if not recorded or recorded[0] != _folder_identity(folder_path):
            return False
    except (OSError, UnicodeDecodeError):
        return False
    token = recorded[1] if len(recorded) > 1 else NO_TOKEN
    if token == NO_TOKEN:
        return True
    return _read_folder_token(folder_path) == token


def mark_bulldozer_owned(folder_path):
    try:
        token = secrets.token_hex(16)
        if not _write_folder_token(folder_path, token):
            token = NO_TOKEN
        ownership_marker_path(folder_path).write_text(
            f"{_folder_identity(folder_path)} {token}\nCreated by Bulldozer staging.\n", encoding="utf-8"
        )
    except OSError as error:
        log(f"Could not write staging marker for {folder_path}: {error}", "warning")


def unmark_bulldozer_owned(folder_path):
    try:
        ownership_marker_path(folder_path).unlink()
    except FileNotFoundError:
        pass
    except OSError as error:
        log(f"Could not remove staging marker for {folder_path}: {error}", "warning")


def validate_stage_name(stage_name):
    """
    A stage name becomes a directory directly under the staging root, so it must
    be a single plain path component ("..", "a/b" or an absolute path would make
    the staging target point somewhere else entirely).
    """
    name = str(stage_name or "")
    if name in {"", ".", ".."} or Path(name).name != name or "\\" in name or "\x00" in name:
        raise ValueError(
            f"Cannot stage using the name {name!r}. Pass the podcast folder itself "
            "(not '.' or '..') and use a plain --name without path separators."
        )
    return name


class StagingManager:
    def __init__(self, config):
        self.config = config
        self.staging_config = config.get("staging", {})

    def prepare(self, folder_path, display_name=None, force=False):
        source_path = Path(folder_path).expanduser().resolve()
        should_stage = force or self.staging_config.get("active", False)
        if not should_stage:
            self._store_runtime(False, None, source_path, source_path)
            return source_path

        staging_root = self.resolve_staging_root(source_path)
        if source_path == staging_root or staging_root in source_path.parents:
            announce(
                f"{source_path} is already inside the staging root {staging_root}, so it will be organized in place "
                "without a protective staged copy.",
                "warning",
            )
            log(f"Skipping staging because {source_path} is already inside {staging_root}", "info")
            self._store_runtime(False, None, source_path, source_path)
            return source_path

        stage_name = validate_stage_name(display_name or source_path.name)
        target_path = staging_root / stage_name
        if target_path.resolve() == source_path:
            self._store_runtime(False, None, source_path, source_path)
            return source_path
        if target_path.resolve() in source_path.parents:
            raise ValueError(f"Staging target {target_path} contains the source folder {source_path}; refusing to stage.")

        mode = str(self.staging_config.get("mode", "hardlink")).lower()
        if mode not in {"hardlink", "copy"}:
            raise ValueError(f"Unsupported staging mode: {mode}")

        if self.staging_config.get("ask", False):
            if not ask_yes_no(f"Stage {source_path} into {target_path} before processing"):
                self._store_runtime(False, None, source_path, source_path)
                return source_path

        if target_path.exists() or target_path.is_symlink():
            self._confirm_target_replacement(target_path)

        # Build next to the final location and swap it in at the end, so a failed
        # run (full disk, hardlink across filesystems) leaves any previous staged
        # tree untouched.
        build_path = staging_root / f".bulldozer-staging-tmp-{os.getpid()}"
        if build_path.exists():
            shutil.rmtree(build_path)
        try:
            build_path.mkdir(parents=True)
            self._populate_tree(source_path, build_path, mode)
        except OSError as error:
            shutil.rmtree(build_path, ignore_errors=True)
            if error.errno == errno.EXDEV:
                raise OSError(
                    errno.EXDEV,
                    f"Cannot hardlink from {source_path} into {staging_root}: they are on different filesystems. "
                    "Point staging.path at the same filesystem as the source, or set staging.mode to 'copy'.",
                ) from error
            raise

        if target_path.exists() or target_path.is_symlink():
            self._remove_existing_target(target_path)
        build_path.rename(target_path)
        mark_bulldozer_owned(target_path)

        protect_source_content = bool(self.staging_config.get("protect_source_content", True))
        self._store_runtime(True, mode, source_path, target_path, protect_source_content=protect_source_content, fresh=True)
        announce(f"Staged local folder to {target_path} using {mode} mode", "info")
        return target_path

    def bind_existing(self, source_path, staged_path):
        """
        Record staging state for a run that reuses an already staged tree
        (a resumed yearly split) instead of building a new one.
        """
        mode = str(self.staging_config.get("mode", "hardlink")).lower()
        self._store_runtime(
            True,
            mode,
            Path(source_path).expanduser().resolve(),
            Path(staged_path),
            protect_source_content=bool(self.staging_config.get("protect_source_content", True)),
        )

    def _confirm_target_replacement(self, target_path):
        """
        Decide whether an existing staging target may be deleted.

        A tree Bulldozer staged earlier is replaced when staging.overwrite is on.
        Anything else is somebody's data (the staging root defaults to the torrent
        client's save path) and is only deleted after an explicit yes.
        """
        if not self.staging_config.get("overwrite", True):
            raise FileExistsError(
                f"Staging target already exists: {target_path}. "
                "Remove it or enable staging.overwrite."
            )
        if is_bulldozer_owned(target_path):
            return
        if is_interactive_terminal() and ask_yes_no(
            f"{target_path} already exists and was not created by Bulldozer staging. Delete it and stage over it?",
            default_yes=False,
        ):
            return
        raise FileExistsError(
            f"Staging target already exists and was not created by Bulldozer: {target_path}. "
            "Move it away, pick a different staging.path, or use --name to stage under another name."
        )

    def resolve_staging_root(self, source_path):
        configured_path = self.staging_config.get("path")
        if configured_path:
            staging_root = Path(configured_path).expanduser()
            if not staging_root.is_absolute():
                staging_root = Path.cwd() / staging_root
        elif self.config.get("client", {}).get("save_path"):
            staging_root = Path(self.config["client"]["save_path"]).expanduser()
            if not staging_root.is_absolute():
                staging_root = Path.cwd() / staging_root
        else:
            staging_root = source_path.parent / ".bulldozer-staging"
        staging_root = staging_root.resolve()
        if Path(source_path).resolve() in staging_root.parents:
            raise ValueError(
                f"The staging root {staging_root} is inside the folder being staged ({source_path}). "
                "Set staging.path (or client.save_path) to a location outside the podcast folder."
            )
        staging_root.mkdir(parents=True, exist_ok=True)
        return staging_root

    def resolve_split_state_path(self, source_path, display_name):
        staging_root = self.resolve_staging_root(Path(source_path).expanduser().resolve())
        return get_split_state_path(staging_root, display_name)

    def _remove_existing_target(self, target_path):
        if target_path.is_dir() and not target_path.is_symlink():
            shutil.rmtree(target_path)
        else:
            target_path.unlink()
        unmark_bulldozer_owned(target_path)

    def _populate_tree(self, source_path, target_path, mode):
        for root, dirnames, filenames in os.walk(source_path):
            current_source = Path(root)
            relative_root = current_source.relative_to(source_path)
            current_target = target_path / relative_root
            current_target.mkdir(parents=True, exist_ok=True)

            for dirname in dirnames:
                (current_target / dirname).mkdir(parents=True, exist_ok=True)

            for filename in filenames:
                source_file = current_source / filename
                target_file = current_target / filename
                if mode == "hardlink" and source_file.suffix.lower() in HARDLINKED_SUFFIXES:
                    os.link(source_file, target_file)
                else:
                    shutil.copy2(source_file, target_file)

    def _store_runtime(self, active, mode, source_path, staged_path, protect_source_content=False, fresh=False):
        self.config["_staging_runtime"] = {
            "active": bool(active),
            "mode": mode,
            "source_path": str(source_path),
            "staged_path": str(staged_path),
            "protect_source_content": bool(protect_source_content),
            # True when the staged tree was just rebuilt from the source, i.e. it
            # holds unorganized files regardless of artifacts from earlier runs.
            "fresh": bool(fresh),
        }
