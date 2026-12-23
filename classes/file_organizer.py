# file_organizer.py
import fnmatch
import re
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from mutagen.easyid3 import EasyID3
from mutagen.id3 import ID3NoHeaderError
from mutagen.mp4 import MP4
from .file_analyzer import extract_date_from_filename_text
from .utils import spinner, titlecase_filename, announce, log, perform_replacements, get_naming_setting, get_naming_style
from .utils import format_last_date, ask_yes_no, take_input, normalize_string, reset_yes_to_all
from .utils import choose_option, is_interactive_terminal
from .split_run_state import record_folder_rename
from .staging_manager import is_bulldozer_owned, mark_bulldozer_owned, unmark_bulldozer_owned

DEFAULT_EPISODE_PATTERN = r'(Ep\.?|Episode|E|Part)(\s*)(\d+)'
TITLE_SEPARATORS = r'[-–—:|]'
NAME_SEPARATOR = r'(?:\s+[-–—]\s+|\s*[:|]\s+|\s+[:|]\s*)'


def get_current_year():
    return datetime.now().year


def safe_rename(source, target):
    """
    Rename a file without ever replacing a different existing file.

    Path.rename() silently overwrites on POSIX, so two episodes that normalize to
    the same name would otherwise destroy one another.

    :return: The path the file has after the call (unchanged when the rename was refused).
    """
    source = Path(source)
    target = Path(target)
    if target == source:
        return source
    if target.exists():
        case_only_rename = (
            target.parent == source.parent
            and target.name.casefold() == source.name.casefold()
            and target.samefile(source)
        )
        if not case_only_rename:
            log(f"Not renaming '{source.name}' to '{target.name}': a file with that name already exists", "warning")
            announce(f"Kept '{source.name}' as-is, '{target.name}' already exists", "warning")
            return source
    source.rename(target)
    return target


class FileOrganizer:
    def __init__(self, podcast, config):
        """
        Initialize the FileOrganizer with the podcast and configuration.
        
        :param podcast: The podcast object containing information about the podcast.
        :param config: The configuration settings.

        The FileOrganizer class is responsible for organizing the episode files in the podcast folder.
        """
        self.podcast = podcast
        self.config = config
        self.unwanted_files = self.config.get('unwanted_files', [])

    def date_first_naming(self):
        """
        Whether files are named "2018-11-30 Title.mp3" ('file_naming: date_first')
        rather than "Podcast Name - 2018-11-30 Title.mp3" (the default).
        """
        return get_naming_style(self.config) == "date_first"

    def episode_pattern(self):
        """
        The configured episode marker pattern, only matching at a word start.

        Without the boundary the bare "E" alternative matches inside ordinary words
        ("The 100", "Phase 2", "Route 66").
        """
        pattern = self.config.get('episode_pattern', DEFAULT_EPISODE_PATTERN)
        return re.compile(rf'(?<![A-Za-z0-9])(?:{pattern})', re.IGNORECASE)

    def leading_episode_pattern(self):
        """
        Episode marker at the very start of a title, followed by a separator,
        e.g. "Ep. 07 - Title" or "Episode 5: Title".
        """
        pattern = self.config.get('episode_pattern', DEFAULT_EPISODE_PATTERN)
        return re.compile(rf'^(?:{pattern})\s*(?:{TITLE_SEPARATORS}|\.)\s+', re.IGNORECASE)

    def rename_files(self):
        """
        Rename the episode files in the podcast folder.
        """
        ep_nr_at_end_file_pattern = re.compile(self.config.get('ep_nr_at_end_file_pattern', r'^(.* - )(\d{4}-\d{2}-\d{2}) (.*?)( - )((Ep\.?|Episode|E)?\s*(\d+))(\.\w+)$'))
        file_date_lookup = self.build_file_date_lookup()
        for file_path in Path(self.podcast.folder_path).rglob('*'):
            if file_path.is_file():
                file_date = file_date_lookup.get(file_path)
                new_file_path = self.rename_file(file_path, ep_nr_at_end_file_pattern, file_date)
                if new_file_path != file_path:
                    self.podcast.analyzer.update_file_path(file_path, new_file_path)

    def build_file_date_lookup(self):
        file_date_lookup = {}
        analyzer = getattr(self.podcast, "analyzer", None)
        for mapping_name in ("file_dates", "original_files"):
            mapping = getattr(analyzer, mapping_name, None) or {}
            for date_str, file_paths in mapping.items():
                if not date_str or date_str == "Unknown":
                    continue
                for file_path in file_paths:
                    file_date_lookup[Path(file_path)] = date_str
        return file_date_lookup

    def get_new_name(self, name, file_path):
        """
        Get the new name for the file by applying the file replacements.

        :param name: The original name of the file.
        :param file_path: The path to the file.
        :return: The new name of the file.
        """
        new_name = perform_replacements(name, self.config.get('file_replacements', []))
        if new_name != name:
            log(f"Renaming '{file_path.name}' to '{new_name}'", "debug")

        return file_path.with_name(new_name)
    
    def fix_episode_numbering(self, file_path, ep_nr_at_end_file_pattern):
        """
        Fix the episode numbering in the file name.

        :param file_path: The path to the file.
        :param ep_nr_at_end_file_pattern: The compiled pattern to match episode numbers at the end of the file name.
        """
        match = ep_nr_at_end_file_pattern.match(file_path.name)
        if match:
            prefix = match.group(1)
            date_part = match.group(2)
            title = match.group(3).rstrip(' -').strip()
            episode_number = match.group(5)
            extension = match.group(8)
            new_filename = f"{prefix}{date_part} {episode_number} - {title}{extension}"
            new_path = file_path.with_name(new_filename)

            file_path = safe_rename(file_path, new_path)

        return file_path

    def rename_file(self, file_path, ep_nr_at_end_file_pattern, file_date=None):
        """
        Rename an individual episode file.

        :param file_path: The path to the file.
        :param ep_nr_at_end_file_pattern: The pattern to match episode numbers at the end of the file name.
        """
        new_name = titlecase_filename(file_path, self.config)

        new_path = self.get_new_name(new_name, file_path)
        file_path = safe_rename(file_path, new_path)

        file_path = self.fix_episode_numbering(file_path, ep_nr_at_end_file_pattern)
        if not self.date_first_naming():
            return file_path
        return self.apply_sortable_audio_filename(file_path, file_date)

    def apply_sortable_audio_filename(self, file_path, file_date=None):
        if file_path.suffix.lower() not in ['.mp3', '.m4a']:
            return file_path

        file_date = file_date or extract_date_from_filename_text(file_path.name)
        if not file_date or file_date == "Unknown":
            return file_path

        episode_number, clean_title = self.split_sortable_title(file_path, file_date)
        if not clean_title:
            # The name holds nothing but the date ("[2026-01-05].mp3", "2026-01-05 January 5, 2026.mp3").
            new_filename = f"{file_date}{file_path.suffix}"
        elif episode_number and self.has_conflicting_date(file_date):
            new_filename = f"{file_date} Ep. {episode_number} - {clean_title}{file_path.suffix}"
        else:
            new_filename = f"{file_date} {clean_title}{file_path.suffix}"

        if new_filename == file_path.name:
            return file_path

        new_path = safe_rename(file_path, file_path.with_name(new_filename))
        if new_path != file_path:
            log(f"Renamed '{file_path}' to sortable '{new_path}'", "debug")
        return new_path

    def has_conflicting_date(self, file_date):
        analyzer = getattr(self.podcast, "analyzer", None)
        if not analyzer or not file_date or file_date == "Unknown":
            return False

        for mapping_name in ("file_dates", "original_files"):
            mapping = getattr(analyzer, mapping_name, None) or {}
            if len(mapping.get(file_date, [])) > 1:
                return True
        return False

    def split_sortable_title(self, file_path, file_date):
        """
        Reduce a file name to its episode title.

        Only removes what Bulldozer or podcast-dl put there: the date, the podcast
        name as a delimited prefix/suffix and a leading episode marker. Anything
        inside the title itself ("Part 2", "Episode 1 Review") is left alone.

        :return: Tuple of (leading episode number or None, cleaned title).
        """
        title = file_path.stem
        title = re.sub(r'^\[?\d{4}-\d{2}-\d{2}\]?\s*[-–—:|]?\s*', '', title).strip()
        title = re.sub(rf'\b{re.escape(file_date)}\b', '', title, flags=re.IGNORECASE)

        title = re.sub(
            r'\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|'
            r'Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2}(?:st|nd|rd|th)?(?:,)?\s+\d{4}\b',
            '',
            title,
            flags=re.IGNORECASE,
        )
        title = re.sub(
            r'\b\d{1,2}(?:st|nd|rd|th)?\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|'
            r'Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{4}\b',
            '',
            title,
            flags=re.IGNORECASE,
        )
        title = self.tidy_title(title)

        podcast_name = getattr(self.podcast, "name", "")
        if podcast_name:
            name = re.escape(podcast_name)
            # A hyphen only separates when it has spaces around it ("Show - Title"),
            # otherwise it is part of a word ("X-Men", "Non-Serial").
            title = re.sub(rf'^{name}{NAME_SEPARATOR}', '', title, flags=re.IGNORECASE)
            title = re.sub(rf'{NAME_SEPARATOR}{name}$', '', title, flags=re.IGNORECASE)
            title = self.tidy_title(title)

        episode_number = None
        match = self.leading_episode_pattern().match(title)
        if match and title[match.end():].strip():
            episode_number = match.group(3)
            title = self.tidy_title(title[match.end():])

        return episode_number, title

    def clean_sortable_title(self, file_path, file_date):
        return self.split_sortable_title(file_path, file_date)[1]

    @staticmethod
    def tidy_title(title):
        title = re.sub(r'[_]+', ' ', title)
        title = re.sub(r'\s+-\s*|\s*-\s+', ' - ', title)
        title = re.sub(r'\(\s*\)', '', title)
        title = re.sub(r'\[\s*\]', '', title)
        title = re.sub(r'^\s*(?:[-–—:|,]+|\.(?=\s))\s*', '', title)
        title = re.sub(r'\s*[-–—:|,]+\s*$', '', title)
        title = re.sub(r'\s{2,}', ' ', title).strip()
        return title

    def update_file_metadata(self):
        """
        Update metadata fields in audio files based on the 'file_metadata_replacements' configuration.
        """
        staging_runtime = self.config.get('_staging_runtime', {})
        if (
            staging_runtime.get('active')
            and staging_runtime.get('mode') == 'hardlink'
            and staging_runtime.get('protect_source_content', True)
        ):
            announce("Skipping file metadata tag updates to protect the source library during hardlink staging", "info")
            log("Skipping file metadata updates because hardlink staging is active", "info")
            return

        replacements = self.config.get('file_metadata_replacements', [])

        for file_path in Path(self.podcast.folder_path).rglob('*'):
            if file_path.suffix.lower() in ['.mp3', '.m4a']:
                try:
                    if file_path.suffix.lower() == '.mp3':
                        audio = EasyID3(file_path)
                    elif file_path.suffix.lower() == '.m4a':
                        audio = MP4(file_path)
                    else:
                        continue  # Skip unsupported formats

                    metadata_changed = False

                    for replacement in replacements:
                        fields = replacement.get('fields', [])
                        pattern = replacement.get('pattern', None)
                        repl = replacement.get('replacement', '')
                        flags = replacement.get('flags', [])
                        regex_flags = 0
                        flag_mapping = {
                            'IGNORECASE': re.IGNORECASE,
                            'MULTILINE': re.MULTILINE,
                            'DOTALL': re.DOTALL,
                            'VERBOSE': re.VERBOSE,
                            'ASCII': re.ASCII,
                        }
                        for flag in flags:
                            regex_flags |= flag_mapping.get(flag.upper(), 0)

                        for field in fields:
                            # Handle MP3 files
                            if file_path.suffix.lower() == '.mp3':
                                if field in audio:
                                    original_value = audio[field][0]
                                    new_value = re.sub(pattern, repl, original_value, flags=regex_flags).strip()
                                    if new_value != original_value:
                                        audio[field] = new_value
                                        metadata_changed = True
                                        log(f"Updated '{field}' metadata in '{file_path.name}' from '{original_value}' to '{new_value}'", "debug")
                            # Handle M4A files
                            elif file_path.suffix.lower() == '.m4a':
                                tag_map = {
                                    'title': '\xa9nam',
                                    'artist': '\xa9ART',
                                    'album': '\xa9alb',
                                    'genre': '\xa9gen',
                                    'date': '\xa9day',
                                    'comment': '\xa9cmt',
                                    'composer': '\xa9wrt',
                                    'albumartist': 'aART',
                                }
                                mp4_field = tag_map.get(field.lower())
                                if mp4_field and mp4_field in audio.tags:
                                    original_value = audio.tags[mp4_field][0]
                                    new_value = re.sub(pattern, repl, original_value, flags=regex_flags).strip()
                                    if new_value != original_value:
                                        audio.tags[mp4_field] = [new_value]
                                        metadata_changed = True
                                        log(f"Updated '{field}' metadata in '{file_path.name}' from '{original_value}' to '{new_value}'", "debug")

                    if metadata_changed:
                        audio.save()
                except ID3NoHeaderError:
                    log(f"'{file_path.name}' has no ID3 tag, nothing to update", "debug")
                except Exception as e:
                    log(f"Error processing file '{file_path.name}': {e}", "error")

    def find_unwanted_files(self):
        """
        Find and remove unwanted files from the podcast folder.
        """
        announce("Checking if there are episodes we don't want", "info")
        for file_path in Path(self.podcast.folder_path).rglob('*'):
            if file_path.is_file() and any(unwanted_file.lower() in file_path.name.lower() for unwanted_file in self.unwanted_files):
                if ask_yes_no(f"Would you like to remove '{file_path.name}'"):
                    file_path.unlink()
                    self.podcast.analyzer.remove_file(file_path)

    def pad_episode_numbers(self):
        """
        Pad episode numbers with zeros to make them consistent
        """
        pattern = self.episode_pattern()

        files_with_episodes = []

        for filename in Path(self.podcast.folder_path).rglob('*'):
            match = pattern.search(filename.name)
            if match:
                episode_number = int(match.group(3))
                files_with_episodes.append((filename, episode_number))

        if not files_with_episodes:
            log("No files with episode numbers found", "debug")
            return

        max_episode_number = max(ep_num for _, ep_num in files_with_episodes)
        num_digits = len(str(max_episode_number))

        def pad_episode_number(match):
            prefix = match.group(1)
            space = match.group(2)
            episode_number = int(match.group(3))
            padded_episode = str(episode_number).zfill(num_digits)
            return f"{prefix}{space}{padded_episode}"

        for filename, _ in files_with_episodes:
            new_filename = pattern.sub(pad_episode_number, filename.name)
            new_path = safe_rename(filename, filename.with_name(new_filename))
            if new_path != filename:
                log(f"Renamed '{filename}' to '{new_path}'", "debug")
                self.podcast.analyzer.update_file_path(filename, new_path)

    def find_files_without_episode_numbers(self):
        """
        Find files that share the same date but have no episode number.
        """
        date_pattern = re.compile(self.config.get('date_pattern', r'\b(\d{4}-\d{2}-\d{2})\b'))
        episode_pattern = self.episode_pattern()

        files_by_date = {}

        for filename in Path(self.podcast.folder_path).rglob('*'):
            date_match = date_pattern.search(filename.name)
            if date_match:
                date = date_match.group(1)

                if date not in files_by_date:
                    files_by_date[date] = []

                files_by_date[date].append(filename)

        files_without_episode_numbers = {}
        for date, files in files_by_date.items():
            if len(files) == 1:
                continue
            files_missing_episode = [
                file for file in files if not episode_pattern.search(file.name)
            ]
            if files_missing_episode:
                files_without_episode_numbers[date] = files_missing_episode

        log(f"Files without episode numbers: {files_without_episode_numbers}", "debug")

        return files_without_episode_numbers
    
    def assign_episode_numbers_from_rss(self, files_without_episode_numbers):
        """
        Assign episode numbers based on RSS feed order.
        """
        episode_titles = self.podcast.rss.get_episodes()
        episode_titles.reverse()
        filename_format = get_naming_setting(self.config, 'conflicing_dates_replacement')
        has_trailer = False
        trailer_patterns = self.config.get('trailer_patterns', [])
        trailer_regex = re.compile('|'.join([re.escape(pattern) for pattern in trailer_patterns]), re.IGNORECASE)
        # An empty pattern list compiles to a regex that matches everything.
        if trailer_patterns and episode_titles and trailer_regex.search(episode_titles[0] or ''):
            log(f"The first episode '{episode_titles[0]}' matches a trailer pattern, adjusting episode numbers -1.", "debug")
            has_trailer = True

        for date, files in files_without_episode_numbers.items():
            max_episode_number = len(episode_titles)
            num_digits = len(str(max_episode_number))

            for index, file_path in enumerate(files):
                normalized_filename = normalize_string(file_path.name)
                for episode_number, title in enumerate(episode_titles, start=1):
                    if has_trailer:
                        episode_number -= 1
                    normalized_title = normalize_string(title)
                    if normalized_title in normalized_filename:
                        padded_episode = str(episode_number).zfill(num_digits)

                        if self.date_first_naming():
                            prefix = getattr(self.podcast, "name", "")
                            clean_title = self.clean_sortable_title(file_path, date)
                        else:
                            prefix, clean_title = self.split_classic_name(file_path, date)
                        # Every placeholder is offered, so a format written for either style works.
                        new_filename = filename_format.format(
                            date=date,
                            episode=padded_episode,
                            title=clean_title,
                            prefix=prefix,
                            suffix=clean_title,
                        ) + file_path.suffix
                        new_path = safe_rename(file_path, file_path.with_name(new_filename))
                        if new_path != file_path:
                            log(f"Renamed '{file_path}' to '{new_path}'", "debug")
                            self.podcast.analyzer.update_file_path(file_path, new_path)
                        break

    def split_classic_name(self, file_path, date):
        """
        Split "Podcast Name - 2018-11-30 Title.mp3" into ("Podcast Name", "Title").
        A name without that shape gets the podcast's name as its prefix.
        """
        stem = Path(file_path).stem
        match = re.match(rf'^(.*?)\s+-\s+{re.escape(str(date))}\s+(.*)$', stem)
        if match:
            return match.group(1).strip(), match.group(2).strip()
        title = re.sub(rf'\s*\b{re.escape(str(date))}\b\s*', ' ', stem).strip(' -')
        return getattr(self.podcast, "name", ""), title or stem

    def check_numbering(self):
        """
        Check if episode numbers are present and consistent in the file names.
        """
        announce("Checking if episode numbers are present and consistent", "info")
        self.pad_episode_numbers()
        conflicting_episodes = self.find_files_without_episode_numbers()
        if conflicting_episodes:
            self.assign_episode_numbers_from_rss(conflicting_episodes)
        pattern = re.compile(get_naming_setting(self.config, 'numbered_episode_pattern'), re.IGNORECASE)
    
        files = list(Path(self.podcast.folder_path).rglob('*'))
        has_episode_number = any(pattern.match(f.name) for f in files)
        if has_episode_number:
            missing_episode_number = [f for f in files if not pattern.match(f.name)]
            if missing_episode_number:
                for f in missing_episode_number:
                    if (f.is_file() and not fnmatch.fnmatch(f.name, '*.mp3') and not fnmatch.fnmatch(f.name, '*.m4a')) or not f.is_file():
                        continue
                    episode_number = take_input(f"Episode number for '{f}' (blank skips)")
                    if episode_number:
                        date_part = self.build_file_date_lookup().get(f) or extract_date_from_filename_text(f.name)
                        if not date_part:
                            log(f"Could not determine date for '{f.name}', skipping manual numbering rename", "warning")
                            continue
                        if self.date_first_naming():
                            title = self.clean_sortable_title(f, date_part)
                            new_filename = f"{date_part} Ep. {episode_number} - {title}{f.suffix}"
                        else:
                            prefix, title = self.split_classic_name(f, date_part)
                            new_filename = f"{prefix} - {date_part} {episode_number}. {title}{f.suffix}"
                        new_filepath = safe_rename(f, f.with_name(new_filename))
                        if new_filepath != f:
                            self.podcast.analyzer.update_file_path(f, new_filepath)

    def check_split(self):
        """
        Check if the podcast is active, and if it is and spans multiple years,
        split it into multiple folders based on the split mode.
        
        If split is "last_full_year", split into a "--CURRENT--" folder for the current year.
        If split is "yearly", create one folder per year with the year appended inside parentheses.
        """
        if self.podcast.completed:
            log("Skipping split check, podcast is marked as complete", "debug")
            return None

        split_years = self.get_split_years()
        if not split_years:
            log("Skipping split check, podcast does not span multiple years", "debug")
            return None
        start_year, last_year, current_year = split_years

        split = self.config.get('split', False)
        if not split:
            split = self.suggest_split_mode(start_year, last_year, current_year)
            if not split:
                log("Skipping split check, split is false", "debug")
                return None
        self.podcast.split_mode = split

        if split == "last_full_year":
            current_folder = self.podcast.folder_path.parent / f"{self.podcast.name} --CURRENT--"

            # A folder that already is the "--CURRENT--" folder cannot be split into itself.
            if current_folder == self.podcast.folder_path:
                log("Skipping split check, the folder is already the --CURRENT-- folder", "debug")
                return None

            if current_folder.exists():
                log(f"Current year folder '{current_folder}' already exists", "debug")
                if self.config.get('_staging_runtime', {}).get('active') and is_bulldozer_owned(current_folder):
                    # Left over from an earlier staged run: start it again from
                    # scratch rather than mixing raw files with organized ones.
                    if not self.prepare_split_target(current_folder):
                        return None
                elif not ask_yes_no(f"'{current_folder.name}' already exists, proceed with split anyway?"):
                    log("Skipping split check, user chose not to proceed - folder exists", "debug")
                    return None

            if not current_folder.exists():
                current_folder.mkdir()
                self.claim_split_folder(current_folder)

            self.move_year_files(current_year, current_folder)

            self.duplicate_metadata(current_folder)
            reset_yes_to_all()  # Reset "yes to all" flag after file overwrite section
            announce(f"Podcast split into two folders, current year is in folder appended with --CURRENT--", "info")
            split_folder_paths = [self.podcast.folder_path, current_folder]

        elif split == "yearly":
            new_name = f"{self.podcast.name} ({start_year})"
            new_folder_path = self.podcast.folder_path.parent / new_name
            # A folder that is already called "<name> (<start year>)" is its own
            # first-year target: replacing it would delete the source.
            if new_folder_path != self.podcast.folder_path:
                if not self.prepare_split_target(new_folder_path):
                    return None
                was_owned = is_bulldozer_owned(self.podcast.folder_path)
                unmark_bulldozer_owned(self.podcast.folder_path)
                self.podcast.folder_path.rename(new_folder_path)
                self.podcast.folder_path = new_folder_path
                if was_owned:
                    mark_bulldozer_owned(new_folder_path)
                log(f"Renamed original folder to '{new_name}'", "debug")

                self.podcast.analyze_files()

            # Only years that actually have episodes get a folder; a gap year
            # would otherwise produce an empty folder that cannot be processed.
            years_with_files = self.get_years_with_files()
            split_folder_paths = [self.podcast.folder_path]
            for year in range(start_year + 1, last_year + 1):
                if year not in years_with_files:
                    log(f"No episodes found for {year}, not creating a folder for it", "debug")
                    continue
                year_folder = self.podcast.folder_path.parent / f"{self.podcast.name} ({year})"

                if not self.prepare_split_target(year_folder):
                    announce(
                        f"Leaving the {year} episodes in '{self.podcast.folder_path.name}' because '{year_folder.name}' was kept",
                        "warning",
                    )
                    continue

                year_folder.mkdir()
                self.claim_split_folder(year_folder)
                self.move_year_files(year, year_folder)
                split_folder_paths.append(year_folder)

            announce(f"Podcast split into folder for year {start_year}", "info")

            reset_yes_to_all()  # Reset "yes to all" flag after file overwrite section
            for year_folder in split_folder_paths[1:]:
                self.duplicate_metadata(year_folder)
                announce(f"Podcast split into folder {year_folder.name}", "info")

        else:
            log(f"Unknown split mode '{split}', skipping split", "warning")
            return None

        self.podcast.split_folder_paths = split_folder_paths
        return split_folder_paths

    def get_years_with_files(self):
        years = set()
        for date, files in self.podcast.analyzer.file_dates.items():
            if not files:
                continue
            try:
                years.add(int(str(date)[:4]))
            except ValueError:
                continue
        return years

    def move_year_files(self, year, target_folder):
        """
        Move every analyzed file dated in the given year into the target folder.
        """
        for date, year_list in self.podcast.analyzer.file_dates.items():
            try:
                file_year = int(str(date)[:4])
            except ValueError:
                continue  # "Unknown" dates stay where they are
            if file_year != year:
                continue
            for file_path in year_list[:]:
                if not file_path.exists():
                    log(f"File '{file_path}' does not exist", "debug")
                    continue
                new_path = target_folder / file_path.name
                if new_path.resolve() == file_path.resolve():
                    continue  # already where it belongs; deleting the "existing" file would delete this one
                if new_path.exists():
                    log(f"File '{new_path}' already exists", "debug")
                    if not ask_yes_no(f"'{new_path.name}' already exists, overwrite?", allow_all=True):
                        log("Skipping file", "debug")
                        continue
                    log("Deleting file", "debug")
                    new_path.unlink()

                file_path.rename(new_path)
                log(f"Moved '{file_path}' to '{new_path}'", "debug")
                self.podcast.analyzer.remove_file(file_path)

    def claim_split_folder(self, folder_path):
        """
        Record that a split folder inside an active staging tree was created by
        Bulldozer, so a later run may replace it without asking.
        """
        if self.config.get('_staging_runtime', {}).get('active'):
            mark_bulldozer_owned(folder_path)

    def get_split_years(self):
        """
        Return split year context for active multi-year podcasts.

        :return: Tuple of (start_year, last_year, current_year) or None when split is not relevant.
        """
        earliest_year = getattr(self.podcast.analyzer, 'earliest_year', None)
        last_episode_date = getattr(self.podcast.analyzer, 'last_episode_date', None)
        if not earliest_year or not last_episode_date:
            return None

        try:
            start_year = int(earliest_year)
            last_year = int(last_episode_date[:4])
        except (TypeError, ValueError):
            log("Skipping split check, could not parse episode years", "debug")
            return None

        current_year = get_current_year()
        if start_year == last_year or last_year != current_year:
            return None

        return start_year, last_year, current_year

    def suggest_split_mode(self, start_year, last_year, current_year):
        """
        Offer an interactive split suggestion when split is disabled but relevant.

        :param start_year: Earliest year in the analyzed files.
        :param last_year: Latest year in the analyzed files.
        :param current_year: The current year.
        :return: Selected split mode or False when skipped/unavailable.
        """
        if not is_interactive_terminal():
            log("Skipping split suggestion, not running interactively", "debug")
            return False

        runtime_config = self.config.get('_runtime', {})
        automation_active = any(
            [
                runtime_config.get('upload_requested', False),
                runtime_config.get('upload_dry_run', False),
                self.config.get('upload', {}).get('active', False),
                self.config.get('client', {}).get('active', False),
            ]
        )
        default_mode = "yearly" if automation_active else "skip"

        selection = choose_option(
            f"'{self.podcast.name}' spans {start_year} to {last_year} and looks active. Would you like to split it?",
            {
                "skip": "Keep the folder as-is",
                "last_full_year": f"Move {current_year} episodes into '{self.podcast.name} --CURRENT--'",
                "yearly": "Create one folder per year",
            },
            default=default_mode,
        )
        if selection == "skip":
            log("Skipping split check, user chose not to split", "debug")
            return False

        announce(f"Using split mode: {selection}", "info")
        return selection
    
    def duplicate_metadata(self, new_folder):
        self.podcast.metadata.duplicate(new_folder)
        self.podcast.image.duplicate(new_folder)
        self.podcast.rss.duplicate(new_folder)

    def prepare_split_target(self, folder_path):
        if not folder_path.exists():
            return True

        log(f"Split target '{folder_path}' already exists", "debug")
        staging_runtime = self.config.get('_staging_runtime', {})
        staging_config = self.config.get('staging', {})
        # Only folders Bulldozer staged itself are replaced without asking. The
        # staging root is often the torrent client's save path, which also holds
        # data Bulldozer has never seen.
        # Staging can be active without 'staging.active' (uploads always stage).
        auto_replace = (
            staging_runtime.get('active')
            and staging_config.get('overwrite', True)
            and is_bulldozer_owned(folder_path)
        )
        if not auto_replace:
            if not ask_yes_no(f"'{folder_path.name}' already exists, replace it for this split?"):
                log("Skipping split target replacement at user request", "debug")
                return False

        shutil.rmtree(folder_path)
        unmark_bulldozer_owned(folder_path)
        log(f"Removed existing split target '{folder_path}'", "debug")
        return True

    def organize_files(self, skip_split=False):
        """
        Organize the episode files in the podcast folder.
        """
        if not skip_split:
            self.check_split()
        self.rename_folder()
        with spinner("Organizing episode files") as spin:
            self.rename_files()
            spin.ok("✔")
        
        # Run mediainfo on renamed files if enabled
        if self.config.get('include_mediainfo', True):
            self.podcast.analyzer.run_mediainfo()

        self.find_unwanted_files()
        self.check_numbering()
        self.update_file_metadata()

    def rename_folder(self):
        """
        Rename the podcast folder based on the podcast name and date information.
        """
        if not self.config.get('rename_folder', True):
            return

        if '(' in self.podcast.folder_path.name:
            return

        date_format_short = self.config.get('date_format_short', '%Y-%m-%d')
        date_format_long = self.config.get('date_format_long', '%B %d %Y')
        completed_threshold_days = self.config.get('completed_threshold_days', 365)

        # Get date strings and handle None or "Unknown"
        start_year_str = str(self.podcast.analyzer.earliest_year) if self.podcast.analyzer.earliest_year else "Unknown"
        real_start_year_str = str(self.podcast.analyzer.real_first_episode_date)[:4] if self.podcast.analyzer.real_first_episode_date else "Unknown"
        first_episode_date_str = format_last_date(self.podcast.analyzer.first_episode_date, date_format_long) if self.podcast.analyzer.first_episode_date and self.podcast.analyzer.first_episode_date != "Unknown" else "Unknown"
        last_episode_date_str = format_last_date(self.podcast.analyzer.last_episode_date, date_format_long) if self.podcast.analyzer.last_episode_date and self.podcast.analyzer.last_episode_date != "Unknown" else "Unknown"

        # Initialize datetime objects
        last_episode_date_dt = None
        real_last_episode_date_dt = None

        # Safely parse last_episode_date
        if self.podcast.analyzer.last_episode_date and self.podcast.analyzer.last_episode_date != "Unknown":
            try:
                last_episode_date_dt = datetime.strptime(self.podcast.analyzer.last_episode_date, date_format_short)
            except ValueError:
                log(f"Invalid last_episode_date format: {self.podcast.analyzer.last_episode_date}", "warning")
                last_episode_date_dt = None

        # Safely parse real_last_episode_date
        if self.podcast.analyzer.real_last_episode_date and self.podcast.analyzer.real_last_episode_date != "Unknown":
            try:
                real_last_episode_date_dt = datetime.strptime(self.podcast.analyzer.real_last_episode_date, date_format_short)
            except ValueError:
                log(f"Invalid real_last_episode_date format: {self.podcast.analyzer.real_last_episode_date}", "warning")
                real_last_episode_date_dt = None

        last_year_str = str(last_episode_date_dt.year) if last_episode_date_dt else "Unknown"
        new_folder_name = None

        # Decision logic for renaming the folder
        if real_last_episode_date_dt and last_episode_date_dt and real_last_episode_date_dt != last_episode_date_dt:
            prompt_name = f"{self.podcast.name} ({start_year_str}-{last_year_str})"
            if ask_yes_no(f'Would you like to rename the folder to {prompt_name}?'):
                new_folder_name = prompt_name

        if not new_folder_name and start_year_str != real_start_year_str and first_episode_date_str != "Unknown" and last_episode_date_str != "Unknown":
            prompt_name = f"{self.podcast.name} ({first_episode_date_str}-{last_episode_date_str})"
            if ask_yes_no(f'Would you like to rename the folder to {prompt_name}?'):
                new_folder_name = prompt_name

        if not new_folder_name and last_episode_date_dt and (datetime.now() - last_episode_date_dt > timedelta(days=completed_threshold_days)):
            prompt_name = f"{self.podcast.name} (Complete)"
            if ask_yes_no(f'Would you like to rename the folder to {prompt_name}?'):
                new_folder_name = prompt_name
                self.podcast.completed = True

        if not new_folder_name and start_year_str != "Unknown" and last_episode_date_str != "Unknown":
            prompt_name = f"{self.podcast.name} ({start_year_str}-{last_episode_date_str})"
            if ask_yes_no(f'Would you like to rename the folder to {prompt_name}?'):
                new_folder_name = prompt_name

        if not new_folder_name:
            custom_name = take_input(f'Enter a custom name for the folder (blank skips): ')
            if custom_name:
                new_folder_name = custom_name

        if new_folder_name:
            new_folder_path = self.podcast.folder_path.parent / new_folder_name
            log(f"Renaming folder '{self.podcast.folder_path}' to '{new_folder_path}'", "debug")
            
            # Check if target folder already exists
            if new_folder_path.exists() and new_folder_path.is_dir():
                if ask_yes_no(f"Directory {new_folder_path} already exists. Would you like to delete it?"):
                    shutil.rmtree(new_folder_path)
                    log(f"Deleted existing directory: {new_folder_path}", "info")
                else:
                    log(f"Skipping rename - target directory {new_folder_path} exists", "warning")
                    return
            
            self.podcast.folder_path.rename(new_folder_path)
            record_folder_rename(self.config, self.podcast.folder_path, new_folder_path)
            self.podcast.folder_path = new_folder_path

        return
