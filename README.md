# Bulldozer

Bulldozer is a script designed to automate the process of downloading, organizing, analyzing, and creating torrents for podcasts. It's highly customizable, as pretty much everything you might be interested in changing is defined in the configuration file.

## Features

- Download podcast episodes using RSS feeds
- Check for duplicate episodes using tracker API
- Organize and analyze downloaded files
- Generate reports based on the downloaded content
- Data fetching from the Podchaser and Podcastindex API
- Data fetching from Podnews
- Automatic RSS censoring for matching premium sources
- Optional local database with metadata for improved flexibility
- Option to split active podcasts on current year or yearly, with an interactive suggestion when relevant
- Partial download of feed using --match-titles
- Torrent file creation with piece size calculation
- Optional UNIT3D web upload with Netscape cookie auth, image preprocessing, and tracker-torrent download
- Optional qBittorrent injection after upload
- Optional staging for local-folder runs using hardlinks or copies

## Requirements

- Python 3.12.0+
- Required Python packages (listed in `requirements.txt`)
- mktorrent
- ffmpeg

### Optional Requirements
- mediainfo

## Installation

1. Clone the repository:
    ```sh
    git clone git@github.com:lewler/bulldozer.git
    cd bulldozer
    ```

2. Install the required Python packages:
    ```sh
    pip install -r requirements.txt
    ```

3. Install additional dependencies:
    ```sh
    sudo apt-get install libwebp-dev libavif-dev
    ```

4. Install podcast-dl:
    ```sh
    curl -L "$(curl -s https://api.github.com/repos/lightpohl/podcast-dl/releases/latest | yq -r '.assets[] | select(.name | test("linux-x64$")) | .browser_download_url')" -o ~/.local/bin/podcast-dl && chmod +x ~/.local/bin/podcast-dl
    ```

5. Create your own config file, and add the things you need to override:
    ```sh
    touch config.yaml
    ```

6. If you want to use the Podchaser API you will need a token, which is free up to 25k points per month.

## Configuration

Edit the `config.yaml` file to set up your preferences and API keys. The configuration file includes pretty much all settings that are needed to customize the behavior of the script. The settings most users need to change are at the top of the configuration file. The file has comments, and it's hopefully easy enough to understand what everything does.

Note that you do not need to copy the entire file, and you do not need to add values that you don't need to change. This approach means less work when new things are added to `config.default.yaml`.

### UNIT3D Upload Configuration

Bulldozer can now submit completed podcast uploads directly to a UNIT3D tracker by using the normal web upload form. The upload stage is optional and disabled by default.

Example override:

```yaml
upload:
  active: true
  backend: unit3d_web
  base_url: https://tracker.org
  cookie_file: data/cookies/TRA.txt
  download_uploaded_torrent: true

client:
  active: true
  backend: qbittorrent
  url: http://127.0.0.1:8080
  save_path: /data/torrents/podcasts
  category: grind
  tags:
    - grind
```

Notes:
- Export the tracker session cookies in Netscape `cookies.txt` format.
- Tracker category, type, anonymity, personal release, ads-removed, and extra keywords are resolved at runtime during the upload flow.
- For no-meta trackers, the uploader will require a square cover JPG and a 16:9 banner JPG unless `upload.require_images` is disabled.
- After a successful upload, Bulldozer can download the tracker-returned `.torrent` file separately so you can seed with the tracker version.
- qBittorrent injection uses `client.save_path` when set, otherwise the parent of the processed folder, so qBittorrent can recheck and seed the existing data. `client.save_path` must be the place qBittorrent sees the prepared folder in (it only differs from Bulldozer's own path when qBittorrent runs in a container with a different mount point). When the two differ Bulldozer warns and always lets qBittorrent recheck, even with `client.skip_checking: true`.
- RSS feed URLs (from the feed itself, Podchaser or Podcast Index) are not added to the report links or the tracker description unless you set `publish_feed_url: true`. Custom templates receive the setting as `publish_feed_url`. Leave it off for private or premium feeds: their URL contains your personal token.
- If the upload succeeds but the tracker's `.torrent` cannot be downloaded afterwards, the upload still counts as done (it is not retried) and client injection is skipped; download the torrent from the tracker and rerun.
- A finished upload is remembered so a rerun does not upload the same folder twice: yearly split runs keep this in their split-state file, any other folder gets a small hidden `.<folder name>.bulldozer-state.json` next to it (for a staged folder: in the staging root, under the name it was staged as). Delete that file, or choose to redo the upload when asked, to upload again. If the files have changed since the upload you get a warning; nothing is uploaded a second time on its own.
- qBittorrent credentials can be set in `client.username` / `client.password` or provided via `QBITTORRENT_USERNAME` / `QBITTORRENT_PASSWORD` or `QBT_USER` / `QBT_PASS`.
- Interactive upload runs default the create-torrent and upload-confirmation prompts to yes so you can step through the flow with Enter.

### Local Folder Staging

When you point Bulldozer at an existing local podcast folder, Bulldozer normally organizes that folder in place. If upload or qBittorrent injection is enabled, staging is the safe way to preserve your library while still producing a tracker-shaped working tree that qBittorrent can seed.

Example override:

```yaml
staging:
  active: true
  path: /data/torrents/podcasts
  mode: hardlink
```

`staging.path` and `client.save_path` should point at the same folder, on the same filesystem as your library when using `hardlink` mode.

Notes:
- `staging.mode: hardlink` creates a seedable working tree without duplicating the underlying media data.
- If `staging.path` is not set and `client.save_path` is set, Bulldozer stages directly into that save path so qBittorrent can seed the prepared tree without an extra hidden staging root.
- If neither `staging.path` nor `client.save_path` is set and staging is forced by upload or client injection, Bulldozer stages into a sibling `.bulldozer-staging` folder next to the source input.
- qBittorrent injection uses the staged folder, so the returned tracker torrent sees the same layout Bulldozer uploaded.
- Hardlink staging skips in-place audio tag rewrites by default so the source library is not modified through shared inodes.
- `staging.overwrite: true` replaces a folder that an earlier Bulldozer run staged under the same name. Bulldozer marks the folders it stages with a hidden `.<name>.bulldozer-staged` file next to them; a folder without that marker is never deleted without asking first (and never when running non-interactively). The marker is tied to the folder it was written for, so it does not carry over to a different folder that later gets the same name.
- In `hardlink` mode only audio files are hardlinked. RSS, metadata and image files are copied, so editing or censoring them in the staged tree leaves your library untouched.
- A staged tree is rebuilt from the source on every run, and reports or torrents left by an earlier run are only reused while they still match the files: add an episode to the source and the next run reorganizes, and recreates the torrent.
- When an active podcast spans multiple years and `split: false`, interactive upload/client runs suggest splitting automatically and default to `yearly` so a single root-folder run can queue one upload per year.
- Yearly split runs now persist a small split-state file in the staging root so rerunning the same root-folder command can skip years that already uploaded successfully and continue from the next unfinished year.
- If that split-state file does not exist yet but earlier yearly uploads already produced tracker-returned `.tracker.torrent` files, Bulldozer now backfills completion state from those artifacts on the first rerun and resumes instead of restarting from year one.
- During a yearly upload run, the last selected tracker category, type, anonymity, personal-release, ads-removed, and extra-keyword answers become the defaults for the next year in the same queue; resumed yearly runs restore those defaults from the saved split state.
- After the first successful year in an interactive yearly upload queue, Bulldozer now asks once whether to automatically apply that year's choices to the remaining years. If you say yes, the later years reuse those choices and continue through torrent creation, upload, and client injection without re-asking the same prompts.
- Yearly reruns are now step-aware instead of all-or-nothing: Bulldozer announces which steps already happened for each year, defaults redo prompts to `no`, and only falls back into the natural flow for the missing steps.
- The processing/rename pass is now part of that rerun state too, so yearly reruns can explicitly redo file organization before regenerating the report, torrent, upload, or client injection.
- The normal rerun UX now collapses that into a single per-year choice: `skip`, `redo_all`, or `select`, so you are not forced through five separate yes/no questions just to rerun one year.
- If a saved yearly split state exists but some year folders are missing from the staging root, Bulldozer now detects that mismatch up front and offers to rebuild the missing yearly folders from the source folder instead of silently queuing only the one remaining year.
- qBittorrent presence checks now use the torrent infohash, so reruns can tell you when a tracker torrent is already in the client instead of blindly reinjecting it.
- The title helper now formats current incomplete same-year slices as `YYYY Month - Month YYYY`, for example `Wine About It [2026 January - March 2026/M4A - 192kbps]`.
- Episode files keep the `Podcast Name - 2018-11-30 Title.mp3` names by default. Set `file_naming: date_first` for sortable names without the podcast name, for example `2018-11-30 JIBO IS DEAD!!.mp3` or `2018-12-21 Ep. 01 - Bent iPad Pros.mp3`. With that setting, folders organized with the default names are renamed when Bulldozer processes them again, which changes the file names inside their existing torrents.
- With `file_naming: date_first`: a leading episode marker (`Ep. 07 - Title`, `Episode 5: Title`) is dropped when the date is unique and kept as `Ep. NN - ` when several episodes share the broadcast date. Words and numbers inside the title itself (`Part 2`, `Episode 1 Review`) are left alone, and the podcast name is only removed when it is a separate prefix or suffix (`Show - Title`).
- A rename never replaces another file: if two episodes would end up with the same name, the second keeps its current name and a warning is shown.

## Upgrading

### Upgrading to 0.7.6

- `upload.base_url` no longer has a default: set it to your tracker's address in `config.yaml` before uploading.
- The default `upload.cookie_file` is now `data/cookies/tracker.txt`; a path set in your own `config.yaml` is unaffected.
- The alternative name template was renamed to `name-unit3d`. If your config sets `name_template_file` to its old name, change it to `name-unit3d`.

### Upgrading to 0.7.5

- Episode file names are unchanged by default. The new date-first names (`YYYY-MM-DD Title.ext`) are opt-in through `file_naming: date_first`. `podcast_dl.episode_template`, `numbered_episode_pattern` and `conflicing_dates_replacement` can now be left empty to follow that setting; values you already have in `config.yaml` keep working.
- The duplicate check now only runs when `dupecheck: true` is set. Before, it ran whenever `api_key` and `dupecheck_url` were filled in.
- `requirements.txt` is pinned. Run `pip install -r requirements.txt` after pulling.
- Declining to continue after the duplicate check no longer deletes a local folder you pointed Bulldozer at; only its own download folder is removed.

Upgrading should be fairly simple, but if you're jumping versions it might get messy. In that case, do a fresh install and copy your settings over. To upgrade do the following:

1. Update the codebase
    ```sh
    git pull
    ````

2. Make sure requirements are up-to-date
    ```sh
     pip install -r requirements.txt
    ```

3. Run the config checker to see if your config is outdated
    ```sh
    python bulldozer --check-config
    ```
    The config checker will let you know if there are settings in your config that are outdated (ie, the don't exist in the default config).


## Usage

### Command Line Interface

Run the script using the command line interface:

```sh
python bulldozer <input>
```
`<input>`: RSS feed URL, directory path, local RSS file path, or name to dupecheck.

Note that if your on Linux, you should be able to run the script in this way:
```sh
chmod +x bulldozer
./bulldozer <input>
```

### Options
- `--censor-rss`: Make sure the RSS feed is censored.
- `--report-only`: Only check the files.
- `--download-only`: Only downloads the files.
- `--refresh`: Don't use the data in the database.
- `--check-files`: Only check the files.
- `--dupecheck`: Search the API for <input>.
- `--make-torrent`: Only create a torrent file.
- `--check-config`: Check if user config is valid.
- `--log-level`: Set the logging level (e.g., DEBUG, INFO, WARNING, ERROR, CRITICAL).
- `--search-term`: Use <input> as search term instead of podcast name.
- `--name`: Use <input> as the podcast name.
- `--match-titles`: Will only keep episodes matching <input> in the feed.
- `--after`: Will only keep episodes released after <input> in the feed (YYYY-MM-DD).
- `--before`: Will only keep episodes released before <input> in the feed (YYYY-MM-DD).
- `--latest-episode-only`: Will only keep the newest episode in the feed.
- `--threads`: Overrides the setting in config.yaml for the number of threads podcast-dl uses.
- `--upload`: Runs the configured upload backend after torrent creation.
- `--upload-dry-run`: Validates auth, title, keywords, images, and the prepared UNIT3D payload without submitting.

## Running With Docker

Docker should allow you to run bulldozer on mac or without installing all the native dependencies. This is a quick guide assuming you're new to docker. 

To get started, first install [Docker Desktop](https://www.docker.com/products/docker-desktop/)

To run interactively, you'll want to construct a command like this: 

```
docker run --pull always -it --rm -v ./config.yaml:/usr/bulldozer/config.yaml -v ~/temp_podcasts/:/output/podcasts/ ghcr.io/lewler/bulldozer:main /bin/bash
```
Explanation: 
- [`--pull always`](https://docs.docker.com/reference/cli/docker/container/run/#pull) tries to pull updates to the image. 
- `-it` and `/bin/bash` in the command drop you into a shell inside the container. This is useful because bulldozer requires interaction. If you leave these off, the default command will validate your config. 
- [`--rm`](https://docs.docker.com/reference/cli/docker/container/run/#rm) automatically cleans up the container when it exits. This is a good default or docker has a habit of filling up your hard drive.
- [`-v`](https://docs.docker.com/reference/cli/docker/container/run/#volume) mounts the volume following the pattern `/path/on/your/computer/:/path/on/container/`.
    - `/path/to/config.yaml:/usr/bulldozer/config.yaml` is required in order to pass your local bulldozer config.
    - `~/temp_podcasts/:/output/podcasts/` can be whatever you want. Note: the path you specify in your config is the path in the container not the host!
- `ghcr.io/lewler/bulldozer:main` is the name for the image. `main` will automatically update when new versions are pushed to the main branch on github. The short commit sha should also work as a tag.

For Mac users: You can probably get it to run with `--platform linux/x86_64` in the `docker run` command using docker desktop for mac (I tested it once). 


## Project Structure

- bulldozer: Main script
- classes/: Contains various classes used in the project.
  - apis/: Contains classes to interact with various apis.
    - podcastindex.py: Interacts with the Podcastindex API
    - podchaser.py: Interacts with the Podchaser API
  - scrapers/: Contains classes to scrape websites.
    - podnews.py: Scrapes data from Podnews.
  - cache.py: Handles the caching.
  - data_formatter.py: Methods for transforming data.
  - database.py: Handles the database logic.
  - dupe_checker.py: Checks for duplicates.
  - file_analyzer.py: Analyzes downloaded files.
  - file_organizer.py: Organizes downloaded files.
  - podcast_image.py: Handles podcast image processing.
  - podcast_metadata.py: Manages podcast metadata.
  - podcast.py: Represents a podcast and its metadata.
  - report_template.py: Templates for generating reports.
  - report.py: Generates reports based on downloaded content.
  - rss.py: Handles RSS feed operations.
  - torrent_creator.py: Creates torrent files.
  - utils.py: Utility functions.
- logs/: Contains log files.
- config.example.yaml: Example configuration file.
- requirements.txt: List of required Python packages.

## License

This project is licensed under the MIT License. See the LICENSE file for details.

## Contributing

Contributions are welcome! Please open an issue or submit a pull request for any changes.

To run the tests:

```sh
pip install -r requirements-dev.txt
python -m pytest
```

## Acknowledgements

- [Jinja2](https://pypi.org/project/Jinja2/) for templating.
- [PyYAML](https://pypi.org/project/PyYAML/) for YAML parsing.
- [Pillow](https://pypi.org/project/pillow/) for image processing.
- [yaspin](https://pypi.org/project/yaspin/) for terminal spinners.
- [mutagen](https://pypi.org/project/mutagen/) for audio metadata handling.
- [titlecase](https://pypi.org/project/titlecase/) for title casing.
- [Podchaser API](https://api-docs.podchaser.com/docs/overview) for additional metadata.
- [Podcastindex API](https://podcastindex.org) for additional metadata.
- [Podnews](https://podnews.net) for additional metadata.
- [TinyDB](https://pypi.org/project/tinydb/) for database support.
