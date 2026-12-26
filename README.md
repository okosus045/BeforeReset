# BeforeReset

**Preview 0.1.0** — [Download the complete source tree (ZIP)](BeforeReset-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


[Русский](README.ru.md)

**Before you erase a computer or move to a new one, verify the files you already backed up.** BeforeReset reads explicitly selected source/backup folder pairs, streams SHA-256 checksums, and reports what matches, what is missing, what differs, and what could not be established. It does not erase, copy, reset, repair or upload anything.

## Desktop app

Requires Python 3.10+ and Tk (included by standard Windows Python installations; Linux may require its distribution's Tk package).

```sh
python gui.py
```

1. Select an original folder (for example Documents) and the corresponding folder on your backup drive. Select folders, not the entire drive root.
2. Add multiple folder pairs if needed, then select **Audit backups**.
3. Review the matching count, issues, uncertainty and same-volume warnings. Filter results, select a row for details, and cancel at any time. The manual pre-reset checklist covers documents, media, game saves, browser bookmarks, applications and access recovery.
4. Optionally export a report or the selected pair's manifest to a local file outside the audited folders. Filenames and hashes may be private; review before sharing.

## CLI (standard library only)

Compare current files with a corresponding backup:

```sh
python beforereset.py audit --pair ./Documents /media/backup/Documents --pair ./Pictures /media/backup/Pictures --report audit.json
```

Save a manifest before moving or resetting a device, then verify the backup against the manifest:

```sh
python beforereset.py snapshot --source ./Documents --output documents.manifest.json
python beforereset.py verify --manifest documents.manifest.json --backup /media/backup/Documents
python beforereset.py checklist
```

The manifest is a **point-in-time snapshot**, not proof that your current source hasn't changed. The `verify` command compares it against a selected backup folder and never interprets manifest paths as filesystem destinations. Existing export files are not overwritten. Move exports outside the compared folders.

Exit code `0`: all selected source file entries were verified (or complete manifest written); `1`: incomplete verification; `2`: invalid inputs/setup/export error; `130`: cancelled by keyboard interrupt. A zero exit code does **not** mean it is safe to reset your device; inspect volume warnings and the manual checklist.

## Results and limitations

- **Verified** — current source and corresponding backup regular-file size/SHA-256 match.
- **Missing / mismatched** — no matching path or bytes differ. Backup-only names are listed as **extra** without unnecessarily hashing their contents.
- **Unreadable / uncertain** — an inaccessible file/directory, a changed file during hashing, link, different filesystem, detected offline placeholder, or shared file identity. They are never represented as verified.
- **Excluded** — conservatively skips known credential filenames/directories and browser profiles without opening their contents, even if they happen to contain non-secret files. This is not exhaustive secret detection. Export bookmarks, app data and other non-secret material with the appropriate app. Never point the utility at unknown credential stores.
- The comparison uses exact relative paths, including case. Empty directories, metadata, alternate data streams, ACLs and application-level database consistency are not verified. Close apps writing to the source before auditing; traversed directory metadata is rechecked, including the source after the backup scan, but concurrent changes can evade metadata detection. This is not an atomic filesystem snapshot.
- A same-volume warning means the backup is on the same filesystem/volume. Separate volumes may still be on the same physical drive. Use a genuinely independent backup drive and open samples after restoring to a safe test location. No reset safety guarantee is made.
- Only regular files in chosen folders are hashed in 1 MiB blocks. Symbolic links, junctions/reparse points, detected Windows offline/cloud placeholders and separate mounted filesystems are not traversed. Other cloud providers may expose placeholders as ordinary files; avoid auditing cloud-only data until independently copied. Cancellation occurs between files/blocks, but a blocked OS read may take time to return. No telemetry or automatic reports.

## Tests

```sh
python -m unittest discover -s tests -v
```

26 tests: Linux/Python 3.12 **25 passed**, one native window test skipped because the cloud runtime has no display. Real CLI entry points and synthetic file fixtures were tested (SHA-256, corruption, missing files, extra contents not read, credential exclusion, symlinks, hardlinks, file changes, cancellation, manifests, path protections). Native GUI rendering and Windows/macOS have not been verified here; a CI matrix is included.

MIT license.
