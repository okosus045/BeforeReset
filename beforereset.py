#!/usr/bin/env python3
"""Read-only checksum audit of explicitly chosen backup folders."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import threading
from typing import Callable, Optional

VERSION = '0.1.0'
BLOCK_SIZE = 1024 * 1024
FORMAT = 'beforereset-manifest-1'
# Known credential stores are deliberately not even opened. This is not exhaustive.
SENSITIVE_NAMES = frozenset({'.ssh', '.gnupg', '.aws', '.azure', '.kube', '.password-store', '.env',
    'login data', 'login data for account', 'cookies', 'cookies.sqlite', 'logins.json', 'key4.db',
    'key3.db', 'web data', 'local state', 'credentials', 'credential', 'credentials.json', 'tokens.json',
    'master password', 'secrets.json', 'secrets.yaml', 'secrets.yml', 'passwords.csv',
    'wallet.dat', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa', 'user data', 'profiles', 'tdata',
    'keyrings', 'keychains', 'credential manager', 'network', 'session storage', 'local storage',
    'google-chrome', 'chromium', 'brave-browser', 'microsoft-edge', 'firefox'})
SENSITIVE_SUFFIXES = ('.pem', '.key', '.p12', '.pfx', '.kdbx', '.jks', '.ppk')
CHECKLIST = [
    ('Desktop and documents', 'Select folders that hold your documents, downloads and school/work files.'),
    ('Photo and video', 'Check local and camera folders. Cloud-only placeholders are not independent backups.'),
    ('Game saves', 'Locate local saves and settings manually; check game-specific cloud sync separately.'),
    ('Browser', 'Export bookmarks with the browser itself. This tool skips known browser profile and credential stores.'),
    ('Accounts and recovery', 'Check access and recovery methods manually. Never put passwords or recovery codes into a public report.'),
    ('Other applications', 'Use each app’s supported export for important data; verify the exported files.'),
    ('Independent copy', 'Use a separate physical drive, disconnect it after checking, and open sample restored files. A checksum match is not a restore rehearsal.'),
]


class Cancelled(Exception):
    pass


@dataclass
class Record:
    path: str
    state: str
    size: Optional[int] = None
    sha256: Optional[str] = None
    detail: str = ''
    identity: Optional[tuple[int,int]] = None

    def to_manifest(self) -> dict:
        return {'path': self.path, 'state': self.state, 'size': self.size,
                'sha256': self.sha256, 'detail': self.detail}


def sensitive(name: str) -> bool:
    folded = name.casefold()
    return folded in SENSITIVE_NAMES or folded.startswith('.env.') or folded.endswith(SENSITIVE_SUFFIXES)


def reparse(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, 'st_file_attributes', 0) & 0x400)


def offline_placeholder(st: os.stat_result) -> bool:
    # Windows OFFLINE / RECALL_ON_OPEN / RECALL_ON_DATA_ACCESS: avoid triggering hydration.
    return bool(getattr(st, 'st_file_attributes', 0) & (0x1000 | 0x40000 | 0x400000))


def root_path(path: Path) -> Path:
    path = path.expanduser().absolute()
    if not path.is_dir():
        raise ValueError('Select an existing folder.')
    if reparse(path.lstat()) or offline_placeholder(path.lstat()):
        raise ValueError('Selected folder cannot be a symbolic link, junction or offline placeholder.')
    resolved = path.resolve()
    if resolved == Path(resolved.anchor):
        raise ValueError('Select specific data folders, not the entire system/drive root.')
    if any(sensitive(part) for part in resolved.parts[1:]):
        raise ValueError('Known credential or browser-profile folder excluded. Export non-secret data using the app first.')
    return resolved


def overlapping(a: Path, b: Path) -> bool:
    try:
        common = os.path.commonpath([os.path.normcase(str(a)), os.path.normcase(str(b))])
    except ValueError:
        return False
    return common in (os.path.normcase(str(a)), os.path.normcase(str(b)))


def check_cancel(cancel: Optional[threading.Event]):
    if cancel is not None and cancel.is_set():
        raise Cancelled('Audit cancelled')


def signature(st: os.stat_result) -> tuple:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def safe_hash(path: Path, initial: os.stat_result, cancel=None) -> tuple[int,str,tuple[int,int]]:
    """Stream bytes, avoid symlinks at leaf, and detect common concurrent changes."""
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    digest = hashlib.sha256()
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or reparse(before) or signature(before) != signature(initial):
            raise RuntimeError('File changed or became non-regular before reading.')
        read_bytes = 0
        while True:
            check_cancel(cancel)
            data = os.read(fd, BLOCK_SIZE)
            if not data:
                break
            digest.update(data)
            read_bytes += len(data)
        after = os.fstat(fd)
        final = path.lstat()
        if signature(before) != signature(after) or signature(after) != signature(final) or read_bytes != before.st_size:
            raise RuntimeError('File changed while hashing. Close writing applications and retry.')
        return read_bytes, digest.hexdigest(), (before.st_dev, before.st_ino)
    finally:
        os.close(fd)


def recheck_directories(observed: dict, records: dict[str,Record], cancel=None):
    for directory,(rel,baseline) in observed.items():
        check_cancel(cancel)
        try:
            now = directory.lstat()
            unchanged = stat.S_ISDIR(now.st_mode) and not reparse(now) and not offline_placeholder(now) and signature(now)==baseline
        except OSError:
            unchanged = False
        if not unchanged:
            records[rel] = Record(rel, 'uncertain', detail='Traversed directory changed or became inaccessible; close writing applications and retry.')


def scan(root: Path, cancel=None, progress: Optional[Callable[[str,int],None]]=None, wanted: Optional[set[str]]=None, observed_dirs=None) -> tuple[dict[str,Record],int]:
    records = {}
    observed = {} if observed_dirs is None else observed_dirs
    root_dev = root.stat().st_dev
    stack = [(root, '')]
    scanned = 0
    while stack:
        check_cancel(cancel)
        directory, prefix = stack.pop()
        try:
            current = directory.lstat()
            if reparse(current) or offline_placeholder(current) or not stat.S_ISDIR(current.st_mode) or current.st_dev != root_dev:
                rel = prefix or '.'
                records[rel] = Record(rel, 'uncertain', detail='Directory changed or filesystem differs; not traversed.')
                continue
            observed[directory] = (prefix or '.', signature(current))
            entries = sorted(directory.iterdir(), key=lambda p:p.name)
        except OSError:
            rel = prefix or '.'
            records[rel] = Record(rel, 'unreadable', detail='Directory could not be enumerated.')
            continue
        for entry in entries:
            check_cancel(cancel)
            rel = prefix + '/' + entry.name if prefix else entry.name
            scanned += 1
            if progress and scanned % 32 == 1:
                progress(rel, scanned)
            if sensitive(entry.name):
                records[rel] = Record(rel, 'excluded', detail='Known sensitive name; contents not read.')
                continue
            try:
                attrs = entry.lstat()
                if reparse(attrs):
                    records[rel] = Record(rel, 'uncertain', detail='Link/reparse point; never followed.')
                elif offline_placeholder(attrs):
                    records[rel] = Record(rel, 'uncertain', detail='Offline/cloud placeholder; contents not requested.')
                elif attrs.st_dev != root_dev:
                    records[rel] = Record(rel, 'uncertain', detail='Different filesystem; not traversed.')
                elif stat.S_ISDIR(attrs.st_mode):
                    stack.append((entry, rel))
                elif not stat.S_ISREG(attrs.st_mode):
                    records[rel] = Record(rel, 'uncertain', detail='Not a regular file; not read.')
                elif wanted is not None and rel not in wanted:
                    records[rel] = Record(rel, 'extra_unread', attrs.st_size, detail='No matching source entry requires reading these contents.')
                else:
                    size, digest, identity = safe_hash(entry, attrs, cancel)
                    records[rel] = Record(rel, 'hashed', size, digest, identity=identity)
            except OSError:
                records[rel] = Record(rel, 'unreadable', detail='File could not be read.')
            except RuntimeError as err:
                records[rel] = Record(rel, 'uncertain', detail=str(err))
    recheck_directories(observed, records, cancel)
    return records, root_dev


def unknown_ancestor(path: str, entries: dict[str,Record]) -> bool:
    if '.' in entries and entries['.'].state != 'hashed':
        return True
    parts = path.split('/')
    for i in range(1,len(parts)):
        ancestor = '/'.join(parts[:i])
        if ancestor in entries:
            return True
    return False


def compare(source: dict[str,Record], backup: dict[str,Record], same_volume: Optional[bool]) -> dict:
    rows = []
    for path, src in sorted(source.items()):
        dest = backup.get(path)
        if src.state != 'hashed':
            state = src.state
            detail = 'Source: ' + src.detail
        elif unknown_ancestor(path, backup):
            state, detail = 'uncertain', 'Backup parent was not fully readable/traversed or changed.'
        elif dest is None:
            state, detail = 'missing', 'No corresponding backup file.'
        elif dest.state != 'hashed':
            state, detail = dest.state, 'Backup: ' + dest.detail
        elif src.identity is not None and src.identity == dest.identity and src.identity[1] != 0:
            state, detail = 'uncertain', 'Source and backup refer to the same file identity (e.g. hard link).'
        elif (src.size, src.sha256) != (dest.size, dest.sha256):
            state, detail = 'mismatched', 'SHA-256 or file size differs.'
        else:
            state, detail = 'verified', 'SHA-256 and size match.'
        rows.append({'path':path, 'status':state, 'detail':detail, 'size':src.size})
    for path, dest in sorted(backup.items()):
        if path not in source:
            rows.append({'path':path,'status':'extra','detail':'Only in backup' + (': '+dest.detail if dest.state != 'hashed' else '.'), 'size':dest.size})
    counts = dict(Counter(row['status'] for row in rows))
    required = [row for row in rows if row['status'] != 'extra']
    verified = bool(required) and all(row['status']=='verified' for row in required)
    warnings = []
    if not required:
        warnings.append('No source files to verify; no readiness conclusion.')
    if same_volume is True:
        warnings.append('Source and backup are on the same filesystem/volume. This is not an independent reset backup.')
    if same_volume is None:
        warnings.append('Backup is compared to a saved manifest; source device independence and current source state are unknown.')
    if counts.get('excluded'):
        warnings.append('Some known sensitive names were intentionally not read. Export appropriate non-secret data separately.')
    warnings.append('Physical drive independence and successful application restore are not established by this checksum audit.')
    return {'counts':counts,'rows':rows,'all_source_files_verified':verified,'same_volume':same_volume,
            'warnings':warnings}


def audit_pair(source: Path, backup: Path, cancel=None, progress=None) -> tuple[dict,dict]:
    source, backup = root_path(source), root_path(backup)
    if overlapping(source, backup):
        raise ValueError('Source and backup must be separate, non-overlapping folders.')
    source_dirs = {}
    src, src_dev = scan(source, cancel, (lambda p,n: progress('source',p,n)) if progress else None, observed_dirs=source_dirs)
    dst, dst_dev = scan(backup, cancel, (lambda p,n: progress('backup',p,n)) if progress else None,
                        {p for p,r in src.items() if r.state=='hashed'})
    recheck_directories(source_dirs, src, cancel)
    return compare(src, dst, src_dev == dst_dev), create_manifest(src)


def create_manifest(records: dict[str,Record]) -> dict:
    return {'format':FORMAT, 'version':VERSION, 'files':[r.to_manifest() for _,r in sorted(records.items())]}


def load_manifest(path: Path) -> dict[str,Record]:
    if path.stat().st_size > 128*1024*1024:
        raise ValueError('Manifest exceeds 128 MiB.')
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.get('format') != FORMAT or not isinstance(data.get('files'), list):
        raise ValueError('Invalid or unsupported manifest.')
    records = {}
    for row in data['files']:
        if not isinstance(row, dict):
            raise ValueError('Invalid manifest entry.')
        name, state = row.get('path'), row.get('state')
        if not isinstance(name,str) or not name or '\x00' in name or name.startswith('/') or (name!='.' and any(p in ('','..','.') for p in name.split('/'))) or name in records:
            raise ValueError('Invalid or duplicate relative manifest path.')
        if state not in ('hashed','excluded','unreadable','uncertain'):
            raise ValueError('Invalid manifest state.')
        size, digest = row.get('size'), row.get('sha256')
        if state == 'hashed' and (not isinstance(size,int) or isinstance(size,bool) or size<0 or not isinstance(digest,str) or len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest)):
            raise ValueError('Invalid manifest hash or file size.')
        if state != 'hashed':
            size, digest = None, None
        if state=='hashed' and (name == '.' or any(sensitive(p) for p in name.split('/'))):
            # External manifest may have been collected by a different tool; do not use it to target sensitive files.
            state, size, digest = 'excluded', None, None
        records[name]=Record(name,state,size,digest,str(row.get('detail',''))[:1024])
    return records


def verify_manifest(manifest: Path, backup: Path, cancel=None, progress=None) -> dict:
    records = load_manifest(manifest)
    dest, _ = scan(root_path(backup), cancel, progress, {p for p,r in records.items() if r.state=='hashed'})
    return compare(records,dest,None)


def write_json(path: Path, value: dict):
    # No automatic output, no overwrite and no absolute root paths in file contents.
    with path.open('x',encoding='utf-8') as file:
        json.dump(value,file,ensure_ascii=False,indent=2)
        file.write('\n')


def summarize(report: dict):
    print('SHA-256 matches: ' + ('YES' if report['all_source_files_verified'] else 'INCOMPLETE'))
    print(' · '.join(f'{name}: {count}' for name,count in sorted(report['counts'].items())) or 'No files')
    for warning in report['warnings']:
        print('NOTE: '+warning)
    for row in report['rows']:
        if row['status'] not in ('verified','extra'):
            print(f"[{row['status']}] {row['path']}: {row['detail']}")


def main(argv=None):
    if hasattr(sys.stdout,'reconfigure'):
        sys.stdout.reconfigure(errors='replace')
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version',action='version',version=VERSION)
    sub=p.add_subparsers(dest='operation',required=True)
    a=sub.add_parser('audit',help='Compare current source and backup folders')
    a.add_argument('--pair',nargs=2,type=Path,action='append',required=True,metavar=('SOURCE','BACKUP'))
    a.add_argument('--report',type=Path,help='Explicitly export private relative-path report')
    s=sub.add_parser('snapshot',help='Write local source manifest (relative paths/checksums only)')
    s.add_argument('--source',type=Path,required=True); s.add_argument('--output',type=Path,required=True)
    v=sub.add_parser('verify',help='Verify chosen backup against saved manifest')
    v.add_argument('--manifest',type=Path,required=True); v.add_argument('--backup',type=Path,required=True)
    v.add_argument('--report',type=Path)
    sub.add_parser('checklist',help='Manual pre-reset checklist')
    args=p.parse_args(argv)
    try:
        if args.operation=='checklist':
            for title,detail in CHECKLIST: print(f'{title}: {detail}')
            return 0
        if args.operation=='snapshot':
            source=root_path(args.source)
            # Writing an output inside audited source changes it after the snapshot.
            if overlapping(source,args.output.expanduser().absolute().resolve()):
                raise ValueError('Choose a manifest output outside the source folder.')
            records,_=scan(source)
            write_json(args.output,create_manifest(records))
            complete=bool(records) and all(r.state=='hashed' for r in records.values())
            print(f'Manifest written with {len(records)} entries; completeness: {complete}')
            return 0 if complete else 1
        if args.operation=='verify':
            if args.report and overlapping(root_path(args.backup),args.report.expanduser().absolute().resolve()):
                raise ValueError('Choose report output outside the backup folder.')
            report=verify_manifest(args.manifest,args.backup)
            summarize(report)
            if args.report: write_json(args.report,report)
            return 0 if report['all_source_files_verified'] else 1
        reports=[]
        for i,(source,backup) in enumerate(args.pair,1):
            if args.report and any(overlapping(root_path(root),args.report.expanduser().absolute().resolve()) for root in (source,backup)):
                raise ValueError('Choose report output outside audited folders.')
            print(f'\nPair {i}')
            report,_=audit_pair(source,backup); summarize(report); reports.append(report)
        if args.report: write_json(args.report,{'version':VERSION,'pairs':reports})
        return 0 if all(r['all_source_files_verified'] for r in reports) else 1
    except KeyboardInterrupt:
        print('Audit cancelled.',file=sys.stderr); return 130
    except (OSError,ValueError,json.JSONDecodeError) as err:
        print('BeforeReset: '+str(err),file=sys.stderr); return 2


if __name__=='__main__':
    raise SystemExit(main())
