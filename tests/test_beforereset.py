import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import beforereset as br

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.root=Path(self.temp.name); self.src=self.root/'source';self.dst=self.root/'copy';self.src.mkdir();self.dst.mkdir()
        self.script=Path(br.__file__).resolve()
    def tearDown(self):self.temp.cleanup()
    def write(self,root,name,content):
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(content);return p
    def audit(self):return br.audit_pair(self.src,self.dst)[0]
    def cli(self,*args):return subprocess.run([sys.executable,str(self.script),*map(str,args)],capture_output=True,text=True,timeout=20)
    def test_equal_and_same_volume_warning(self):
        for p in (self.src,self.dst):self.write(p,'docs/данные.txt',b'a'*10000)
        r=self.audit();self.assertTrue(r['all_source_files_verified']);self.assertTrue(r['same_volume']);self.assertEqual(r['counts'],{'verified':1});self.assertTrue(any('same filesystem' in v for v in r['warnings']))
    def test_missing_mismatch_extra(self):
        self.write(self.src,'missing',b'1');self.write(self.src,'different',b'abc');self.write(self.dst,'different',b'xyz');self.write(self.dst,'extra',b'e')
        r=self.audit();self.assertEqual(r['counts'],{'mismatched':1,'missing':1,'extra':1});self.assertFalse(r['all_source_files_verified'])
    def test_backup_only_contents_not_read(self):
        self.write(self.src,'file',b'data');self.write(self.dst,'file',b'data');self.write(self.dst,'private-extra',b'private')
        with mock.patch('beforereset.safe_hash',wraps=br.safe_hash) as h:r=self.audit()
        self.assertEqual([x[0][0].name for x in h.call_args_list],['file','file'])
        self.assertEqual(r['counts'],{'verified':1,'extra':1})
    def test_same_size_content_rejected(self):
        self.write(self.src,'file',b'123');self.write(self.dst,'file',b'321');self.assertEqual(self.audit()['counts'],{'mismatched':1})
    def test_credentials_not_read(self):
        for p in (self.src,self.dst):self.write(p,'.ssh/private',b'private');self.write(p,'Cookies',b'private');self.write(p,'.env.local',b'private');self.write(p,'normal',b'public')
        real=br.safe_hash
        with mock.patch('beforereset.safe_hash',wraps=real) as called:r=self.audit();paths=[args[0][0].name for args in called.call_args_list]
        self.assertEqual(paths,['normal','normal']);self.assertEqual(r['counts'],{'excluded':3,'verified':1})
    def test_sensitive_root_refused(self):
        p=self.src/'.ssh';p.mkdir()
        with self.assertRaises(ValueError):br.root_path(p)
    def test_symlink_not_followed(self):
        other=self.root/'outside';other.write_bytes(b'outside')
        try:(self.src/'link').symlink_to(other)
        except OSError:self.skipTest('Host cannot create symlinks')
        r=self.audit();self.assertEqual(r['counts'],{'uncertain':1});self.assertEqual(other.read_bytes(),b'outside');self.assertFalse(r['all_source_files_verified'])
    def test_unreadable_parent_not_missing(self):
        br1={'docs/a':br.Record('docs/a','hashed',1,'a'*64)};br2={'docs':br.Record('docs','unreadable',detail='blocked')};r=br.compare(br1,br2,False);self.assertEqual(r['rows'][0]['status'],'uncertain')
    def test_hardlink_not_independent(self):
        p=self.write(self.src,'file',b'data')
        try:os.link(p,self.dst/'file')
        except OSError:self.skipTest('Hardlinks unavailable')
        self.assertEqual(self.audit()['counts'],{'uncertain':1})
    def test_source_untouched(self):
        p=self.write(self.src,'file',b'original');q=self.write(self.dst,'file',b'original');before=(p.stat().st_mtime_ns,q.stat().st_mtime_ns);self.audit();self.assertEqual((p.stat().st_mtime_ns,q.stat().st_mtime_ns),before);self.assertEqual(p.read_bytes(),b'original')
    def test_overlapping_rejected(self):
        with self.assertRaises(ValueError):br.audit_pair(self.src,self.src)
        child=self.src/'nested';child.mkdir()
        with self.assertRaises(ValueError):br.audit_pair(self.src,child)
    def test_cancel(self):
        c=threading.Event();c.set()
        with self.assertRaises(br.Cancelled):br.audit_pair(self.src,self.dst,c)
    def test_cancel_inside_hash(self):
        p=self.write(self.src,'a',b'123');c=threading.Event();c.set()
        with self.assertRaises(br.Cancelled):br.safe_hash(p,p.lstat(),c)
    def test_snapshot_and_verify_actual_cli(self):
        for p in (self.src,self.dst):self.write(p,'f',b'example')
        manifest=self.root/'manifest.json';r=self.cli('snapshot','--source',self.src,'--output',manifest);self.assertEqual(r.returncode,0,r.stderr);data=json.loads(manifest.read_text());self.assertEqual(data['files'][0]['sha256'],hashlib.sha256(b'example').hexdigest());self.assertNotIn(str(self.root),manifest.read_text());self.assertEqual(self.cli('verify','--manifest',manifest,'--backup',self.dst).returncode,0)
        self.write(self.dst,'f',b'changed');self.assertEqual(self.cli('verify','--manifest',manifest,'--backup',self.dst).returncode,1)
    def test_report_multiple_pairs(self):
        self.write(self.src,'a',b'a');self.write(self.dst,'a',b'a');src2=self.root/'src2';dst2=self.root/'dst2';src2.mkdir();dst2.mkdir();self.write(src2,'b',b'b')
        report=self.root/'report.json';r=self.cli('audit','--pair',self.src,self.dst,'--pair',src2,dst2,'--report',report);self.assertEqual(r.returncode,1);self.assertEqual(len(json.loads(report.read_text())['pairs']),2)
    def test_output_inside_source_refused(self):
        p=self.src/'manifest.json';r=self.cli('snapshot','--source',self.src,'--output',p);self.assertEqual(r.returncode,2);self.assertFalse(p.exists())
    def test_report_not_overwritten(self):
        p=self.root/'already.json';p.write_text('keep');r=self.cli('snapshot','--source',self.src,'--output',p);self.assertEqual(r.returncode,2);self.assertEqual(p.read_text(),'keep')
    def test_malformed_manifest_path(self):
        p=self.root/'bad.json';p.write_text(json.dumps({'format':br.FORMAT,'files':[{'path':'../escape','state':'hashed','size':1,'sha256':'a'*64}]}))
        with self.assertRaises(ValueError):br.load_manifest(p)
    def test_empty_never_verified(self):self.assertFalse(self.audit()['all_source_files_verified'])
    def test_ordinary_file_read_failure(self):
        self.write(self.src,'unreadable',b'x')
        with mock.patch('beforereset.safe_hash',side_effect=PermissionError):r=self.audit()
        self.assertEqual(r['counts'],{'unreadable':1})
    def test_detect_file_change(self):
        p=self.write(self.src,'file',b'old');before=p.stat();p.write_bytes(b'new!')
        with self.assertRaises(RuntimeError):br.safe_hash(p,before)
    def test_directory_mutation_blocks_readiness(self):
        for p in (self.src,self.dst):self.write(p,'file',b'same')
        def progress(phase,path,n):
            if phase=='source':self.write(self.src,'newfile',b'missing')
        report,_=br.audit_pair(self.src,self.dst,progress=progress)
        self.assertFalse(report['all_source_files_verified'])
        self.assertTrue(any(r['path']=='.' and r['status']=='uncertain' for r in report['rows']))
    def test_source_directory_mutation_during_backup(self):
        for p in (self.src,self.dst):self.write(p,'file',b'same')
        def progress(phase,path,n):
            if phase=='backup':self.write(self.src,'newfile',b'missing')
        report,_=br.audit_pair(self.src,self.dst,progress=progress)
        self.assertFalse(report['all_source_files_verified'])
    def test_backup_directory_mutation_blocks_readiness(self):
        for p in (self.src,self.dst):self.write(p,'file',b'same')
        def progress(phase,path,n):
            if phase=='backup':self.write(self.dst,'newfile',b'extra')
        report,_=br.audit_pair(self.src,self.dst,progress=progress)
        self.assertFalse(report['all_source_files_verified'])
        self.assertTrue(any(r['path']=='file' and r['status']=='uncertain' for r in report['rows']))
    def test_cli_checklist(self):self.assertIn('Game saves',self.cli('checklist').stdout)

try:import tkinter as tk;import gui
except ImportError:tk=gui=None

@unittest.skipIf(gui is None,'Tk not installed')
class GuiTest(unittest.TestCase):
    def test_gui_actual_run_when_display_available(self):
        import time
        try:root=tk.Tk()
        except tk.TclError as e:self.skipTest('No native display: '+str(e))
        try:
            with tempfile.TemporaryDirectory() as name:
                base=Path(name);src=base/'source';dst=base/'copy';src.mkdir();dst.mkdir();(src/'a').write_bytes(b'x');(dst/'a').write_bytes(b'x')
                app=gui.App(root);app.source.set(str(src));app.backup.set(str(dst));app.add_pair();app.start();end=time.monotonic()+10
                while time.monotonic()<end and not app.reports:root.update();time.sleep(.02)
                self.assertEqual(app.reports[0][1]['counts'],{'verified':1});app.worker.join(2)
        finally:root.destroy()

if __name__=='__main__':unittest.main()
