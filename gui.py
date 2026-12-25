#!/usr/bin/env python3
"""BeforeReset native desktop interface."""
import json
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import beforereset as core

BG='#101923'; PANEL='#192530'; BORDER='#354552'; TEXT='#eaf2f8'; MUTED='#9aafbd'; ACCENT='#60d8bb'; WARN='#f9c67c'; BAD='#ff8e9b'
FONT=('Segoe UI',10)
PAGE=200


class App:
    def __init__(self,root):
        self.root=root; root.title('BeforeReset'); root.geometry('1160x740'); root.minsize(890,640); root.configure(bg=BG)
        root.protocol('WM_DELETE_WINDOW',self.close)
        self.source=tk.StringVar(); self.backup=tk.StringVar(); self.status=tk.StringVar(value='Choose the folders you want to check.'); self.summary=tk.StringVar(value='No audit yet')
        self.filter=tk.StringVar(value='All issues'); self.page_text=tk.StringVar(value='0 / 0'); self.selected_pair=tk.StringVar(value='All pairs')
        self.pairs=[]; self.reports=[]; self.manifests=[]; self.events=queue.Queue(); self.worker=None; self.cancel=None; self.closing=False; self.page=0; self.cancelled=False
        self.style(); self.layout(); root.after(100,self.poll)

    def style(self):
        s=ttk.Style(self.root); s.theme_use('clam'); s.configure('.',font=FONT,background=BG,foreground=TEXT,bordercolor=BORDER)
        s.configure('TFrame',background=BG); s.configure('Panel.TFrame',background=PANEL)
        s.configure('TLabel',background=BG,foreground=TEXT); s.configure('Title.TLabel',font=('Segoe UI',26,'bold'))
        s.configure('Sub.TLabel',foreground=MUTED,font=('Segoe UI',10)); s.configure('Accent.TLabel',foreground=ACCENT,font=('Segoe UI',10,'bold'))
        s.configure('Panel.TLabel',background=PANEL,foreground=TEXT); s.configure('Card.TLabel',background=PANEL,font=('Segoe UI',13,'bold'))
        s.configure('Muted.TLabel',background=PANEL,foreground=MUTED,font=('Segoe UI',9)); s.configure('Summary.TLabel',background=PANEL,foreground=ACCENT,font=('Segoe UI',12,'bold'))
        s.configure('TEntry',fieldbackground=BG,foreground=TEXT,insertcolor=TEXT,padding=7)
        s.configure('TButton',background=BORDER,foreground=TEXT,borderwidth=0,padding=(11,8)); s.map('TButton',background=[('active','#496071'),('disabled',PANEL)],foreground=[('disabled',MUTED)])
        s.configure('Primary.TButton',background=ACCENT,foreground=BG,font=('Segoe UI',10,'bold')); s.map('Primary.TButton',background=[('active','#89efda'),('disabled',BORDER)],foreground=[('disabled',MUTED)])
        s.configure('Treeview',background=BG,fieldbackground=BG,foreground=TEXT,rowheight=29,borderwidth=0)
        s.configure('Treeview.Heading',background=BORDER,foreground=TEXT,font=('Segoe UI',9,'bold'),padding=6); s.map('Treeview',background=[('selected','#365f63')],foreground=[('selected',TEXT)])
        s.configure('TCombobox',fieldbackground=BG,background=BORDER,foreground=TEXT,arrowcolor=TEXT); s.map('TCombobox',fieldbackground=[('readonly',BG)],foreground=[('readonly',TEXT)])
        s.configure('TNotebook',background=BG,borderwidth=0); s.configure('TNotebook.Tab',background=PANEL,foreground=MUTED,padding=(14,8)); s.map('TNotebook.Tab',background=[('selected',BORDER)],foreground=[('selected',TEXT)])
        s.configure('Horizontal.TProgressbar',troughcolor=BORDER,background=ACCENT,bordercolor=BORDER)

    def layout(self):
        main=ttk.Frame(self.root,padding=(24,18)); main.pack(fill='both',expand=True)
        header=ttk.Frame(main); header.pack(fill='x'); ttk.Label(header,text='BeforeReset',style='Title.TLabel').pack(side='left'); ttk.Label(header,text='SHA-256 BACKUP AUDIT   /   '+core.VERSION,style='Accent.TLabel').pack(side='right')
        ttk.Label(main,text='Check the copies you already have. Nothing is deleted, reset, copied or uploaded.',style='Sub.TLabel').pack(anchor='w',pady=(4,16))
        book=ttk.Notebook(main); book.pack(fill='both',expand=True)
        audit=ttk.Frame(book,padding=12); safety=ttk.Frame(book,padding=16); book.add(audit,text='Backup audit'); book.add(safety,text='Pre-reset checklist')
        audit.columnconfigure(0,weight=2); audit.columnconfigure(1,weight=3); audit.rowconfigure(0,weight=1)
        left=ttk.Frame(audit,style='Panel.TFrame',padding=14); left.grid(row=0,column=0,sticky='nsew',padx=(0,7)); left.columnconfigure(0,weight=1); left.rowconfigure(8,weight=1)
        ttk.Label(left,text='01   Choose source and copy',style='Card.TLabel').grid(row=0,column=0,columnspan=2,sticky='w')
        ttk.Label(left,text='Original folder',style='Muted.TLabel').grid(row=1,column=0,columnspan=2,sticky='w',pady=(12,3)); ttk.Entry(left,textvariable=self.source).grid(row=2,column=0,sticky='ew'); ttk.Button(left,text='Browse…',command=lambda:self.browse(self.source)).grid(row=2,column=1,padx=(6,0))
        ttk.Label(left,text='Corresponding backup folder',style='Muted.TLabel').grid(row=3,column=0,columnspan=2,sticky='w',pady=(10,3)); ttk.Entry(left,textvariable=self.backup).grid(row=4,column=0,sticky='ew'); ttk.Button(left,text='Browse…',command=lambda:self.browse(self.backup)).grid(row=4,column=1,padx=(6,0))
        self.add=ttk.Button(left,text='Add folder pair',command=self.add_pair); self.add.grid(row=5,column=0,columnspan=2,sticky='ew',pady=(10,0))
        ttk.Label(left,text='Add multiple folders if needed. Links and known credential stores are not opened.',style='Muted.TLabel',wraplength=275,justify='left').grid(row=6,column=0,columnspan=2,sticky='w',pady=(9,8))
        ttk.Label(left,text='PENDING FOLDER PAIRS',style='Muted.TLabel').grid(row=7,column=0,columnspan=2,sticky='w')
        self.pair_tree=ttk.Treeview(left,columns=('source','backup'),show='headings',selectmode='browse',height=6); self.pair_tree.heading('source',text='ORIGINAL'); self.pair_tree.heading('backup',text='COPY'); self.pair_tree.column('source',width=140); self.pair_tree.column('backup',width=140); self.pair_tree.grid(row=8,column=0,columnspan=2,sticky='nsew',pady=(4,0)); self.pair_tree.bind('<<TreeviewSelect>>',self.show_pair_path)
        self.pair_path=tk.StringVar(value='Select a pair to see its full paths.'); ttk.Label(left,textvariable=self.pair_path,style='Muted.TLabel',wraplength=280).grid(row=9,column=0,columnspan=2,sticky='w',pady=8)
        self.remove=ttk.Button(left,text='Remove pair',command=self.remove_pair); self.remove.grid(row=10,column=0,columnspan=2,sticky='ew')
        self.start_button=ttk.Button(left,text='Audit backups',style='Primary.TButton',command=self.start); self.start_button.grid(row=11,column=0,columnspan=2,sticky='ew',pady=(10,0))
        self.cancel_button=ttk.Button(left,text='Cancel audit',command=self.stop,state='disabled'); self.cancel_button.grid(row=12,column=0,columnspan=2,sticky='ew',pady=(6,0))

        right=ttk.Frame(audit,style='Panel.TFrame',padding=14); right.grid(row=0,column=1,sticky='nsew',padx=(7,0)); right.columnconfigure(0,weight=1); right.columnconfigure(1,weight=1); right.rowconfigure(4,weight=1)
        ttk.Label(right,text='02   Backup readiness',style='Card.TLabel').grid(row=0,column=0,columnspan=2,sticky='w'); ttk.Label(right,textvariable=self.summary,style='Summary.TLabel',wraplength=470).grid(row=1,column=0,columnspan=2,sticky='w',pady=(9,0))
        self.progress=ttk.Progressbar(right,mode='indeterminate'); self.progress.grid(row=2,column=0,columnspan=2,sticky='ew',pady=(9,10))
        pc=ttk.Combobox(right,textvariable=self.selected_pair,values=['All pairs'],state='readonly',width=16); pc.grid(row=3,column=0,sticky='ew',padx=(0,4)); pc.bind('<<ComboboxSelected>>',self.new_filter); self.pair_filter=pc
        fc=ttk.Combobox(right,textvariable=self.filter,values=['All issues','All files','Missing','Mismatched','Unreadable','Uncertain','Excluded','Verified','Extra'],state='readonly',width=15); fc.grid(row=3,column=1,sticky='ew',padx=(4,0)); fc.bind('<<ComboboxSelected>>',self.new_filter)
        table=ttk.Frame(right,style='Panel.TFrame'); table.grid(row=4,column=0,columnspan=2,sticky='nsew',pady=(8,0)); table.columnconfigure(0,weight=1); table.rowconfigure(0,weight=1)
        self.results=ttk.Treeview(table,columns=('pair','status','file'),show='headings',height=8,selectmode='browse')
        for col,name,w in [('pair','PAIR',48),('status','STATUS',110),('file','RELATIVE PATH',270)]: self.results.heading(col,text=name); self.results.column(col,width=w,minwidth=38)
        self.results.tag_configure('verified',foreground=ACCENT); self.results.tag_configure('missing',foreground=BAD); self.results.tag_configure('mismatched',foreground=BAD); self.results.tag_configure('uncertain',foreground=WARN); self.results.tag_configure('unreadable',foreground=WARN); self.results.tag_configure('excluded',foreground=MUTED)
        scroll=ttk.Scrollbar(table,orient='vertical',command=self.results.yview); self.results.configure(yscrollcommand=scroll.set); self.results.grid(row=0,column=0,sticky='nsew'); scroll.grid(row=0,column=1,sticky='ns'); self.results.bind('<<TreeviewSelect>>',self.details)
        pager=ttk.Frame(right,style='Panel.TFrame'); pager.grid(row=5,column=0,columnspan=2,sticky='ew',pady=(6,0)); ttk.Button(pager,text='‹ Previous',command=lambda:self.move_page(-1)).pack(side='left'); ttk.Label(pager,textvariable=self.page_text,style='Muted.TLabel').pack(side='left',padx=12); ttk.Button(pager,text='Next ›',command=lambda:self.move_page(1)).pack(side='left')
        self.detail=tk.StringVar(value='Click a row for details.'); ttk.Label(right,textvariable=self.detail,style='Muted.TLabel',wraplength=460).grid(row=6,column=0,columnspan=2,sticky='w',pady=(8,0))
        self.note=tk.StringVar(value='A matching checksum does not guarantee a successful restore.'); ttk.Label(right,textvariable=self.note,style='Muted.TLabel',wraplength=460).grid(row=7,column=0,columnspan=2,sticky='w',pady=(8,8))
        self.report_button=ttk.Button(right,text='Export report…',command=self.export_report,state='disabled'); self.report_button.grid(row=8,column=0,sticky='ew',padx=(0,4)); self.manifest_button=ttk.Button(right,text='Export manifest…',command=self.export_manifest,state='disabled'); self.manifest_button.grid(row=8,column=1,sticky='ew',padx=(4,0))
        ttk.Label(safety,text='Before you erase or replace a device',style='Title.TLabel').pack(anchor='w',pady=(0,8)); ttk.Label(safety,text='Manual checklist. Browser and recovery credentials are never automatically exported.',style='Sub.TLabel').pack(anchor='w',pady=(0,12))
        card=ttk.Frame(safety,style='Panel.TFrame',padding=16); card.pack(fill='both',expand=True)
        for title,desc in core.CHECKLIST:
            ttk.Label(card,text=title,style='Card.TLabel').pack(anchor='w',pady=(8,1)); ttk.Label(card,text=desc,style='Muted.TLabel',wraplength=770).pack(anchor='w')
        ttk.Label(main,textvariable=self.status,style='Accent.TLabel').pack(anchor='w',pady=(10,0))

    def browse(self,var):
        path=filedialog.askdirectory(parent=self.root)
        if path: var.set(path)

    def add_pair(self):
        if self.worker and self.worker.is_alive(): return
        try:
            if not self.source.get() or not self.backup.get(): raise ValueError('Choose both folders.')
            src=core.root_path(Path(self.source.get())); dst=core.root_path(Path(self.backup.get()))
            if core.overlapping(src,dst): raise ValueError('Source and backup may not overlap.')
            if (src,dst) in self.pairs: raise ValueError('This pair is already listed.')
        except (ValueError,OSError) as exc: messagebox.showwarning('Check folders',str(exc),parent=self.root); return
        self.pairs.append((src,dst)); self.fill_pairs(); self.source.set(''); self.backup.set(''); self.status.set(f'{len(self.pairs)} pair(s) selected.')

    def fill_pairs(self):
        self.pair_tree.delete(*self.pair_tree.get_children())
        for i,(src,dst) in enumerate(self.pairs): self.pair_tree.insert('','end',iid=str(i),values=(src.name,dst.name))
        self.pair_path.set('Select a pair to see its full paths.')

    def show_pair_path(self,_event=None):
        sel=self.pair_tree.selection()
        if sel:
            src,dst=self.pairs[int(sel[0])]; self.pair_path.set(f'Original: {src}\nBackup: {dst}')

    def remove_pair(self):
        if self.worker and self.worker.is_alive(): return
        sel=self.pair_tree.selection()
        if sel:self.pairs.pop(int(sel[0])); self.fill_pairs()

    def start(self):
        if self.worker and self.worker.is_alive():return
        if not self.pairs:
            if self.source.get() and self.backup.get():self.add_pair()
            if not self.pairs:return
        self.reports=[]; self.manifests=[]; self.cancel=threading.Event(); self.cancelled=False; self.audit_pairs=list(self.pairs)
        for b in (self.start_button,self.add,self.remove,self.report_button,self.manifest_button): b.configure(state='disabled')
        self.cancel_button.configure(state='normal'); self.progress.start(14); self.summary.set('Hashing chosen folders…'); self.note.set('Source and backup are read only.'); self.new_filter()
        def work():
            for i,(src,dst) in enumerate(self.audit_pairs,1):
                try:
                    report,manifest=core.audit_pair(src,dst,self.cancel,lambda side,p,n:self.events.put(('progress',(i,side,n))))
                    self.events.put(('result',(i,report,manifest)))
                except core.Cancelled:self.events.put(('cancelled',None));return
                except (ValueError,OSError) as e:self.events.put(('result',(i,{'rows':[],'counts':{},'warnings':[str(e)],'all_source_files_verified':False,'same_volume':None},None)))
            self.events.put(('done',None))
        self.worker=threading.Thread(target=work,daemon=False); self.worker.start()

    def poll(self):
        try:
            while True:
                kind,data=self.events.get_nowait()
                if kind=='progress':
                    i,side,n=data; self.status.set(f'Pair {i}/{len(self.audit_pairs)} · {side} · {n} entries examined')
                elif kind=='result':
                    i,report,manifest=data; self.reports.append((i,report)); self.manifests.append((i,manifest)); self.pair_filter.configure(values=['All pairs']+[f'Pair {n}' for n,_ in self.reports]); self.refresh()
                else:
                    self.cancelled=kind=='cancelled'; self.finish()
        except queue.Empty:pass
        if self.closing and not (self.worker and self.worker.is_alive()):self.root.destroy();return
        self.root.after(100,self.poll)

    def finish(self):
        self.progress.stop(); self.cancel_button.configure(state='disabled')
        if not self.closing:
            for b in (self.start_button,self.add,self.remove):b.configure(state='normal')
            if self.reports:self.report_button.configure(state='normal')
            if any(m for _,m in self.manifests):self.manifest_button.configure(state='normal')
        self.status.set('Cancelled — partial results only.' if self.cancelled else 'Audit finished. Review unresolved items and the manual checklist.')
        self.refresh()

    def new_filter(self,_event=None):self.page=0; self.refresh()

    def filtered(self):
        rows=[]
        pair=self.selected_pair.get(); f=self.filter.get().lower()
        for i,report in self.reports:
            if pair!='All pairs' and pair!=f'Pair {i}':continue
            for row in report['rows']:
                if f=='all files' or (f=='all issues' and row['status'] not in ('verified','extra')) or f==row['status']:
                    rows.append((i,row))
        return rows

    def refresh(self):
        counts={}
        warnings=[]
        for i,report in self.reports:
            for key,count in report['counts'].items():counts[key]=counts.get(key,0)+count
            for warning in report['warnings']:
                if warning not in warnings:warnings.append(warning)
        total=sum(v for k,v in counts.items() if k!='extra'); matches=counts.get('verified',0)
        if self.reports:self.summary.set(f'{matches:,} / {total:,} source entries verified · {total-matches:,} unresolved')
        else:self.summary.set('No completed results yet')
        self.note.set(' '.join(warnings[:2]) or 'Checksum matches do not establish physical independence or restore success.')
        rows=self.filtered(); pages=(len(rows)+PAGE-1)//PAGE; self.page=min(self.page,max(pages-1,0)); self.page_text.set(f'{self.page+1 if pages else 0} / {pages} · {len(rows):,} rows')
        self.results.delete(*self.results.get_children()); self.visible={}
        for ix,(pair,row) in enumerate(rows[self.page*PAGE:(self.page+1)*PAGE]):
            key=str(ix); self.visible[key]=row; self.results.insert('','end',iid=key,values=(pair,row['status'].upper(),row['path']),tags=(row['status'],))
        self.detail.set('Click a row for details.')

    def move_page(self,d):self.page=max(0,self.page+d);self.refresh()

    def details(self,_event=None):
        sel=self.results.selection()
        if sel and sel[0] in self.visible:
            row=self.visible[sel[0]]; self.detail.set(row['path']+' — '+row['detail'])

    def output_path(self,suggested):
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension='.json',initialfile=suggested,filetypes=[('JSON','*.json')]);
        if not path:return None
        p=Path(path).resolve()
        if any(core.overlapping(folder,p) for pair in self.audit_pairs for folder in pair):raise ValueError('Save exports outside all audited folders.')
        return p

    def export_report(self):
        try:
            p=self.output_path('beforereset-report.json')
            if p:core.write_json(p,{'version':core.VERSION,'cancelled':self.cancelled,'pairs':[dict(pair=i,**r) for i,r in self.reports]});self.status.set('Local report saved; review filenames before sharing.')
        except (OSError,ValueError) as err:messagebox.showerror('Could not export',str(err),parent=self.root)

    def export_manifest(self):
        selected=self.selected_pair.get(); ready=[(i,m) for i,m in self.manifests if m and (selected=='All pairs' or selected==f'Pair {i}')]
        if len(ready)!=1:messagebox.showinfo('Select a pair','Choose a single completed pair in the results filter first.',parent=self.root);return
        try:
            i,m=ready[0]; p=self.output_path(f'beforereset-pair-{i}-manifest.json')
            if p:core.write_json(p,m);self.status.set('Local manifest saved; filenames/checksums may be private.')
        except (OSError,ValueError) as err:messagebox.showerror('Could not export',str(err),parent=self.root)

    def stop(self):
        if self.cancel:self.cancel.set(); self.cancel_button.configure(state='disabled'); self.status.set('Cancelling…')

    def close(self):
        if self.worker and self.worker.is_alive():self.closing=True;self.stop()
        else:self.root.destroy()


def main():
    root=tk.Tk();App(root);root.mainloop()


if __name__=='__main__':main()
