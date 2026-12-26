use eframe::egui;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};
enum ResultData {
    Audit {
        reports: Vec<beforereset::Report>,
        manifests: Vec<beforereset::Manifest>,
        roots: Vec<PathBuf>,
    },
    Snapshot {
        manifest: beforereset::Manifest,
        root: PathBuf,
    },
    Verify {
        report: beforereset::Report,
        root: PathBuf,
    },
}
enum Event {
    Progress(String),
    Done(Result<ResultData, String>),
}
struct App {
    mode: u8,
    source: String,
    backup: String,
    pairs: Vec<(String, String)>,
    out: String,
    filter: String,
    status: String,
    result: Option<ResultData>,
    current: usize,
    worker: Option<mpsc::Receiver<Event>>,
    cancel: Arc<AtomicBool>,
    checked: [bool; 7],
}
pub fn run() -> eframe::Result {
    eframe::run_native(
        "BeforeReset",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_inner_size([1100., 760.]),
            ..Default::default()
        },
        Box::new(|_| {
            Ok(Box::new(App {
                mode: 0,
                source: String::new(),
                backup: String::new(),
                pairs: vec![],
                out: String::new(),
                filter: "all".into(),
                status: "Ready".into(),
                result: None,
                current: 0,
                worker: None,
                cancel: Arc::new(AtomicBool::new(false)),
                checked: [false; 7],
            }))
        }),
    )
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let mut done = None;
        if let Some(rx) = &self.worker {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    Event::Progress(s) => self.status = s,
                    Event::Done(r) => done = Some(r),
                }
            }
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if let Some(r) = done {
            self.worker = None;
            match r {
                Ok(r) => {
                    self.current = 0;
                    self.status = "Review complete — not a reset readiness guarantee".into();
                    self.result = Some(r)
                }
                Err(e) => self.status = e,
            }
        }
        egui::CentralPanel::default().show(ctx,|ui|{
   ui.heading("BeforeReset");ui.label("LOCAL BACKUP VERIFICATION / SHA-256 / NEVER RESETS");ui.separator();
   ui.add_enabled_ui(self.worker.is_none(),|ui|{
    ui.horizontal(|ui|{ui.radio_value(&mut self.mode,0,"Audit pairs");ui.radio_value(&mut self.mode,1,"Snapshot");ui.radio_value(&mut self.mode,2,"Verify manifest");ui.radio_value(&mut self.mode,3,"Manual checklist");});
    if self.mode<3{
     ui.horizontal(|ui|{ui.label(if self.mode==2{"Manifest path"}else{"Source folder"});ui.add(egui::TextEdit::singleline(&mut self.source).desired_width(580.))});
     if self.mode!=1{ui.horizontal(|ui|{ui.label("Backup folder");ui.add(egui::TextEdit::singleline(&mut self.backup).desired_width(580.))});}
     if self.mode==0{ui.horizontal(|ui|{if ui.add_enabled(self.pairs.len()<16&&!self.source.is_empty()&&!self.backup.is_empty(),egui::Button::new("Add pair")).clicked(){self.pairs.push((self.source.clone(),self.backup.clone()));self.source.clear();self.backup.clear();}if ui.button("Remove last").clicked(){self.pairs.pop();}if ui.button("Clear pairs").clicked(){self.pairs.clear();}ui.label(format!("{} queued pairs",self.pairs.len()));});for(i,(a,b))in self.pairs.iter().enumerate(){ui.label(format!("Pair {}: {} → {}",i+1,a,b));}}
     if ui.button("Scan / verify").clicked(){
      let mode=self.mode;let a=PathBuf::from(&self.source);let b=PathBuf::from(&self.backup);
      let mut pairs=self.pairs.clone();if mode==0&&!self.source.is_empty()&&!self.backup.is_empty(){pairs.push((self.source.clone(),self.backup.clone()))}self.result=None;self.status="Scanning…".into();let(tx,rx)=mpsc::channel();self.worker=Some(rx);self.cancel=Arc::new(AtomicBool::new(false));let c=self.cancel.clone();
      thread::spawn(move||{
       let mut last=Instant::now()-Duration::from_secs(1);let mut progress=|side:&str,n:usize,bytes:u64|{if last.elapsed()>=Duration::from_millis(100){last=Instant::now();let _=tx.send(Event::Progress(format!("{side}: {n} entries, {bytes} bytes hashed")));}};
       let r=(||{match mode{
        0=>{if pairs.is_empty()||pairs.len()>16{return Err("Select 1–16 folder pairs".into())}let mut reports=vec![];let mut manifests=vec![];let mut roots=vec![];for(a,b)in pairs{let a=PathBuf::from(a);let b=PathBuf::from(b);let(r,m)=beforereset::audit_pair(&a,&b,&c,&mut progress)?;reports.push(r);manifests.push(m);roots.push(a);roots.push(b)}Ok(ResultData::Audit{reports,manifests,roots})},
        1=>beforereset::snapshot(&a,&c,|n,bytes|progress("Source",n,bytes)).map(|manifest|ResultData::Snapshot{manifest,root:a}),
        _=>beforereset::verify(&a,&b,&c,|n,bytes|progress("Backup",n,bytes)).map(|report|ResultData::Verify{report,root:b})
       }})();let _=tx.send(Event::Done(r));
      });
     }
    }
   });
   if self.mode==3{
    ui.heading("Manual checklist");for(i,(title,detail))in beforereset::CHECKLIST.iter().enumerate(){ui.checkbox(&mut self.checked[i],*title);ui.label(*detail);}ui.label("Manual checks are self-attested and do not establish reset safety.");
   }else{
    ui.horizontal(|ui|{if ui.add_enabled(self.worker.is_some(),egui::Button::new("Cancel")).clicked(){self.cancel.store(true,Ordering::Relaxed);self.status="Cancelling…".into();}ui.label(&self.status);});
    if let Some(ResultData::Audit{reports,..})=&self.result{egui::ComboBox::from_label("Pair").selected_text(format!("Pair {}",self.current+1)).show_ui(ui,|ui|{for i in 0..reports.len(){ui.selectable_value(&mut self.current,i,format!("Pair {}",i+1));}});}
    ui.horizontal(|ui|{egui::ComboBox::from_label("Filter").selected_text(&self.filter).show_ui(ui,|ui|{for f in ["all","verified","missing","mismatched","uncertain","excluded","extra","unreadable"]{ui.selectable_value(&mut self.filter,f.into(),f);}});ui.label("New output JSON");ui.text_edit_singleline(&mut self.out);
     if ui.add_enabled(self.result.is_some()&&!self.out.is_empty(),egui::Button::new("Export")).clicked(){let p=PathBuf::from(&self.out);let r=match self.result.as_ref().unwrap(){ResultData::Audit{reports,roots,..}=>beforereset::save(&p,&beforereset::Audit{version:"0.2.0".into(),pairs:reports.clone()},roots),ResultData::Snapshot{manifest,root}=>beforereset::save(&p,manifest,std::slice::from_ref(root)),ResultData::Verify{report,root}=>beforereset::save(&p,report,std::slice::from_ref(root))};self.status=r.map(|_|"Saved new report/manifest".into()).unwrap_or_else(|e|e);}
     if let Some(ResultData::Audit{manifests,roots,..})=&self.result{if ui.add_enabled(!self.out.is_empty(),egui::Button::new("Export selected manifest")).clicked(){self.status=beforereset::save(&PathBuf::from(&self.out),&manifests[self.current],roots).map(|_|"Saved new manifest".into()).unwrap_or_else(|e|e);}}
    });
    let report=match &self.result{Some(ResultData::Audit{reports,..})=>reports.get(self.current),Some(ResultData::Verify{report,..})=>Some(report),_=>None};
    if let Some(r)=report{ui.label(format!("{:?}",r.counts));for w in &r.warnings{ui.label(w);}let rows=r.rows.iter().filter(|x|self.filter=="all"||self.filter==x.status).collect::<Vec<_>>();egui::ScrollArea::both().show_rows(ui,42.,rows.len(),|ui,range|{for i in range{let x=rows[i];ui.horizontal(|ui|{ui.strong(&x.status);ui.monospace(&x.path);});ui.label(&x.detail);}});}
    if let Some(ResultData::Snapshot{manifest,..})=&self.result{ui.label(format!("{} snapshot entries, complete: {}",manifest.files.len(),beforereset::complete(manifest)));}
   }
   ui.separator();ui.label("Never reset from this app. A checksum match is not proof of independent backup or successful restore.");
  });
    }
}
