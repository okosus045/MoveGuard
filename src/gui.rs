use eframe::egui;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};
enum Event {
    Progress(usize),
    Done(Result<moveguard::Report, String>),
}
struct App {
    target: String,
    scopes: String,
    local: bool,
    out: String,
    query: String,
    status: String,
    result: Option<moveguard::Report>,
    worker: Option<mpsc::Receiver<Event>>,
    cancel: Arc<AtomicBool>,
}
pub fn run(target: Option<PathBuf>, scopes: Vec<PathBuf>) -> eframe::Result {
    eframe::run_native(
        "MoveGuard",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_inner_size([1040., 740.]),
            ..Default::default()
        },
        Box::new(move |_| {
            Ok(Box::new(App {
                target: target
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                scopes: scopes
                    .iter()
                    .map(|p| p.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("\n"),
                local: false,
                out: String::new(),
                query: String::new(),
                status: "Ready".into(),
                result: None,
                worker: None,
                cancel: Arc::new(AtomicBool::new(false)),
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
                    Event::Progress(n) => self.status = format!("{n} directory entries inspected"),
                    Event::Done(r) => done = Some(r),
                }
            }
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if let Some(r) = done {
            self.worker = None;
            match r {
                Ok(r) => {
                    self.status = format!(
                        "{} references • {} examined • {} bytes{}",
                        r.findings.len(),
                        r.examined,
                        r.scanned_bytes,
                        if r.truncated || r.cancelled || r.findings_truncated {
                            " • INCOMPLETE"
                        } else {
                            ""
                        }
                    );
                    self.result = Some(r)
                }
                Err(e) => self.status = e,
            }
        }
        egui::CentralPanel::default().show(ctx,|ui|{
   ui.heading("MoveGuard");ui.label("LOCAL REFERENCE EVIDENCE / NEVER MOVES OR DELETES");ui.separator();
   ui.add_enabled_ui(self.worker.is_none(),|ui|{
    ui.horizontal(|ui|{ui.label("Target folder");ui.add(egui::TextEdit::singleline(&mut self.target).desired_width(620.))});
    ui.label("Scan roots (one explicit local folder path per line)");ui.add(egui::TextEdit::multiline(&mut self.scopes).desired_rows(3).desired_width(f32::INFINITY));
    ui.checkbox(&mut self.local,"Include local absolute paths (explicit disclosure; recognized markers still masked)");
    if ui.button("Scan references").clicked(){
     self.result=None;self.status="Scanning…".into();let(tx,rx)=mpsc::channel();self.worker=Some(rx);self.cancel=Arc::new(AtomicBool::new(false));let c=self.cancel.clone();
     let target=PathBuf::from(&self.target);let scopes=self.scopes.lines().map(str::trim).filter(|x|!x.is_empty()).map(PathBuf::from).collect::<Vec<_>>();let o=moveguard::Options{include_local_paths:self.local,..Default::default()};
     thread::spawn(move||{let r=moveguard::scan(&target,&scopes,o,&c,|n|{let _=tx.send(Event::Progress(n));});let _=tx.send(Event::Done(r));});
    }
   });
   ui.horizontal(|ui|{if ui.add_enabled(self.worker.is_some(),egui::Button::new("Cancel")).clicked(){self.cancel.store(true,Ordering::Relaxed);self.status="Cancelling…".into();}ui.label(&self.status);});
   ui.horizontal(|ui|{ui.label("Filter");ui.text_edit_singleline(&mut self.query);ui.label("New report JSON");ui.text_edit_singleline(&mut self.out);if ui.add_enabled(self.result.is_some()&&!self.out.is_empty(),egui::Button::new("Export")).clicked(){self.status=moveguard::save(&PathBuf::from(&self.out),self.result.as_ref().unwrap()).map(|_|"Saved new report".into()).unwrap_or_else(|e|e);}});
   ui.separator();if let Some(r)=&self.result{ui.label(format!("Skipped large {} • unreadable {} • excluded {}",r.skipped_large,r.skipped_unreadable,r.skipped_excluded));let q=self.query.to_lowercase();let rows=r.findings.iter().filter(|x|q.is_empty()||x.kind.to_lowercase().contains(&q)||x.source.to_lowercase().contains(&q)||x.target.to_lowercase().contains(&q)).collect::<Vec<_>>();egui::ScrollArea::both().show_rows(ui,45.,rows.len(),|ui,range|{for i in range{let f=rows[i];ui.horizontal(|ui|{ui.strong(&f.kind);ui.monospace(&f.source);ui.label(f.line.map(|x|x.to_string()).unwrap_or_else(||"metadata".into()));});ui.monospace(format!("→ {}",f.target));}});}
   ui.separator();ui.label("Static evidence only. No shortcut activation, script execution, network, movement or deletion.");
  });
    }
}
