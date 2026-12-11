//! Clipboard (CLIPRDR), text: browser -> X through xclip as soon as the client announces a change
//! (so Ctrl+V in any X application works), X -> browser announced on XFixes selection-owner changes
//! and rendered lazily with `xclip -o` when the client asks.

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend, CliprdrBackendFactory};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest, FileContentsResponse,
    FormatDataRequest, FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
use ironrdp_server::{CliprdrServerFactory, ServerEvent, ServerEventSender};
use tokio::sync::mpsc::UnboundedSender;
use tracing::{info, warn};
use x11rb::connection::Connection as _;
use x11rb::protocol::Event;
use x11rb::protocol::xfixes::{ConnectionExt as _, SelectionEventMask};
use x11rb::protocol::xproto::ConnectionExt as _;

type Sender = Arc<Mutex<Option<UnboundedSender<ServerEvent>>>>;

pub struct ClipFactory {
    display: String,
    ev: Sender,
    /// When we last set the X clipboard ourselves (to not echo it back).
    set_at: Arc<Mutex<Option<Instant>>>,
}

impl ClipFactory {
    pub fn new(display: String) -> Self {
        let me = Self {
            display,
            ev: Arc::default(),
            set_at: Arc::default(),
        };
        let (display, ev, set_at) = (me.display.clone(), Arc::clone(&me.ev), Arc::clone(&me.set_at));
        std::thread::Builder::new()
            .name("clip-watch".into())
            .spawn(move || {
                if let Err(e) = watch(&display, &ev, &set_at) {
                    warn!(%e, "clipboard watcher ended");
                }
            })
            .expect("spawn clip watcher");
        me
    }
}

fn send(ev: &Sender, msg: ClipboardMessage) {
    if let Some(tx) = ev.lock().unwrap().as_ref() {
        let _ = tx.send(ServerEvent::Clipboard(msg));
    }
}

fn watch(display: &str, ev: &Sender, set_at: &Mutex<Option<Instant>>) -> anyhow::Result<()> {
    let (conn, screen) = x11rb::connect(Some(display))?;
    let root = conn.setup().roots[screen].root;
    conn.xfixes_query_version(5, 0)?.reply()?;
    let clipboard = conn.intern_atom(false, b"CLIPBOARD")?.reply()?.atom;
    conn.xfixes_select_selection_input(root, clipboard, SelectionEventMask::SET_SELECTION_OWNER)?;
    conn.flush()?;
    loop {
        if let Event::XfixesSelectionNotify(_) = conn.wait_for_event()? {
            let ours = set_at
                .lock()
                .unwrap()
                .is_some_and(|t| t.elapsed() < Duration::from_millis(800));
            if !ours {
                info!("X clipboard changed: announcing text to the client");
                send(
                    ev,
                    ClipboardMessage::SendInitiateCopy(vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]),
                );
            }
        }
    }
}

impl ServerEventSender for ClipFactory {
    fn set_sender(&mut self, sender: UnboundedSender<ServerEvent>) {
        *self.ev.lock().unwrap() = Some(sender);
    }
}

impl CliprdrBackendFactory for ClipFactory {
    fn build_cliprdr_backend(&self) -> Box<dyn CliprdrBackend> {
        Box::new(ClipBackend {
            display: self.display.clone(),
            ev: Arc::clone(&self.ev),
            set_at: Arc::clone(&self.set_at),
            requested: None,
        })
    }
}

impl CliprdrServerFactory for ClipFactory {}

#[derive(Debug)]
struct ClipBackend {
    display: String,
    ev: Sender,
    set_at: Arc<Mutex<Option<Instant>>>,
    requested: Option<ClipboardFormatId>,
}

impl ironrdp_core::AsAny for ClipBackend {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
        self
    }
}

impl CliprdrBackend for ClipBackend {
    fn temporary_directory(&self) -> &str {
        "/tmp"
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {}

    fn on_request_format_list(&mut self) {}

    fn on_process_negotiated_capabilities(&mut self, _capabilities: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let pick = [ClipboardFormatId::CF_UNICODETEXT, ClipboardFormatId::CF_TEXT]
            .into_iter()
            .find(|f| available_formats.iter().any(|a| a.id() == *f));
        if let Some(f) = pick {
            self.requested = Some(f);
            send(&self.ev, ClipboardMessage::SendInitiatePaste(f));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let text = if request.format == ClipboardFormatId::CF_UNICODETEXT {
            Command::new("xclip")
                .env("DISPLAY", &self.display)
                .args(["-o", "-selection", "clipboard"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        } else {
            None
        };
        let resp = match text {
            Some(t) => OwnedFormatDataResponse::new_unicode_string(&t),
            None => OwnedFormatDataResponse::new_error(),
        };
        send(&self.ev, ClipboardMessage::SendFormatData(resp));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if response.is_error() {
            return;
        }
        let text = match self.requested.take() {
            Some(ClipboardFormatId::CF_TEXT) => response.to_string(),
            _ => response.to_unicode_string(),
        };
        let Ok(mut text) = text else { return };
        while text.ends_with('\0') {
            text.pop();
        }
        *self.set_at.lock().unwrap() = Some(Instant::now());
        for sel in ["clipboard", "primary"] {
            let child = Command::new("xclip")
                .env("DISPLAY", &self.display)
                .args(["-i", "-selection", sel])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            if let Ok(mut c) = child {
                if let Some(mut stdin) = c.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                let _ = c.wait();
            }
        }
        info!(chars = text.chars().count(), "client clipboard -> X clipboard");
    }

    fn on_file_contents_request(&mut self, _request: FileContentsRequest) {}

    fn on_file_contents_response(&mut self, _response: FileContentsResponse<'_>) {}

    fn on_lock(&mut self, _data_id: LockDataId) {}

    fn on_unlock(&mut self, _data_id: LockDataId) {}
}
