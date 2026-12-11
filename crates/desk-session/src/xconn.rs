//! X11 capture: MIT-SHM (memfd) full-screen grabs, XDamage to know when anything changed (idle = no
//! grabs, no frames), XFixes for the cursor shape, ConfigureNotify on the root for resizes.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use anyhow::Context as _;
use x11rb::connection::{Connection, RequestConnection as _};
use x11rb::protocol::Event;
use x11rb::protocol::damage::{self, ConnectionExt as _};
use x11rb::protocol::shm::ConnectionExt as _;
use x11rb::protocol::xfixes::{self, ConnectionExt as _};
use x11rb::protocol::xproto::{self, ConnectionExt as _};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

#[derive(Default, Debug)]
pub struct XEvents {
    pub damage: bool,
    pub cursor: bool,
    pub resized: bool,
}

pub struct Cursor {
    pub width: u16,
    pub height: u16,
    pub hot_x: u16,
    pub hot_y: u16,
    /// 32bpp BGRA rows, bottom-up (the RDP colour-pointer XOR mask layout).
    pub bgra_bottom_up: Vec<u8>,
}

pub struct XCapture {
    conn: RustConnection,
    root: u32,
    pub width: u16,
    pub height: u16,
    seg: u32,
    ptr: *mut u8,
    len: usize,
    damage: u32,
}

// SAFETY: the mapping is owned by this struct and only touched through &mut self / &self of one thread at a time.
unsafe impl Send for XCapture {}

impl XCapture {
    pub fn new(display: &str) -> anyhow::Result<Self> {
        let (conn, screen) = x11rb::connect(Some(display)).with_context(|| format!("connect to X {display}"))?;
        let root = conn.setup().roots[screen].root;
        conn.prefetch_extension_information(damage::X11_EXTENSION_NAME)?;
        conn.damage_query_version(1, 1)?.reply().context("XDamage")?;
        conn.xfixes_query_version(5, 0)?.reply().context("XFixes")?;
        conn.shm_query_version()?.reply().context("MIT-SHM")?;
        let damage = conn.generate_id()?;
        conn.damage_create(damage, root, damage::ReportLevel::NON_EMPTY)?;
        conn.xfixes_select_cursor_input(root, xfixes::CursorNotifyMask::DISPLAY_CURSOR)?;
        conn.change_window_attributes(
            root,
            &xproto::ChangeWindowAttributesAux::new().event_mask(xproto::EventMask::STRUCTURE_NOTIFY),
        )?;
        let geo = conn.get_geometry(root)?.reply()?;
        let mut me = Self {
            conn,
            root,
            width: geo.width,
            height: geo.height,
            seg: 0,
            ptr: std::ptr::null_mut(),
            len: 0,
            damage,
        };
        me.alloc_shm()?;
        me.conn.flush()?;
        Ok(me)
    }

    fn alloc_shm(&mut self) -> anyhow::Result<()> {
        if self.seg != 0 {
            self.conn.shm_detach(self.seg)?;
            // SAFETY: ptr/len came from the mmap below.
            unsafe { libc::munmap(self.ptr.cast(), self.len) };
            self.seg = 0;
        }
        let len = usize::from(self.width) * usize::from(self.height) * 4;
        // SAFETY: plain libc calls; every result is checked.
        let fd = unsafe { libc::memfd_create(c"pod-desk-shm".as_ptr(), libc::MFD_CLOEXEC) };
        anyhow::ensure!(fd >= 0, "memfd_create failed");
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        anyhow::ensure!(
            unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) } == 0,
            "ftruncate"
        );
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        anyhow::ensure!(ptr != libc::MAP_FAILED, "mmap");
        let seg = self.conn.generate_id()?;
        self.conn.shm_attach_fd(seg, fd, false)?;
        self.conn.sync()?;
        self.seg = seg;
        self.ptr = ptr.cast();
        self.len = len;
        Ok(())
    }

    pub fn fd(&self) -> RawFd {
        self.conn.stream().as_raw_fd()
    }

    pub fn flush(&self) -> anyhow::Result<()> {
        self.conn.flush()?;
        Ok(())
    }

    pub fn drain(&mut self) -> anyhow::Result<XEvents> {
        let mut ev = XEvents::default();
        while let Some(e) = self.conn.poll_for_event()? {
            match e {
                Event::DamageNotify(_) => ev.damage = true,
                Event::XfixesCursorNotify(_) => ev.cursor = true,
                Event::ConfigureNotify(c) if c.window == self.root => ev.resized = true,
                _ => {}
            }
        }
        Ok(ev)
    }

    /// Re-arms XDamage (ReportLevel NonEmpty reports once until subtracted).
    pub fn damage_subtract(&self) -> anyhow::Result<()> {
        self.conn.damage_subtract(self.damage, x11rb::NONE, x11rb::NONE)?;
        Ok(())
    }

    /// Re-reads the root size; reallocates the SHM segment when it changed.
    pub fn refresh_geometry(&mut self) -> anyhow::Result<bool> {
        let geo = self.conn.get_geometry(self.root)?.reply()?;
        if (geo.width, geo.height) == (self.width, self.height) {
            return Ok(false);
        }
        self.width = geo.width;
        self.height = geo.height;
        self.alloc_shm()?;
        Ok(true)
    }

    /// Grabs the whole root window into the SHM segment: BGRX, stride width*4. `None` when the X screen
    /// changed size under us (the grab of the old size fails with BadMatch): the geometry is re-read and
    /// the caller tries again on its next pass, so a resize race never ends the pipeline.
    pub fn capture(&mut self) -> anyhow::Result<Option<&[u8]>> {
        let reply = self
            .conn
            .shm_get_image(
                self.root,
                0,
                0,
                self.width,
                self.height,
                !0,
                xproto::ImageFormat::Z_PIXMAP.into(),
                self.seg,
                0,
            )?
            .reply();
        match reply {
            Ok(_) => {}
            Err(x11rb::errors::ReplyError::X11Error(e)) => {
                tracing::info!(?e.error_kind, w = self.width, h = self.height, "grab refused (screen resized?); re-reading the size");
                self.refresh_geometry()?;
                return Ok(None);
            }
            Err(e) => return Err(anyhow::Error::new(e).context("ShmGetImage")),
        }
        // SAFETY: the server has written the image before replying; len matches the mapping.
        Ok(Some(unsafe { std::slice::from_raw_parts(self.ptr, self.len) }))
    }

    /// Releases every key and mouse button that is down: what this server pressed and never released
    /// (`held`, which also covers buttons 6-9 that the core pointer mask does not show), and whatever X
    /// believes is down (keymap, buttons 1-5). A browser that vanishes mid-keypress (crash, tab closed,
    /// session taken over) never sends the release, and the key would stay held.
    pub fn release_all_input(&self, held: &std::sync::Mutex<crate::input::Held>) -> anyhow::Result<usize> {
        use x11rb::protocol::xtest::ConnectionExt as _;
        let (mut keys, mut buttons) = {
            let mut h = held.lock().unwrap();
            (std::mem::take(&mut h.keys), std::mem::take(&mut h.buttons))
        };
        let map = self.conn.query_keymap()?.reply()?.keys;
        for (i, byte) in map.iter().enumerate() {
            for bit in 0..8 {
                if byte & (1 << bit) != 0 {
                    keys.insert((i * 8 + bit) as u8);
                }
            }
        }
        let mask = u16::from(self.conn.query_pointer(self.root)?.reply()?.mask);
        for (b, m) in [(1u8, 0x100u16), (2, 0x200), (3, 0x400), (4, 0x800), (5, 0x1000)] {
            if mask & m != 0 {
                buttons.insert(b);
            }
        }
        for &kc in &keys {
            self.conn
                .xtest_fake_input(xproto::KEY_RELEASE_EVENT, kc, 0, self.root, 0, 0, 0)?;
        }
        for &b in &buttons {
            self.conn
                .xtest_fake_input(xproto::BUTTON_RELEASE_EVENT, b, 0, self.root, 0, 0, 0)?;
        }
        self.conn.flush()?;
        Ok(keys.len() + buttons.len())
    }

    pub fn cursor(&self) -> anyhow::Result<Cursor> {
        let r = self.conn.xfixes_get_cursor_image()?.reply()?;
        let (w, h) = (usize::from(r.width), usize::from(r.height));
        let mut out = Vec::with_capacity(w * h * 4);
        for row in (0..h).rev() {
            for px in &r.cursor_image[row * w..row * w + w] {
                // XFixes: ARGB premultiplied, native endian -> BGRA bytes.
                out.extend_from_slice(&px.to_le_bytes());
            }
        }
        Ok(Cursor {
            width: r.width,
            height: r.height,
            hot_x: r.xhot,
            hot_y: r.yhot,
            bgra_bottom_up: out,
        })
    }
}

impl Drop for XCapture {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: see alloc_shm.
            unsafe { libc::munmap(self.ptr.cast(), self.len) };
        }
    }
}

/// Waits until one of `fds` is readable or `timeout_ms` passes.
pub fn wait_fds(fds: &[RawFd], timeout_ms: i32) {
    let mut p: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    // SAFETY: p is a valid array of pollfd.
    unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, timeout_ms) };
}

/// One xrandr change at a time in this process: the initial size (a tokio blocking task) and a layout
/// request (the pipeline thread) can otherwise race, and two `--newmode`/`--output` sequences interleave.
static XRANDR: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Resizes the X screen with RandR (Xvnc accepts any size through a new mode). The modes this server
/// added before (`pdWxH`) and no longer uses are deleted, so the mode list does not grow per resize.
pub fn xrandr_resize(display: &str, width: u16, height: u16) -> anyhow::Result<()> {
    let _guard = XRANDR.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let name = format!("pd{width}x{height}");
    let run = |args: &[&str]| {
        std::process::Command::new("xrandr")
            .env("DISPLAY", display)
            .args(args)
            .stderr(std::process::Stdio::null())
            .status()
    };
    let current = xrandr_current(display);
    let (output, modes) = current.as_deref().map(parse_xrandr).unwrap_or_default();
    let output = output.unwrap_or_else(|| "VNC-0".into());
    if !modes.iter().any(|m| m.name == name) {
        let (w, h) = (width.to_string(), height.to_string());
        let _ = run(&["--newmode", &name, "0", &w, &w, &w, &w, &h, &h, &h, &h]);
        let _ = run(&["--addmode", &output, &name]);
    }
    let st = run(&["--output", &output, "--mode", &name])?;
    anyhow::ensure!(st.success(), "xrandr --mode {name} failed");
    for m in modes
        .iter()
        .filter(|m| m.name.starts_with("pd") && m.name != name && !m.current)
    {
        let _ = run(&["--delmode", &output, &m.name]);
        let _ = run(&["--rmmode", &m.name]);
    }
    Ok(())
}

fn xrandr_current(display: &str) -> Option<String> {
    let out = std::process::Command::new("xrandr")
        .env("DISPLAY", display)
        .arg("--current")
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[derive(Debug, PartialEq, Eq)]
struct Mode {
    name: String,
    current: bool,
}

/// The first connected output of `xrandr --current` and its modes.
fn parse_xrandr(text: &str) -> (Option<String>, Vec<Mode>) {
    let mut output = None;
    let mut modes = Vec::new();
    for line in text.lines() {
        if !line.starts_with(' ') {
            if output.is_some() {
                break;
            }
            if line.contains(" connected") {
                output = line.split_whitespace().next().map(String::from);
            }
            continue;
        }
        if output.is_some()
            && let Some(name) = line.split_whitespace().next()
        {
            modes.push(Mode {
                name: name.to_string(),
                current: line.contains('*'),
            });
        }
    }
    (output, modes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xvnc_output() {
        let t = [
            "Screen 0: minimum 32 x 32, current 1600 x 900, maximum 32768 x 32768",
            "VNC-0 connected primary 1600x900+0+0 0mm x 0mm",
            "   1920x1080     60.00 +",
            "   pd1600x900     0.00*",
            "   pd1280x720     0.00  ",
            "DUMMY disconnected",
            "   640x480 60.00",
        ]
        .join("\n");
        let t = t.as_str();
        let (out, modes) = parse_xrandr(t);
        assert_eq!(out.as_deref(), Some("VNC-0"));
        let names: Vec<_> = modes.iter().map(|m| (m.name.as_str(), m.current)).collect();
        assert_eq!(
            names,
            vec![("1920x1080", false), ("pd1600x900", true), ("pd1280x720", false)]
        );
    }

    #[test]
    fn no_connected_output() {
        assert_eq!(parse_xrandr("Screen 0: minimum 1 x 1\n"), (None, vec![]));
    }
}
