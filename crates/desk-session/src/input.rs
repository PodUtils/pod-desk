//! Input injection with XTest: RDP scancodes (set 1) -> evdev codes -> X keycodes (+8),
//! Unicode key events through a spare keycode remapped on the fly (as xdotool does).

use anyhow::Context as _;
use ironrdp_server::{KeyboardEvent, MouseButton, MouseEvent, RdpServerInputHandler};
use tracing::warn;
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{self, ConnectionExt as _};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

pub struct Input {
    conn: RustConnection,
    root: u32,
    spare: u8,
    x: u16,
    y: u16,
}

impl Input {
    pub fn new(display: &str) -> anyhow::Result<Self> {
        let (conn, screen) = x11rb::connect(Some(display)).context("input: connect to X")?;
        let root = conn.setup().roots[screen].root;
        let (min, max) = (conn.setup().min_keycode, conn.setup().max_keycode);
        let map = conn.get_keyboard_mapping(min, max - min + 1)?.reply()?;
        let per = usize::from(map.keysyms_per_keycode);
        // The highest keycode with no keysym at all is ours for Unicode input.
        let spare = (min..=max)
            .rev()
            .find(|&kc| {
                let i = usize::from(kc - min) * per;
                map.keysyms[i..i + per].iter().all(|&k| k == 0)
            })
            .unwrap_or(max);
        Ok(Self {
            conn,
            root,
            spare,
            x: 0,
            y: 0,
        })
    }

    fn fake(&self, kind: u8, detail: u8) {
        let _ = self
            .conn
            .xtest_fake_input(kind, detail, 0, self.root, self.x as i16, self.y as i16, 0);
    }

    fn motion(&mut self, x: u16, y: u16) {
        self.x = x;
        self.y = y;
        self.fake(xproto::MOTION_NOTIFY_EVENT, 0);
    }

    fn unicode(&mut self, cp: u16, pressed: bool) {
        if pressed {
            let ks = if (0x20..=0x7e).contains(&cp) || (0xa0..=0xff).contains(&cp) {
                u32::from(cp)
            } else {
                0x0100_0000 | u32::from(cp)
            };
            if self.conn.change_keyboard_mapping(1, self.spare, 2, &[ks, ks]).is_err() {
                return;
            }
            let _ = self.conn.sync();
            self.fake(xproto::KEY_PRESS_EVENT, self.spare);
        } else {
            self.fake(xproto::KEY_RELEASE_EVENT, self.spare);
        }
    }
}

/// RDP scancode (set 1) to Linux evdev code; X keycode = evdev + 8.
fn evdev(code: u8, extended: bool) -> Option<u8> {
    if !extended {
        return (1..=0x58).contains(&code).then_some(code);
    }
    Some(match code {
        0x1C => 96,  // KP Enter
        0x1D => 97,  // Right Ctrl
        0x35 => 98,  // KP /
        0x37 => 99,  // Print
        0x38 => 100, // Right Alt
        0x47 => 102, // Home
        0x48 => 103, // Up
        0x49 => 104, // Page Up
        0x4B => 105, // Left
        0x4D => 106, // Right
        0x4F => 107, // End
        0x50 => 108, // Down
        0x51 => 109, // Page Down
        0x52 => 110, // Insert
        0x53 => 111, // Delete
        0x5B => 125, // Left Meta
        0x5C => 126, // Right Meta
        0x5D => 127, // Menu
        _ => return None,
    })
}

impl RdpServerInputHandler for Input {
    fn keyboard(&mut self, event: KeyboardEvent) {
        match event {
            KeyboardEvent::Pressed { code, extended } => {
                if let Some(c) = evdev(code, extended) {
                    self.fake(xproto::KEY_PRESS_EVENT, c + 8);
                }
            }
            KeyboardEvent::Released { code, extended } => {
                if let Some(c) = evdev(code, extended) {
                    self.fake(xproto::KEY_RELEASE_EVENT, c + 8);
                }
            }
            KeyboardEvent::UnicodePressed(cp) => self.unicode(cp, true),
            KeyboardEvent::UnicodeReleased(cp) => self.unicode(cp, false),
            _ => {}
        }
        if let Err(e) = self.conn.flush() {
            warn!(%e, "X input flush");
        }
    }

    fn mouse(&mut self, event: MouseEvent) {
        match event {
            MouseEvent::Move { x, y } => self.motion(x, y),
            MouseEvent::Button { x, y, button, pressed } => {
                self.motion(x, y);
                let b = match button {
                    MouseButton::Left => 1,
                    MouseButton::Middle => 2,
                    MouseButton::Right => 3,
                    MouseButton::X1 => 8,
                    MouseButton::X2 => 9,
                    _ => 1,
                };
                self.fake(
                    if pressed {
                        xproto::BUTTON_PRESS_EVENT
                    } else {
                        xproto::BUTTON_RELEASE_EVENT
                    },
                    b,
                );
            }
            MouseEvent::VerticalScroll { value } => {
                let b = if value > 0 { 4 } else { 5 };
                for _ in 0..(i32::from(value).abs() / 120).max(1) {
                    self.fake(xproto::BUTTON_PRESS_EVENT, b);
                    self.fake(xproto::BUTTON_RELEASE_EVENT, b);
                }
            }
            MouseEvent::HorizontalScroll { value } => {
                let b = if value > 0 { 7 } else { 6 };
                for _ in 0..(i32::from(value).abs() / 120).max(1) {
                    self.fake(xproto::BUTTON_PRESS_EVENT, b);
                    self.fake(xproto::BUTTON_RELEASE_EVENT, b);
                }
            }
            _ => {}
        }
        if let Err(e) = self.conn.flush() {
            warn!(%e, "X input flush");
        }
    }
}
