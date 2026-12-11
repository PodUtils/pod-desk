//! Audio output (RDPSND): PCM from the session's PulseAudio monitor via `parec`, 20 ms waves,
//! silence not sent (an idle desktop costs 0 bit/s).

use std::io::Read as _;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use ironrdp_rdpsnd::pdu::{AudioFormat, WaveFormat};
use ironrdp_rdpsnd::server::{NegotiatedFormat, RdpsndError, RdpsndServerHandler, RdpsndServerMessage};
use ironrdp_server::{ServerEvent, ServerEventSender, SoundServerFactory};
use tokio::sync::mpsc::UnboundedSender;
use tracing::info;

use crate::stats::Stats;

type Sender = Arc<Mutex<Option<UnboundedSender<ServerEvent>>>>;

pub struct SoundFactory {
    enabled: bool,
    ev: Sender,
    stats: Arc<Stats>,
}

impl SoundFactory {
    pub fn new(enabled: bool, stats: Arc<Stats>) -> Self {
        Self {
            enabled,
            ev: Arc::default(),
            stats,
        }
    }
}

impl ServerEventSender for SoundFactory {
    fn set_sender(&mut self, sender: UnboundedSender<ServerEvent>) {
        *self.ev.lock().unwrap() = Some(sender);
    }
}

impl SoundServerFactory for SoundFactory {
    fn build_backend(&self) -> Box<dyn RdpsndServerHandler> {
        Box::new(Snd {
            formats: if self.enabled {
                vec![pcm(48_000), pcm(44_100)]
            } else {
                Vec::new()
            },
            ev: Arc::clone(&self.ev),
            stats: Arc::clone(&self.stats),
            child: None,
        })
    }
}

fn pcm(rate: u32) -> AudioFormat {
    AudioFormat {
        format: WaveFormat::PCM,
        n_channels: 2,
        n_samples_per_sec: rate,
        n_avg_bytes_per_sec: rate * 4,
        n_block_align: 4,
        bits_per_sample: 16,
        data: None,
    }
}

struct Snd {
    formats: Vec<AudioFormat>,
    ev: Sender,
    stats: Arc<Stats>,
    child: Option<Child>,
}

impl std::fmt::Debug for Snd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snd").finish_non_exhaustive()
    }
}

impl RdpsndServerHandler for Snd {
    fn get_formats(&self) -> &[AudioFormat] {
        &self.formats
    }

    fn choose_format<'a>(&mut self, common: &'a [NegotiatedFormat]) -> Option<&'a NegotiatedFormat> {
        common.first()
    }

    fn start(&mut self, format: &NegotiatedFormat) -> Result<(), Box<dyn RdpsndError>> {
        let rate = format.format().n_samples_per_sec;
        let mut child = Command::new("parec")
            .args([
                "--raw",
                "--format=s16le",
                &format!("--rate={rate}"),
                "--channels=2",
                "--latency-msec=20",
                "-d",
                "@DEFAULT_MONITOR@",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| Box::new(e) as Box<dyn RdpsndError>)?;
        let mut out = child.stdout.take().expect("piped");
        let (ev, stats) = (Arc::clone(&self.ev), Arc::clone(&self.stats));
        info!(rate, "audio: capturing the PulseAudio monitor");
        std::thread::spawn(move || {
            let chunk = (rate as usize / 50) * 4;
            let mut buf = vec![0u8; chunk];
            let mut ts: u32 = 0;
            while out.read_exact(&mut buf).is_ok() {
                ts = ts.wrapping_add(20);
                if buf.iter().all(|&b| b == 0) {
                    continue;
                }
                stats.audio_waves.fetch_add(1, Relaxed);
                stats.audio_bytes.fetch_add(buf.len() as u64, Relaxed);
                if let Some(tx) = ev.lock().unwrap().as_ref() {
                    let _ = tx.send(ServerEvent::Rdpsnd(RdpsndServerMessage::Wave(buf.clone(), ts)));
                }
            }
        });
        self.child = Some(child);
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for Snd {
    fn drop(&mut self) {
        self.stop();
    }
}
