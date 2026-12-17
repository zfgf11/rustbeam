use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use crate::Result;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Lightweight HTTP + WebSocket server that streams H.264 Annex-B frames to any browser.
pub struct WebShareServer {
    url: String,
    pin: String,
    tx: broadcast::Sender<Arc<Vec<u8>>>,
    last_keyframe: Arc<Mutex<Option<Arc<Vec<u8>>>>>,
    task: JoinHandle<()>,
}

impl WebShareServer {
    /// Starts the browser-sharing server on `0.0.0.0:<port>` (or an ephemeral port if busy).
    pub async fn start(advertised_host: &str, port: u16, pin: impl Into<String>) -> Result<Self> {
        let listener = match TcpListener::bind(("0.0.0.0", port)).await {
            Ok(listener) => listener,
            Err(_) => TcpListener::bind(("0.0.0.0", 0)).await?,
        };
        let actual_port = listener.local_addr()?.port();
        let host = if advertised_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            advertised_host.trim()
        };
        let url = format!("http://{host}:{actual_port}");
        let pin = pin.into();
        let (tx, _) = broadcast::channel::<Arc<Vec<u8>>>(256);
        let last_keyframe: Arc<Mutex<Option<Arc<Vec<u8>>>>> = Arc::new(Mutex::new(None));
        let server_tx = tx.clone();
        let server_kf = Arc::clone(&last_keyframe);
        let server_pin = pin.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_tx = server_tx.clone();
                let conn_kf = Arc::clone(&server_kf);
                let conn_pin = server_pin.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, conn_tx, conn_kf, &conn_pin).await;
                });
            }
        });

        Ok(Self {
            url,
            pin,
            tx,
            last_keyframe,
            task,
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn pin(&self) -> &str {
        &self.pin
    }

    /// Broadcasts an H.264 Annex-B frame (`[flags:1][timestamp_us:8 BE][payload]`) to connected browsers.
    pub fn push_video_frame(&self, data: &[u8], timestamp_us: u64, keyframe: bool) {
        if data.is_empty() {
            return;
        }
        if !keyframe && self.tx.receiver_count() == 0 {
            return;
        }
        let mut packet = Vec::with_capacity(9 + data.len());
        packet.push(u8::from(keyframe));
        packet.extend_from_slice(&timestamp_us.to_be_bytes());
        packet.extend_from_slice(data);
        let arc_packet = Arc::new(packet);
        if keyframe {
            if let Ok(mut guard) = self.last_keyframe.lock() {
                *guard = Some(Arc::clone(&arc_packet));
            }
        }
        if self.tx.receiver_count() > 0 {
            let _ = self.tx.send(arc_packet);
        }
    }

    /// Broadcasts 48 kHz stereo Float32 LE PCM (`[2u8][timestamp_us:8 BE][pcm]`) to connected browsers.
    pub fn push_audio_frame(&self, pcm_f32_le: &[u8], timestamp_us: u64) {
        if pcm_f32_le.is_empty() || self.tx.receiver_count() == 0 {
            return;
        }
        let mut packet = Vec::with_capacity(9 + pcm_f32_le.len());
        packet.push(2);
        packet.extend_from_slice(&timestamp_us.to_be_bytes());
        packet.extend_from_slice(pcm_f32_le);
        let _ = self.tx.send(Arc::new(packet));
    }
}

impl Drop for WebShareServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    tx: broadcast::Sender<Arc<Vec<u8>>>,
    last_keyframe: Arc<Mutex<Option<Arc<Vec<u8>>>>>,
    expected_pin: &str,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 8192];
    let mut total = 0;
    loop {
        if total == buf.len() {
            return Ok(());
        }
        let n = stream.read(&mut buf[total..]).await?;
        if n == 0 {
            return Ok(());
        }
        total += n;
        if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    let request = String::from_utf8_lossy(&buf[..total]);
    let mut lines = request.lines();
    let request_line = lines.next().unwrap_or_default();
    let target = request_line.split_whitespace().nth(1).unwrap_or("/");

    if let Some(query) = target.strip_prefix("/ws") {
        let provided_pin = extract_query_param(query, "pin").unwrap_or_default();
        if provided_pin != expected_pin {
            let resp = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 11\r\nConnection: close\r\n\r\nInvalid PIN";
            stream.write_all(resp).await?;
            return Ok(());
        }
        let ws_key = lines
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case("Sec-WebSocket-Key"))
            .map(|(_, value)| value.trim().to_string());
        let Some(ws_key) = ws_key else {
            let resp = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(resp).await?;
            return Ok(());
        };
        let accept = websocket_accept(&ws_key);
        let handshake = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(handshake.as_bytes()).await?;

        let mut rx = tx.subscribe();
        let initial_kf = last_keyframe.lock().ok().and_then(|g| g.clone());
        if let Some(kf) = initial_kf {
            if write_ws_binary(&mut stream, &kf).await.is_err() {
                return Ok(());
            }
        }
        loop {
            match rx.recv().await {
                Ok(frame) => {
                    if write_ws_binary(&mut stream, &frame).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        return Ok(());
    }

    let html = PLAYER_HTML;
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        html.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(html.as_bytes()).await?;
    Ok(())
}

fn extract_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    let qs = query.strip_prefix('?')?;
    qs.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then_some(v)
    })
}

async fn write_ws_binary(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push(0x82); // FIN + binary opcode
    if payload.len() <= 125 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await?;
    Ok(())
}

fn websocket_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&sha1(&input))
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((triple >> 6) & 0x3F) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(triple & 0x3F) as usize] as char } else { '=' });
    }
    out
}

const PLAYER_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<title>VectorBeam Browser Receiver</title>
<style>
  html, body { margin: 0; height: 100%; background: #000; color: #f5f7fa; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; overflow: hidden; touch-action: manipulation; -webkit-user-select: none; user-select: none; }
  #stage { position: fixed; inset: 0; width: 100dvw; height: 100dvh; display: flex; align-items: center; justify-content: center; }
  canvas { max-width: 100dvw; max-height: 100dvh; width: auto; height: auto; object-fit: contain; background: #000; }
  #fsVideo { position: fixed; width: 1px; height: 1px; opacity: 0; pointer-events: none; }
  #gate { position: fixed; inset: 0; display: flex; align-items: center; justify-content: center; background: #090d14; }
  .card { background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.12); border-radius: 18px; padding: 28px 32px; width: 320px; text-align: center; }
  h1 { margin: 0 0 6px; font-size: 20px; font-weight: 600; }
  p { margin: 0 0 18px; font-size: 13px; color: #94a3b8; }
  input { width: 100%; box-sizing: border-box; padding: 12px; border-radius: 10px; border: 1px solid rgba(255,255,255,0.18); background: #0f172a; color: #fff; font-size: 20px; letter-spacing: 6px; text-align: center; font-family: ui-monospace, monospace; }
  button { margin-top: 12px; width: 100%; padding: 11px; border: 0; border-radius: 10px; background: #06b6d4; color: #041017; font-size: 14px; font-weight: 600; cursor: pointer; }
  #hud { position: fixed; top: 12px; left: 50%; transform: translateX(-50%); display: none; align-items: center; gap: 10px; background: rgba(15,23,42,0.72); backdrop-filter: blur(12px); border: 1px solid rgba(255,255,255,0.14); border-radius: 999px; padding: 6px 14px; font-size: 12px; }
  #hud button { margin: 0; width: auto; padding: 4px 10px; border-radius: 999px; font-size: 11px; }
  #err { margin-top: 10px; font-size: 12px; color: #f87171; min-height: 16px; }
</style>
</head>
<body>
<div id="stage"><canvas id="screen"></canvas></div>
<video id="fsVideo" playsinline muted></video>
<div id="hud"><span id="stats">Connecting…</span><button id="muteBtn">Mute</button><button id="fsBtn">Fullscreen</button></div>
<div id="gate">
  <div class="card">
    <h1>VectorBeam</h1>
    <p>Enter the 6-digit PIN shown on the sender</p>
    <input id="pin" maxlength="6" inputmode="numeric" placeholder="000000" autofocus>
    <button id="connectBtn">Connect</button>
    <div id="err"></div>
  </div>
</div>
<script>
(() => {
  const gate = document.getElementById('gate');
  const pinInput = document.getElementById('pin');
  const connectBtn = document.getElementById('connectBtn');
  const errEl = document.getElementById('err');
  const hud = document.getElementById('hud');
  const statsEl = document.getElementById('stats');
  const canvas = document.getElementById('screen');
  const fsVideo = document.getElementById('fsVideo');
  const ctx = canvas.getContext('2d');
  const fsBtn = document.getElementById('fsBtn');
  const muteBtn = document.getElementById('muteBtn');
  let immersive = false;
  let fsStream = null;
  let muted = false;
  let audioCtx = null;
  let nextAudioTime = 0;

  muteBtn.onclick = () => {
    muted = !muted;
    muteBtn.textContent = muted ? 'Unmute' : 'Mute';
    if (!muted && audioCtx && audioCtx.state === 'suspended') {
      audioCtx.resume().catch(() => {});
    }
  };
  fsBtn.onclick = () => {
    const docEl = document.documentElement;
    if (document.fullscreenElement || document.webkitFullscreenElement) {
      (document.exitFullscreen || document.webkitExitFullscreen)?.call(document);
      return;
    }
    const req = docEl.requestFullscreen || docEl.webkitRequestFullscreen;
    if (req) {
      Promise.resolve(req.call(docEl)).catch(() => {
        immersive = !immersive;
        hud.style.display = immersive ? 'none' : 'flex';
      });
      return;
    }
    if (typeof fsVideo.webkitEnterFullscreen === 'function' && typeof canvas.captureStream === 'function') {
      try {
        if (!fsStream) {
          fsStream = canvas.captureStream(60);
          fsVideo.srcObject = fsStream;
        }
        Promise.resolve(fsVideo.play()).then(() => {
          fsVideo.webkitEnterFullscreen();
        }).catch(() => {
          immersive = !immersive;
          hud.style.display = immersive ? 'none' : 'flex';
        });
        return;
      } catch {}
    }
    immersive = !immersive;
    hud.style.display = immersive ? 'none' : 'flex';
  };
  canvas.addEventListener('click', () => {
    if (immersive) {
      immersive = false;
      hud.style.display = 'flex';
    }
  });

  let decoder = null;
  let seenKey = false;
  let frames = 0;
  let lastTick = performance.now();

  function startStream() {
    const pin = pinInput.value.replace(/\D/g, '');
    if (pin.length !== 6) { errEl.textContent = 'Enter a 6-digit PIN.'; return; }
    if (!('VideoDecoder' in window)) { errEl.textContent = 'Browser lacks WebCodecs VideoDecoder.'; return; }
    errEl.textContent = '';

    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (AudioCtx && !audioCtx) {
      try {
        audioCtx = new AudioCtx({ sampleRate: 48000 });
        nextAudioTime = audioCtx.currentTime;
      } catch {}
    }
    if (audioCtx && audioCtx.state === 'suspended') {
      audioCtx.resume().catch(() => {});
    }

    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${proto}://${location.host}/ws?pin=${pin}`);
    ws.binaryType = 'arraybuffer';

    decoder = new VideoDecoder({
      output(frame) {
        if (canvas.width !== frame.displayWidth || canvas.height !== frame.displayHeight) {
          canvas.width = frame.displayWidth;
          canvas.height = frame.displayHeight;
        }
        ctx.drawImage(frame, 0, 0);
        frame.close();
        frames++;
        const now = performance.now();
        if (now - lastTick >= 1000) {
          statsEl.textContent = `${Math.round((frames * 1000) / (now - lastTick))} FPS · Browser Live`;
          frames = 0;
          lastTick = now;
        }
      },
      error(e) { console.error(e); }
    });
    decoder.configure({ codec: 'avc1.640033', optimizeForLatency: true });

    ws.onopen = () => {
      gate.style.display = 'none';
      hud.style.display = 'flex';
      statsEl.textContent = 'Waiting for video…';
    };
    ws.onerror = () => { errEl.textContent = 'Connection failed or invalid PIN.'; };
    ws.onclose = () => {
      gate.style.display = 'flex';
      hud.style.display = 'none';
      errEl.textContent = 'Disconnected.';
      seenKey = false;
      try { decoder?.close(); } catch {}
    };
    ws.onmessage = (ev) => {
      const buf = new Uint8Array(ev.data);
      if (buf.length <= 9) return;
      const kind = buf[0];
      if (kind === 2) {
        if (muted || !audioCtx) return;
        const pcmBytes = buf.length - 9;
        const sampleCount = Math.floor(pcmBytes / 8);
        if (sampleCount <= 0) return;
        const audioBuf = audioCtx.createBuffer(2, sampleCount, 48000);
        const left = audioBuf.getChannelData(0);
        const right = audioBuf.getChannelData(1);
        const view = new DataView(buf.buffer, buf.byteOffset + 9, sampleCount * 8);
        for (let i = 0; i < sampleCount; i++) {
          left[i] = view.getFloat32(i * 8, true);
          right[i] = view.getFloat32(i * 8 + 4, true);
        }
        const now = audioCtx.currentTime;
        if (nextAudioTime < now || nextAudioTime > now + 0.25) {
          nextAudioTime = now + 0.02;
        }
        const src = audioCtx.createBufferSource();
        src.buffer = audioBuf;
        src.connect(audioCtx.destination);
        src.start(nextAudioTime);
        nextAudioTime += audioBuf.duration;
        return;
      }
      const isKey = kind === 1;
      if (!seenKey && !isKey) return;
      seenKey = true;
      const view = new DataView(buf.buffer, buf.byteOffset, 9);
      const ts = Number(view.getBigUint64(1, false));
      try {
        decoder.decode(new EncodedVideoChunk({
          type: isKey ? 'key' : 'delta',
          timestamp: ts,
          data: buf.subarray(9),
        }));
      } catch (e) { console.error(e); }
    };
  }

  connectBtn.onclick = startStream;
  pinInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') startStream(); });
})();
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn serves_player_validates_pin_and_streams_ws_frames() {
        let server = WebShareServer::start("127.0.0.1", 0, "123456").await.unwrap();
        let addr = server.url().strip_prefix("http://").unwrap().to_string();

        // 1. GET / returns HTML player
        let mut http = TcpStream::connect(&addr).await.unwrap();
        http.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut resp = Vec::new();
        http.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        assert!(resp_str.contains("VectorBeam Browser Receiver"));

        // 2. Wrong PIN on /ws returns 403
        let mut bad_ws = TcpStream::connect(&addr).await.unwrap();
        bad_ws
            .write_all(b"GET /ws?pin=000000 HTTP/1.1\r\nHost: localhost\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
            .await
            .unwrap();
        let mut bad_resp = vec![0u8; 256];
        let n = bad_ws.read(&mut bad_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&bad_resp[..n]).starts_with("HTTP/1.1 403"));

        // 3. Valid PIN upgrades to 101 and receives pushed frame
        let mut ws = TcpStream::connect(&addr).await.unwrap();
        ws.write_all(b"GET /ws?pin=123456 HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
            .await
            .unwrap();
        let mut hdr = vec![0u8; 512];
        let hn = ws.read(&mut hdr).await.unwrap();
        let hdr_str = String::from_utf8_lossy(&hdr[..hn]);
        assert!(hdr_str.starts_with("HTTP/1.1 101"));
        assert!(hdr_str.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        server.push_video_frame(b"h264-test", 777, true);
        let mut frame = [0u8; 20];
        ws.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame[0], 0x82);
        assert_eq!(frame[1], 18); // 9 header bytes + 9 payload bytes
        assert_eq!(frame[2], 1); // keyframe flag
        assert_eq!(&frame[11..20], b"h264-test");

        server.push_audio_frame(b"pcm12345", 888);
        let mut audio_frame = [0u8; 19];
        ws.read_exact(&mut audio_frame).await.unwrap();
        assert_eq!(audio_frame[0], 0x82);
        assert_eq!(audio_frame[1], 17); // 9 header bytes + 8 payload bytes
        assert_eq!(audio_frame[2], 2); // audio type byte
        assert_eq!(&audio_frame[11..19], b"pcm12345");
    }
}
