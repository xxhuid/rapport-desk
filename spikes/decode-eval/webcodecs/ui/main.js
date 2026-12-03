// Option B: decode H.264 (Annex-B) with WebCodecs, draw to a canvas, and
// report each frame id back to Rust once it has been drawn.
const { invoke, Channel } = window.__TAURI__.core;
const status = document.getElementById("status");
const canvas = document.getElementById("screen");
const ctx = canvas.getContext("2d", { alpha: false, desynchronized: true });

let decoded = 0;
let errors = 0;
let waitingForKey = true;
let decoder;

function makeDecoder() {
  decoder = new VideoDecoder({
    output: (frame) => {
      if (canvas.width !== frame.displayWidth || canvas.height !== frame.displayHeight) {
        canvas.width = frame.displayWidth;
        canvas.height = frame.displayHeight;
      }
      ctx.drawImage(frame, 0, 0);
      const id = frame.timestamp;
      frame.close();
      decoded++;
      invoke("shown", { id });
    },
    error: (e) => {
      errors++;
      invoke("log", { msg: "decoder error: " + e.message });
      waitingForKey = true;
      makeDecoder();
      invoke("request_keyframe");
    },
  });
  // Annex-B input: omitting `description` tells the decoder to expect start
  // codes. High profile, level 5.2 covers up to 4K60.
  decoder.configure({
    codec: "avc1.640034",
    optimizeForLatency: true,
    hardwareAcceleration: "prefer-hardware",
  });
}

async function main() {
  const support = await VideoDecoder.isConfigSupported({
    codec: "avc1.640034",
    optimizeForLatency: true,
    hardwareAcceleration: "prefer-hardware",
  });
  invoke("log", { msg: "hardware H.264 decode supported: " + support.supported });
  makeDecoder();
  const ch = new Channel();
  ch.onmessage = (buf) => {
    const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf);
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const id = dv.getUint32(0, true);
    const key = dv.getUint8(4) === 1;
    if (waitingForKey && !key) return;
    waitingForKey = false;
    decoder.decode(new EncodedVideoChunk({ type: key ? "key" : "delta", timestamp: id, data: bytes.subarray(8) }));
  };
  await invoke("start_stream", { onFrame: ch });
  setInterval(() => {
    status.textContent = `decoded ${decoded} | queue ${decoder.decodeQueueSize} | errors ${errors}`;
  }, 500);
}

main().catch((e) => invoke("log", { msg: "init failed: " + e }));
