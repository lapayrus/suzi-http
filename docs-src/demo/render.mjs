// Renders scene.html to a video: node docs-src/demo/render.mjs <chrome> <out.mp4> [seconds...]
// With seconds, writes one PNG per moment next to the output instead. Needs ffmpeg.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const FPS = 30;
const WORKERS = 6;
const [chrome, output, ...moments] = process.argv.slice(2);
const scene = new URL('scene.html', import.meta.url).href;
const work = mkdtempSync(join(tmpdir(), 'suzi-demo-'));

async function open(index) {
  const browser = spawn(chrome, ['--headless', '--remote-debugging-port=0', '--hide-scrollbars', '--no-first-run',
    `--user-data-dir=${join(work, `profile${index}`)}`, '--window-size=1920,1080', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  const address = await new Promise((resolve, reject) => {
    let log = '';
    browser.stderr.on('data', (data) => {
      log += data;
      const found = /ws:\/\/127\.0\.0\.1:(\d+)\//.exec(log);
      if (found) resolve(`http://127.0.0.1:${found[1]}`);
    });
    browser.on('exit', () => reject(new Error(log)));
  });
  const [page] = await (await fetch(`${address}/json/list`)).json();
  const socket = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve) => { socket.onopen = resolve; });
  const waiting = new Map();
  let id = 0;
  socket.onmessage = ({ data }) => {
    const { id: reply, result, error } = JSON.parse(data);
    const settle = waiting.get(reply);
    if (typeof settle !== 'function') return; // An event, not a reply.
    waiting.delete(reply);
    settle(error ? Promise.reject(new Error(error.message)) : result);
  };
  const call = (method, params = {}) => new Promise((resolve) => {
    waiting.set(++id, resolve);
    socket.send(JSON.stringify({ id, method, params }));
  });
  const run = async (expression) => {
    const { result, exceptionDetails } = await call('Runtime.evaluate', { expression, awaitPromise: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  };
  await call('Emulation.setDeviceMetricsOverride', { width: 1920, height: 1080, deviceScaleFactor: 1, mobile: false });
  await call('Page.navigate', { url: scene });
  while (!(await run('Boolean(window.render)'))) await new Promise((resolve) => setTimeout(resolve, 50));
  await run('document.fonts.ready.then(() => 0)');
  const shot = async (time) => {
    await run(`render(${time})`);
    return Buffer.from((await call('Page.captureScreenshot', { format: 'png', optimizeForSpeed: true })).data, 'base64');
  };
  return { run, shot, close: () => { socket.close(); browser.removeAllListeners('exit'); browser.kill(); return new Promise((resolve) => browser.once('exit', resolve)); } };
}

const browsers = await Promise.all(Array.from({ length: moments.length ? 1 : WORKERS }, (_, index) => open(index)));
const duration = await browsers[0].run('duration');
if (moments.length) {
  for (const time of moments) writeFileSync(`${output}.${time}.png`, await browsers[0].shot(Math.min(time, duration)));
} else {
  const total = Math.floor(duration * FPS);
  const ffmpeg = spawn('ffmpeg', ['-v', 'error', '-y', '-f', 'image2pipe', '-framerate', FPS, '-i', '-',
    '-c:v', 'libx264', '-preset', 'slow', '-crf', '20', '-tune', 'animation', '-pix_fmt', 'yuv420p', '-movflags', '+faststart', output], { stdio: ['pipe', 'inherit', 'inherit'] });
  const done = new Promise((resolve) => ffmpeg.on('exit', resolve));
  // Each browser draws every WORKERS-th frame; write them in order.
  for (let first = 0; first < total; first += WORKERS) {
    const frames = await Promise.all(browsers.map((browser, index) => (first + index < total ? browser.shot((first + index) / FPS) : null)));
    for (const frame of frames) if (frame && !ffmpeg.stdin.write(frame)) await new Promise((resolve) => ffmpeg.stdin.once('drain', resolve));
  }
  ffmpeg.stdin.end();
  if (await done) throw new Error('ffmpeg failed');
}
await Promise.all(browsers.map((browser) => browser.close()));
rmSync(work, { recursive: true, force: true });
console.log(`${duration.toFixed(1)} seconds`);
