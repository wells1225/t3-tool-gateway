/**
 * screen pack: displays, screenshots, and ffmpeg screen recordings.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { openSync, readSync, closeSync, statSync } from 'node:fs';
import type { AdapterContext, AdapterResult, ArtifactInfo, Platform } from '../contracts/index.ts';
import { optInt, optRegion, optString, type Parsed, type Rect } from './args.ts';
import { asArray, execFileAsync, fail, findRunnable, makeArtifactPath, parseJsonOutput, runPowerShellJson, summarizeStderr } from './exec.ts';
import { FFMPEG_MISSING, extractVideoKeyframes } from './media.ts';
import { PS_LOAD_NATIVE, PS_PRIVATE_GUARD, privateAppsEnv } from './win32-native.ts';
import { PRIVATE_REFUSAL, refuseIfPrivateText, resolveTargetWindow } from './window.ts';

type Args = Readonly<Record<string, unknown>>;

export interface DisplayInfo {
  readonly index: number;
  readonly deviceName: string;
  readonly primary: boolean;
  /** null when the platform does not report a desktop origin (macOS system_profiler). */
  readonly x: number | null;
  readonly y: number | null;
  readonly width: number;
  readonly height: number;
}

// ---------------------------------------------------------------------------
// Pure parsers
// ---------------------------------------------------------------------------

/** Parse `xrandr --query`: connected outputs that have an active mode. */
export function parseXrandr(stdout: string): DisplayInfo[] {
  const displays: DisplayInfo[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const m = /^(\S+) connected( primary)? (\d+)x(\d+)\+(-?\d+)\+(-?\d+)/.exec(line);
    if (!m) continue;
    displays.push({
      index: displays.length,
      deviceName: m[1] ?? '',
      primary: m[2] !== undefined,
      x: Number(m[5]),
      y: Number(m[6]),
      width: Number(m[3]),
      height: Number(m[4]),
    });
  }
  return displays;
}

/** Parse `system_profiler SPDisplaysDataType -json`. */
export function parseSystemProfilerDisplays(json: unknown): DisplayInfo[] {
  const displays: DisplayInfo[] = [];
  const gpus = asArray((json as Record<string, unknown> | null)?.['SPDisplaysDataType']);
  for (const gpu of gpus) {
    for (const d of asArray((gpu as Record<string, unknown> | null)?.['spdisplays_ndrvs'])) {
      const rec = (d ?? {}) as Record<string, unknown>;
      const res = String(rec['_spdisplays_pixels'] ?? rec['_spdisplays_resolution'] ?? rec['spdisplays_resolution'] ?? '');
      const m = /(\d+)\s*x\s*(\d+)/.exec(res);
      if (!m) continue;
      displays.push({
        index: displays.length,
        deviceName: String(rec['_name'] ?? `Display ${displays.length + 1}`),
        primary: rec['spdisplays_main'] === 'spdisplays_yes',
        x: null,
        y: null,
        width: Number(m[1]),
        height: Number(m[2]),
      });
    }
  }
  return displays;
}

/** Width/height from a PNG IHDR chunk, or null when the bytes are not a PNG. */
export function readPngSize(header: Uint8Array): { width: number; height: number } | null {
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (header.length < 24 || sig.some((b, i) => header[i] !== b)) return null;
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  return { width: view.getUint32(16), height: view.getUint32(20) };
}

function readPngFile(path: string): { width: number; height: number; sizeBytes: number } | null {
  let fd: number | null = null;
  try {
    const sizeBytes = statSync(path).size;
    fd = openSync(path, 'r');
    const buf = new Uint8Array(24);
    readSync(fd, buf, 0, 24, 0);
    const dims = readPngSize(buf);
    return dims && sizeBytes > 0 ? { ...dims, sizeBytes } : null;
  } catch {
    return null;
  } finally {
    if (fd !== null) closeSync(fd);
  }
}

// ---------------------------------------------------------------------------
// Displays
// ---------------------------------------------------------------------------

const WIN32_DISPLAYS_SCRIPT = `${PS_LOAD_NATIVE}
Add-Type -AssemblyName System.Windows.Forms
$i = 0
$rows = foreach ($s in [System.Windows.Forms.Screen]::AllScreens) {
  [pscustomobject]@{ index = $i; deviceName = $s.DeviceName; primary = $s.Primary; x = $s.Bounds.X; y = $s.Bounds.Y; width = $s.Bounds.Width; height = $s.Bounds.Height }
  $i++
}
ConvertTo-Json -InputObject @($rows) -Compress
`;

export async function listDisplays(ctx: AdapterContext): Promise<Parsed<DisplayInfo[]>> {
  if (ctx.platform === 'win32') {
    const res = await runPowerShellJson(WIN32_DISPLAYS_SCRIPT, { timeoutMs: ctx.timeoutMs });
    if (!res.ok) return res;
    return { ok: true, value: asArray(res.value) as DisplayInfo[] };
  }
  if (ctx.platform === 'darwin') {
    const res = await execFileAsync('system_profiler', ['SPDisplaysDataType', '-json'], { timeoutMs: ctx.timeoutMs });
    if (res.exitCode !== 0) return { ok: false, error: `system_profiler failed: ${summarizeStderr(res.stderr)}` };
    const parsed = parseJsonOutput(res.stdout);
    return parsed.ok ? { ok: true, value: parseSystemProfilerDisplays(parsed.value) } : parsed;
  }
  const xrandr = findRunnable('xrandr', 'linux');
  if (!xrandr) return { ok: false, error: 'xrandr is not installed (sudo apt install x11-xserver-utils).' };
  const res = await execFileAsync(xrandr, ['--query'], { timeoutMs: ctx.timeoutMs });
  if (res.exitCode !== 0) {
    return { ok: false, error: `xrandr failed (headless or pure Wayland session without XWayland?): ${summarizeStderr(res.stderr)}` };
  }
  const displays = parseXrandr(res.stdout);
  return displays.length > 0 ? { ok: true, value: displays } : { ok: false, error: 'xrandr reported no active displays (headless session?).' };
}

export async function screenDisplays(_args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const res = await listDisplays(ctx);
  return res.ok ? { ok: true, data: { displays: res.value } } : fail(res.error);
}

async function displayRegion(displayIndex: number, ctx: AdapterContext): Promise<Parsed<Rect>> {
  const displays = await listDisplays(ctx);
  if (!displays.ok) return displays;
  const d = displays.value[displayIndex];
  if (!d) return { ok: false, error: `displayIndex ${displayIndex} is out of range (found ${displays.value.length}).` };
  return { ok: true, value: { x: d.x ?? 0, y: d.y ?? 0, width: d.width, height: d.height } };
}

// ---------------------------------------------------------------------------
// Screenshots
// ---------------------------------------------------------------------------

const WIN32_SCREENSHOT_SCRIPT = `${PS_LOAD_NATIVE}${PS_PRIVATE_GUARD}
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$idx = -1
if ($env:TTG_HWND) {
  $h = [IntPtr][int64]$env:TTG_HWND
  if (-not [TtgNative]::IsWindow($h)) { throw 'The target window no longer exists.' }
  if (Test-TtgPrivate $h) { ConvertTo-Json -InputObject @{ refused = $true } -Compress; exit 0 }
  if ([TtgNative]::IsIconic($h)) { throw 'The target window is minimized. Restore it with window.focus first.' }
  $r = [TtgNative]::Describe($h)
  if ($r.Width -le 0 -or $r.Height -le 0) { throw 'The target window has no visible area.' }
  $x = $r.X; $y = $r.Y; $w = $r.Width; $hgt = $r.Height
  $bmp = New-Object System.Drawing.Bitmap $w, $hgt
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $hdc = $g.GetHdc()
  $printed = [TtgNative]::PrintWindow($h, $hdc, 2)
  $g.ReleaseHdc($hdc)
  # PrintWindow renders only this window, so overlapping (possibly private) windows never leak in.
  # Some GPU-composited apps come back all black; then only an unobstructed foreground window may be read from the screen.
  $black = $true
  for ($sx = 1; $sx -le 15 -and $black; $sx++) {
    for ($sy = 1; $sy -le 15 -and $black; $sy++) {
      if (($bmp.GetPixel([int](($w - 1) * $sx / 16), [int](($hgt - 1) * $sy / 16)).ToArgb() -band 0xFFFFFF) -ne 0) { $black = $false }
    }
  }
  if (-not $printed -or $black) {
    if ([TtgNative]::GetForegroundWindow() -ne $h) { throw 'This window could not be captured off-screen. Focus it with window.focus and retry.' }
    $g.CopyFromScreen($x, $y, 0, 0, $bmp.Size)
  }
} else {
  if ($env:TTG_REGION_W) {
    $x = [int]$env:TTG_REGION_X; $y = [int]$env:TTG_REGION_Y; $w = [int]$env:TTG_REGION_W; $hgt = [int]$env:TTG_REGION_H
  } else {
    $screens = [System.Windows.Forms.Screen]::AllScreens
    if ($env:TTG_DISPLAY_INDEX) {
      $idx = [int]$env:TTG_DISPLAY_INDEX
      if ($idx -ge $screens.Length) { throw ('displayIndex ' + $idx + ' is out of range (found ' + $screens.Length + ').') }
    } else {
      for ($k = 0; $k -lt $screens.Length; $k++) { if ($screens[$k].Primary) { $idx = $k } }
      if ($idx -lt 0) { $idx = 0 }
    }
    $b = $screens[$idx].Bounds
    $x = $b.X; $y = $b.Y; $w = $b.Width; $hgt = $b.Height
  }
  $bmp = New-Object System.Drawing.Bitmap $w, $hgt
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen($x, $y, 0, 0, $bmp.Size)
}
$g.Dispose()
$bmp.Save($env:TTG_OUT_PATH, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
ConvertTo-Json -InputObject @{ refused = $false; x = $x; y = $y; width = $w; height = $hgt; displayIndex = $idx } -Compress
`;

export interface ScreenshotRequest {
  readonly displayIndex?: number;
  readonly windowTitle?: string;
  readonly region?: Rect;
}

export interface ScreenshotResult {
  readonly path: string;
  readonly width: number;
  readonly height: number;
  readonly displayIndex: number | null;
  readonly sizeBytes: number;
}

export function readScreenshotRequest(args: Args): Parsed<ScreenshotRequest> {
  const displayIndex = optInt(args, 'displayIndex', 0, 64);
  if (!displayIndex.ok) return displayIndex;
  const windowTitle = optString(args, 'windowTitle', 256);
  if (!windowTitle.ok) return windowTitle;
  const region = optRegion(args, 'region');
  if (!region.ok) return region;
  return {
    ok: true,
    value: {
      ...(displayIndex.value !== undefined ? { displayIndex: displayIndex.value } : {}),
      ...(windowTitle.value !== undefined ? { windowTitle: windowTitle.value } : {}),
      ...(region.value !== undefined ? { region: region.value } : {}),
    },
  };
}

async function captureWin32(req: ScreenshotRequest, hwnd: string | undefined, outPath: string, ctx: AdapterContext): Promise<Parsed<number | null>> {
  const env: Record<string, string> = { TTG_OUT_PATH: outPath, TTG_PRIVATE_APPS: privateAppsEnv(ctx.privateApps) };
  if (hwnd !== undefined) env['TTG_HWND'] = hwnd;
  else if (req.region) {
    env['TTG_REGION_X'] = String(req.region.x);
    env['TTG_REGION_Y'] = String(req.region.y);
    env['TTG_REGION_W'] = String(req.region.width);
    env['TTG_REGION_H'] = String(req.region.height);
  } else if (req.displayIndex !== undefined) env['TTG_DISPLAY_INDEX'] = String(req.displayIndex);
  const res = await runPowerShellJson(WIN32_SCREENSHOT_SCRIPT, { timeoutMs: ctx.timeoutMs, env });
  if (!res.ok) {
    if (res.error.includes('CopyFromScreen') && res.error.includes('handle is invalid')) {
      return {
        ok: false,
        error:
          'Cannot capture display while Windows desktop is locked or display is asleep (CopyFromScreen: The handle is invalid). Unlock the session and retry.',
      };
    }
    return res;
  }
  const v = res.value as Record<string, unknown>;
  if (v['refused'] === true) return { ok: false, error: PRIVATE_REFUSAL };
  const idx = typeof v['displayIndex'] === 'number' && v['displayIndex'] >= 0 ? v['displayIndex'] : null;
  return { ok: true, value: idx };
}

async function captureDarwin(req: ScreenshotRequest, rect: Rect | undefined, outPath: string, ctx: AdapterContext): Promise<Parsed<null>> {
  const args = ['-x'];
  if (rect) args.push('-R', `${rect.x},${rect.y},${rect.width},${rect.height}`);
  else if (req.displayIndex !== undefined) args.push('-D', String(req.displayIndex + 1));
  args.push(outPath);
  const res = await execFileAsync('screencapture', args, { timeoutMs: ctx.timeoutMs });
  return res.exitCode === 0
    ? { ok: true, value: null }
    : { ok: false, error: `screencapture failed (grant Screen Recording permission): ${summarizeStderr(res.stderr)}` };
}

/** argv for a single-frame Linux capture with the first available tool. Pure for testing. */
export function buildLinuxScreenshotCommand(
  tool: 'grim' | 'scrot' | 'import' | 'ffmpeg',
  outPath: string,
  rect: Rect | undefined,
  x11Display = ':0.0',
): readonly string[] {
  switch (tool) {
    case 'grim':
      return rect ? ['-g', `${rect.x},${rect.y} ${rect.width}x${rect.height}`, outPath] : [outPath];
    case 'scrot':
      return rect ? ['-o', '-a', `${rect.x},${rect.y},${rect.width},${rect.height}`, outPath] : ['-o', outPath];
    case 'import':
      return ['-window', 'root', ...(rect ? ['-crop', `${rect.width}x${rect.height}+${rect.x}+${rect.y}`] : []), outPath];
    case 'ffmpeg':
      return [
        '-hide_banner', '-loglevel', 'error', '-nostdin', '-f', 'x11grab',
        ...(rect ? ['-video_size', `${rect.width}x${rect.height}`] : []),
        '-i', rect ? `${x11Display}+${rect.x},${rect.y}` : x11Display,
        '-frames:v', '1', '-y', outPath,
      ];
  }
}

async function captureLinux(rect: Rect | undefined, outPath: string, ctx: AdapterContext): Promise<Parsed<null>> {
  const wayland = Boolean(process.env['WAYLAND_DISPLAY']);
  const order: ReadonlyArray<'grim' | 'scrot' | 'import' | 'ffmpeg'> = wayland ? ['grim', 'scrot', 'import', 'ffmpeg'] : ['scrot', 'import', 'ffmpeg', 'grim'];
  for (const tool of order) {
    const bin = findRunnable(tool === 'import' ? 'import' : tool, 'linux');
    if (!bin) continue;
    const res = await execFileAsync(bin, buildLinuxScreenshotCommand(tool, outPath, rect, process.env['DISPLAY'] ?? ':0.0'), { timeoutMs: ctx.timeoutMs });
    if (res.exitCode === 0) return { ok: true, value: null };
    return { ok: false, error: `${tool} failed: ${summarizeStderr(res.stderr)}` };
  }
  return { ok: false, error: 'No screenshot tool found. Install grim (Wayland) or scrot / imagemagick / ffmpeg (X11).' };
}

/** Capture a display, region, or one non-private window to a PNG artifact. */
export async function captureScreenshot(req: ScreenshotRequest, ctx: AdapterContext): Promise<Parsed<ScreenshotResult>> {
  const refused = refuseIfPrivateText(req.windowTitle, ctx.privateApps);
  if (refused) return { ok: false, error: refused.error ?? PRIVATE_REFUSAL };

  let hwnd: string | undefined;
  let rect: Rect | undefined = req.region;
  if (req.windowTitle !== undefined) {
    const target = await resolveTargetWindow({ titleContains: req.windowTitle }, ctx);
    if (!target.ok) return target;
    hwnd = target.value.handle;
    rect = { x: target.value.x, y: target.value.y, width: target.value.width, height: target.value.height };
  } else if (!rect && req.displayIndex !== undefined && ctx.platform === 'linux') {
    const region = await displayRegion(req.displayIndex, ctx);
    if (!region.ok) return region;
    rect = region.value;
  }

  const outPath = makeArtifactPath(ctx.artifactsDir, req.windowTitle ? 'window-screenshot' : 'screenshot', 'png');
  let displayIndex: number | null = req.windowTitle !== undefined || req.region ? null : (req.displayIndex ?? null);
  if (ctx.platform === 'win32') {
    const res = await captureWin32(req, hwnd, outPath, ctx);
    if (!res.ok) return res;
    displayIndex = res.value;
  } else {
    const res = ctx.platform === 'darwin' ? await captureDarwin(req, rect, outPath, ctx) : await captureLinux(rect, outPath, ctx);
    if (!res.ok) return res;
  }

  const png = readPngFile(outPath);
  if (!png) return { ok: false, error: 'The screenshot tool did not produce a PNG file.' };
  return { ok: true, value: { path: outPath, width: png.width, height: png.height, displayIndex, sizeBytes: png.sizeBytes } };
}

export function screenshotArtifact(shot: ScreenshotResult): ArtifactInfo {
  return { path: shot.path, mimeType: 'image/png', sizeBytes: shot.sizeBytes };
}

export async function screenScreenshot(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const req = readScreenshotRequest(args);
  if (!req.ok) return fail(req.error);
  const shot = await captureScreenshot(req.value, ctx);
  if (!shot.ok) return fail(shot.error);
  const { sizeBytes: _size, ...data } = shot.value;
  return { ok: true, data, artifacts: [screenshotArtifact(shot.value)] };
}

// ---------------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------------

export interface FfmpegRecordOptions {
  readonly fps: number;
  readonly outPath: string;
  readonly maxDurationSeconds?: number;
  readonly region?: Rect;
  readonly x11Display?: string;
}

/** Pure argv builder for ffmpeg screen capture on each platform. */
export function buildFfmpegRecordArgs(platform: Platform, opts: FfmpegRecordOptions): readonly string[] {
  const fps = String(opts.fps);
  const r = opts.region;
  let input: string[];
  if (platform === 'win32') {
    input = [
      '-f', 'gdigrab', '-framerate', fps,
      ...(r ? ['-offset_x', String(r.x), '-offset_y', String(r.y), '-video_size', `${r.width}x${r.height}`] : []),
      '-i', 'desktop',
    ];
  } else if (platform === 'darwin') {
    input = ['-f', 'avfoundation', '-framerate', fps, '-capture_cursor', '1', '-i', '1:none'];
  } else {
    const display = opts.x11Display ?? ':0.0';
    input = [
      '-f', 'x11grab', '-framerate', fps,
      ...(r ? ['-video_size', `${r.width}x${r.height}`] : []),
      '-i', r ? `${display}+${r.x},${r.y}` : display,
    ];
  }
  return [
    '-hide_banner', '-loglevel', 'error',
    ...input,
    ...(opts.maxDurationSeconds !== undefined ? ['-t', String(opts.maxDurationSeconds)] : []),
    '-vf', 'scale=trunc(iw/2)*2:trunc(ih/2)*2',
    '-c:v', 'libx264', '-preset', 'ultrafast', '-pix_fmt', 'yuv420p', '-movflags', '+faststart',
    '-y', opts.outPath,
  ];
}

interface Recording {
  readonly id: string;
  readonly outPath: string;
  readonly startedAt: number;
  readonly pid: number | null;
  readonly child: ChildProcess;
  readonly exited: Promise<number | null>;
  readonly maxDurationTimer: NodeJS.Timeout;
  stderrTail: string;
  finished: boolean;
  stopping: Promise<StoppedRecording> | null;
}

export interface StoppedRecording {
  readonly id: string;
  readonly outPath: string;
  readonly durationSeconds: number;
  readonly sizeBytes: number;
  readonly exitCode: number | null;
  readonly stderrTail: string;
}

export interface RecordStartOptions {
  readonly platform: Platform;
  readonly artifactsDir: string;
  readonly fps: number;
  readonly maxDurationSeconds: number;
  readonly label?: string;
  readonly region?: Rect;
}

const STOP_GRACE_MS = 4_000;
const KILL_GRACE_MS = 2_000;
const STARTUP_PROBE_MS = 700;

function waitFor<T>(p: Promise<T>, ms: number): Promise<T | 'timeout'> {
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve('timeout'), ms);
    t.unref();
    void p.then((v) => {
      clearTimeout(t);
      resolve(v);
    });
  });
}

export class ScreenRecorderManager {
  readonly #recordings = new Map<string, Recording>();

  async start(opts: RecordStartOptions): Promise<AdapterResult> {
    const ffmpeg = findRunnable('ffmpeg', opts.platform);
    if (!ffmpeg) return fail(FFMPEG_MISSING);
    const outPath = makeArtifactPath(opts.artifactsDir, opts.label ? `recording-${opts.label}` : 'recording', 'mp4');
    const args = buildFfmpegRecordArgs(opts.platform, {
      fps: opts.fps,
      outPath,
      maxDurationSeconds: opts.maxDurationSeconds,
      ...(opts.region ? { region: opts.region } : {}),
      ...(opts.platform === 'linux' ? { x11Display: process.env['DISPLAY'] ?? ':0.0' } : {}),
    });
    const child = spawn(ffmpeg, [...args], { stdio: ['pipe', 'ignore', 'pipe'], windowsHide: true });
    const exited = new Promise<number | null>((resolve) => {
      child.once('exit', (code) => resolve(code));
      child.once('error', () => resolve(null));
    });
    child.stdin?.on('error', () => {});
    const id = `rec_${randomBytes(6).toString('hex')}`;
    const rec: Recording = {
      id,
      outPath,
      startedAt: Date.now(),
      pid: child.pid ?? null,
      child,
      exited,
      // ffmpeg stops itself at -t; this timer is the fallback if it hangs.
      maxDurationTimer: setTimeout(() => void this.#finish(rec), (opts.maxDurationSeconds + 5) * 1000),
      stderrTail: '',
      finished: false,
      stopping: null,
    };
    void exited.then(() => {
      rec.finished = true;
    });
    rec.maxDurationTimer.unref();
    child.stderr?.on('data', (chunk: Buffer) => {
      rec.stderrTail = (rec.stderrTail + chunk.toString('utf8')).slice(-4000);
    });

    const early = await waitFor(exited, STARTUP_PROBE_MS);
    if (early !== 'timeout') {
      clearTimeout(rec.maxDurationTimer);
      return fail(`ffmpeg exited immediately (code ${String(early)}): ${summarizeStderr(rec.stderrTail)}`);
    }
    this.#recordings.set(id, rec);
    return {
      ok: true,
      data: { recordingId: id, outPath, pid: rec.pid, fps: opts.fps, maxDurationSeconds: opts.maxDurationSeconds, startedAt: new Date(rec.startedAt).toISOString() },
    };
  }

  status(): {
    recordings: Array<{ recordingId: string; outPath: string; elapsedSeconds: number; pid: number | null; state: 'recording' | 'stopping' | 'finished' }>;
  } {
    const now = Date.now();
    return {
      recordings: [...this.#recordings.values()].map((r) => ({
        recordingId: r.id,
        outPath: r.outPath,
        elapsedSeconds: Math.round((now - r.startedAt) / 100) / 10,
        pid: r.pid,
        state: r.finished ? 'finished' : r.stopping !== null ? 'stopping' : 'recording',
      })),
    };
  }

  /** Stop one recording (latest when `id` is omitted) and forget it. */
  async stop(id?: string): Promise<Parsed<StoppedRecording>> {
    const rec = id !== undefined ? this.#recordings.get(id) : [...this.#recordings.values()].at(-1);
    if (!rec) return { ok: false, error: id !== undefined ? `No recording with id ${id}.` : 'No recording is active.' };
    const stopped = await this.#finish(rec);
    this.#recordings.delete(rec.id);
    return { ok: true, value: stopped };
  }

  /** Stop every tracked recording cleanly (Emergency Stop and shutdown). */
  async stopAllRecordings(): Promise<number> {
    const all = [...this.#recordings.values()];
    await Promise.all(all.map((r) => this.#finish(r)));
    for (const r of all) this.#recordings.delete(r.id);
    return all.length;
  }

  #finish(rec: Recording): Promise<StoppedRecording> {
    rec.stopping ??= (async () => {
      clearTimeout(rec.maxDurationTimer);
      try {
        rec.child.stdin?.end('q\n');
      } catch {
        // stdin already closed: the process has exited or is exiting.
      }
      let code = await waitFor(rec.exited, STOP_GRACE_MS);
      if (code === 'timeout') {
        rec.child.kill('SIGINT');
        code = await waitFor(rec.exited, KILL_GRACE_MS);
      }
      if (code === 'timeout') {
        rec.child.kill('SIGKILL');
        code = await rec.exited;
      }
      let sizeBytes = 0;
      try {
        sizeBytes = statSync(rec.outPath).size;
      } catch {
        sizeBytes = 0;
      }
      return {
        id: rec.id,
        outPath: rec.outPath,
        durationSeconds: Math.round((Date.now() - rec.startedAt) / 100) / 10,
        sizeBytes,
        exitCode: code,
        stderrTail: rec.stderrTail,
      };
    })();
    return rec.stopping;
  }
}

export async function screenRecordStart(args: Args, ctx: AdapterContext, recorder: ScreenRecorderManager): Promise<AdapterResult> {
  const displayIndex = optInt(args, 'displayIndex', 0, 64);
  if (!displayIndex.ok) return fail(displayIndex.error);
  const fps = optInt(args, 'fps', 5, 60);
  if (!fps.ok) return fail(fps.error);
  const maxDuration = optInt(args, 'maxDurationSeconds', 3, 600);
  if (!maxDuration.ok) return fail(maxDuration.error);
  const label = optString(args, 'label', 64);
  if (!label.ok) return fail(label.error);
  if (!findRunnable('ffmpeg', ctx.platform)) return fail(FFMPEG_MISSING);

  let region: Rect | undefined;
  if (displayIndex.value !== undefined && ctx.platform !== 'darwin') {
    const r = await displayRegion(displayIndex.value, ctx);
    if (!r.ok) return fail(r.error);
    region = r.value;
  }
  return recorder.start({
    platform: ctx.platform,
    artifactsDir: ctx.artifactsDir,
    fps: fps.value ?? 20,
    maxDurationSeconds: maxDuration.value ?? 120,
    ...(label.value !== undefined ? { label: label.value } : {}),
    ...(region ? { region } : {}),
  });
}

export async function screenRecordStop(args: Args, ctx: AdapterContext, recorder: ScreenRecorderManager): Promise<AdapterResult> {
  const id = optString(args, 'recordingId', 64);
  if (!id.ok) return fail(id.error);
  const keyframes = optInt(args, 'extractKeyframes', 0, 12);
  if (!keyframes.ok) return fail(keyframes.error);
  const stopped = await recorder.stop(id.value);
  if (!stopped.ok) return fail(stopped.error);
  const rec = stopped.value;
  if (rec.sizeBytes === 0) return fail(`Recording produced no video file: ${summarizeStderr(rec.stderrTail)}`);

  const artifacts: ArtifactInfo[] = [{ path: rec.outPath, mimeType: 'video/mp4', sizeBytes: rec.sizeBytes }];
  let keyframeError: string | undefined;
  const count = keyframes.value ?? 4;
  if (count > 0) {
    const frames = await extractVideoKeyframes(rec.outPath, count, ctx.artifactsDir, ctx.timeoutMs);
    if (frames.ok) artifacts.push(...frames.value);
    else keyframeError = frames.error;
  }
  return {
    ok: true,
    data: {
      recordingId: rec.id,
      path: rec.outPath,
      durationSeconds: rec.durationSeconds,
      sizeBytes: rec.sizeBytes,
      keyframes: artifacts.slice(1).map((a) => a.path),
      ...(keyframeError !== undefined ? { keyframeError } : {}),
    },
    artifacts,
  };
}

export function screenRecordStatus(recorder: ScreenRecorderManager): AdapterResult {
  return { ok: true, data: recorder.status() };
}
