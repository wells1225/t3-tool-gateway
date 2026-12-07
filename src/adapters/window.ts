/**
 * window pack: list, focus, move/resize and launch, with private apps filtered or refused at the OS boundary.
 */
import { readFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import type { AdapterContext, AdapterResult, Platform } from '../contracts/index.ts';
import { optInt, optString, reqInt, reqString, type Parsed } from './args.ts';
import { asArray, execFileAsync, fail, findRunnable, isPrivateMatch, parseJsonOutput, runPowerShellJson, summarizeStderr } from './exec.ts';
import { PS_LOAD_NATIVE, PS_PRIVATE_GUARD, privateAppsEnv } from './win32-native.ts';

type Args = Readonly<Record<string, unknown>>;

export interface WindowInfo {
  /** Platform window handle: HWND on Windows, X11 window id on Linux, "pid:index" on macOS. */
  readonly handle: string;
  readonly pid: number;
  readonly processName: string;
  readonly title: string;
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export interface TargetQuery {
  readonly pid?: number;
  readonly titleContains?: string;
}

export const PRIVATE_REFUSAL = 'Refused: the target matches a private app listed in privateApps.';

export function isPrivateWindow(w: Pick<WindowInfo, 'processName' | 'title'>, privateApps: readonly string[]): boolean {
  return isPrivateMatch(w.processName, privateApps) || isPrivateMatch(w.title, privateApps);
}

/** Refuse early when the requested title or app text itself names a private app. */
export function refuseIfPrivateText(text: string | undefined, privateApps: readonly string[]): AdapterResult | null {
  return text !== undefined && isPrivateMatch(text, privateApps) ? fail(PRIVATE_REFUSAL) : null;
}

/**
 * Pick the window a query refers to. Private windows are never returned: the query is refused when it
 * names a private app, and when every matching window belongs to one.
 */
export function selectTargetWindow(
  windows: readonly WindowInfo[],
  query: TargetQuery,
  privateApps: readonly string[],
): Parsed<WindowInfo> {
  if (query.pid === undefined && (query.titleContains === undefined || query.titleContains.trim() === '')) {
    return { ok: false, error: 'Provide "pid" or "titleContains" to target exactly one window.' };
  }
  if (query.titleContains !== undefined && isPrivateMatch(query.titleContains, privateApps)) {
    return { ok: false, error: PRIVATE_REFUSAL };
  }
  const needle = query.titleContains?.toLowerCase();
  const matches = windows.filter(
    (w) => (query.pid === undefined || w.pid === query.pid) && (needle === undefined || w.title.toLowerCase().includes(needle)),
  );
  if (matches.length === 0) return { ok: false, error: 'No visible window matches the target.' };
  const target = matches.find((w) => !isPrivateWindow(w, privateApps));
  return target ? { ok: true, value: target } : { ok: false, error: PRIVATE_REFUSAL };
}

// ---------------------------------------------------------------------------
// Listing
// ---------------------------------------------------------------------------

const WIN32_LIST_SCRIPT = `${PS_LOAD_NATIVE}
$names = @{}
$rows = foreach ($w in [TtgNative]::ListWindows()) {
  if (-not $names.ContainsKey($w.Pid)) {
    $n = ''
    try { $n = (Get-Process -Id $w.Pid -ErrorAction Stop).ProcessName } catch { }
    $names[$w.Pid] = $n
  }
  [pscustomobject]@{ handle = [string]$w.Handle; pid = $w.Pid; processName = $names[$w.Pid]; title = $w.Title; x = $w.X; y = $w.Y; width = $w.Width; height = $w.Height }
}
ConvertTo-Json -InputObject @($rows) -Compress
`;

const DARWIN_LIST_JXA = `
const se = Application('System Events');
const out = [];
for (const p of se.applicationProcesses.whose({ backgroundOnly: false })()) {
  let name = '', pid = 0, wins = [];
  try { name = p.name(); pid = p.unixId(); wins = p.windows(); } catch (e) { continue; }
  wins.forEach((w, i) => {
    let title = '', pos = [0, 0], size = [0, 0];
    try { title = w.name() || ''; } catch (e) {}
    try { pos = w.position(); size = w.size(); } catch (e) {}
    out.push({ handle: pid + ':' + i, pid, processName: name, title, x: pos[0], y: pos[1], width: size[0], height: size[1] });
  });
}
JSON.stringify(out);
`;

function toWindowInfo(raw: unknown): WindowInfo | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const r = raw as Record<string, unknown>;
  const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
  const str = (v: unknown): string => (typeof v === 'string' ? v : v === null || v === undefined ? '' : String(v));
  return {
    handle: str(r['handle']),
    pid: num(r['pid']),
    processName: str(r['processName']),
    title: str(r['title']),
    x: num(r['x']),
    y: num(r['y']),
    width: num(r['width']),
    height: num(r['height']),
  };
}

/** Parse `wmctrl -lpG` output: id desktop pid x y w h host title... */
export function parseWmctrl(stdout: string, procName: (pid: number) => string = () => ''): WindowInfo[] {
  const rows: WindowInfo[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const m = /^(0x[0-9a-fA-F]+)\s+(-?\d+)\s+(\d+)\s+(-?\d+)\s+(-?\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s?(.*)$/.exec(line);
    if (!m) continue;
    const pid = Number(m[3]);
    rows.push({
      handle: m[1] ?? '',
      pid,
      processName: procName(pid),
      title: m[9] ?? '',
      x: Number(m[4]),
      y: Number(m[5]),
      width: Number(m[6]),
      height: Number(m[7]),
    });
  }
  return rows;
}

function linuxProcName(pid: number): string {
  if (pid <= 0) return '';
  try {
    return readFileSync(`/proc/${pid}/comm`, 'utf8').trim();
  } catch {
    return '';
  }
}

/** Every visible titled window, private ones included. Only for internal target resolution. */
export async function listWindowsUnfiltered(ctx: AdapterContext): Promise<Parsed<WindowInfo[]>> {
  if (ctx.platform === 'win32') {
    const res = await runPowerShellJson(WIN32_LIST_SCRIPT, { timeoutMs: ctx.timeoutMs });
    if (!res.ok) return res;
    return { ok: true, value: asArray(res.value).map(toWindowInfo).filter((w): w is WindowInfo => w !== null) };
  }
  if (ctx.platform === 'darwin') {
    const res = await execFileAsync('osascript', ['-l', 'JavaScript', '-e', DARWIN_LIST_JXA], { timeoutMs: ctx.timeoutMs });
    if (res.exitCode !== 0) {
      return { ok: false, error: `osascript failed (grant Accessibility to the host app): ${summarizeStderr(res.stderr)}` };
    }
    const parsed = parseJsonOutput(res.stdout);
    if (!parsed.ok) return parsed;
    return { ok: true, value: asArray(parsed.value).map(toWindowInfo).filter((w): w is WindowInfo => w !== null && w.title !== '') };
  }
  const wmctrl = findRunnable('wmctrl', 'linux');
  if (!wmctrl) return { ok: false, error: 'wmctrl is not installed (sudo apt install wmctrl). Wayland sessions need the cua-driver external MCP pack.' };
  const res = await execFileAsync(wmctrl, ['-lpG'], { timeoutMs: ctx.timeoutMs });
  if (res.exitCode !== 0) return { ok: false, error: `wmctrl failed: ${summarizeStderr(res.stderr)}` };
  return { ok: true, value: parseWmctrl(res.stdout, linuxProcName).filter((w) => w.title !== '') };
}

export async function resolveTargetWindow(query: TargetQuery, ctx: AdapterContext): Promise<Parsed<WindowInfo>> {
  // Refuse a private query before touching the OS.
  if (query.titleContains !== undefined && isPrivateMatch(query.titleContains, ctx.privateApps)) {
    return { ok: false, error: PRIVATE_REFUSAL };
  }
  const listed = await listWindowsUnfiltered(ctx);
  if (!listed.ok) return listed;
  return selectTargetWindow(listed.value, query, ctx.privateApps);
}

function readTargetQuery(args: Args): Parsed<TargetQuery> {
  const pid = optInt(args, 'pid', 1, 2 ** 31 - 1);
  if (!pid.ok) return pid;
  const title = optString(args, 'titleContains', 256);
  if (!title.ok) return title;
  return {
    ok: true,
    value: {
      ...(pid.value !== undefined ? { pid: pid.value } : {}),
      ...(title.value !== undefined ? { titleContains: title.value } : {}),
    },
  };
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

export async function windowList(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const filter = optString(args, 'filter', 256);
  if (!filter.ok) return fail(filter.error);
  const listed = await listWindowsUnfiltered(ctx);
  if (!listed.ok) return fail(listed.error);
  const needle = filter.value?.toLowerCase();
  const windows = listed.value.filter(
    (w) =>
      !isPrivateWindow(w, ctx.privateApps) &&
      (needle === undefined || w.title.toLowerCase().includes(needle) || w.processName.toLowerCase().includes(needle)),
  );
  return { ok: true, data: { windows } };
}

const WIN32_FOCUS_SCRIPT = `${PS_LOAD_NATIVE}${PS_PRIVATE_GUARD}
$h = [IntPtr][int64]$env:TTG_HWND
if (-not [TtgNative]::IsWindow($h)) { throw 'The target window no longer exists.' }
if (Test-TtgPrivate $h) { ConvertTo-Json -InputObject @{ refused = $true } -Compress; exit 0 }
$focused = [TtgNative]::Focus($h)
ConvertTo-Json -InputObject @{ refused = $false; focused = $focused } -Compress
`;

const WIN32_MOVE_SCRIPT = `${PS_LOAD_NATIVE}${PS_PRIVATE_GUARD}
$h = [IntPtr][int64]$env:TTG_HWND
if (-not [TtgNative]::IsWindow($h)) { throw 'The target window no longer exists.' }
if (Test-TtgPrivate $h) { ConvertTo-Json -InputObject @{ refused = $true } -Compress; exit 0 }
if ([TtgNative]::IsZoomed($h) -or [TtgNative]::IsIconic($h)) { [TtgNative]::ShowWindow($h, 9) | Out-Null }
$moved = [TtgNative]::MoveWindow($h, [int]$env:TTG_X, [int]$env:TTG_Y, [int]$env:TTG_W, [int]$env:TTG_H, $true)
$row = [TtgNative]::Describe($h)
ConvertTo-Json -InputObject @{ refused = $false; moved = $moved; x = $row.X; y = $row.Y; width = $row.Width; height = $row.Height } -Compress
`;

const WIN32_LAUNCH_SCRIPT = `
$p = Start-Process -FilePath $env:TTG_APP -PassThru
$procId = $null
if ($p) { $procId = $p.Id }
ConvertTo-Json -InputObject @{ launched = $true; pid = $procId } -Compress
`;

/** JXA run(argv): argv[0]=pid, argv[1]=window index, argv[2]=action, argv[3..6]=x,y,w,h. */
const DARWIN_WINDOW_ACTION_JXA = `
function run(argv) {
  const se = Application('System Events');
  const pid = Number(argv[0]);
  const idx = Number(argv[1]);
  const proc = se.applicationProcesses.whose({ unixId: pid })()[0];
  if (!proc) throw new Error('Process not found');
  const win = proc.windows()[idx];
  if (!win) throw new Error('Window not found');
  if (argv[2] === 'focus') {
    proc.frontmost = true;
    try { win.actions['AXRaise'].perform(); } catch (e) {}
    return JSON.stringify({ focused: true });
  }
  win.position = [Number(argv[3]), Number(argv[4])];
  win.size = [Number(argv[5]), Number(argv[6])];
  const pos = win.position(), size = win.size();
  return JSON.stringify({ moved: true, x: pos[0], y: pos[1], width: size[0], height: size[1] });
}
`;

async function runWin32GuardedAction(
  script: string,
  target: WindowInfo,
  ctx: AdapterContext,
  extraEnv: Readonly<Record<string, string>> = {},
): Promise<AdapterResult> {
  const res = await runPowerShellJson(script, {
    timeoutMs: ctx.timeoutMs,
    env: { TTG_HWND: target.handle, TTG_PRIVATE_APPS: privateAppsEnv(ctx.privateApps), ...extraEnv },
  });
  if (!res.ok) return fail(res.error);
  const value = res.value as Record<string, unknown>;
  if (value['refused'] === true) return fail(PRIVATE_REFUSAL);
  const { refused: _refused, ...rest } = value;
  return { ok: true, data: { window: publicWindow(target), ...rest } };
}

function publicWindow(w: WindowInfo): Omit<WindowInfo, 'handle'> {
  const { handle: _handle, ...rest } = w;
  return rest;
}

function darwinWindowRef(w: WindowInfo): [string, string] {
  const [pid = '0', idx = '0'] = w.handle.split(':');
  return [pid, idx];
}

export async function windowFocus(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const query = readTargetQuery(args);
  if (!query.ok) return fail(query.error);
  const target = await resolveTargetWindow(query.value, ctx);
  if (!target.ok) return fail(target.error);
  return focusWindow(target.value, ctx);
}

export async function focusWindow(target: WindowInfo, ctx: AdapterContext): Promise<AdapterResult> {
  if (ctx.platform === 'win32') return runWin32GuardedAction(WIN32_FOCUS_SCRIPT, target, ctx);
  if (ctx.platform === 'darwin') {
    const res = await execFileAsync('osascript', ['-l', 'JavaScript', '-e', DARWIN_WINDOW_ACTION_JXA, ...darwinWindowRef(target), 'focus'], {
      timeoutMs: ctx.timeoutMs,
    });
    return res.exitCode === 0 ? { ok: true, data: { window: publicWindow(target), focused: true } } : fail(`osascript failed: ${summarizeStderr(res.stderr)}`);
  }
  const wmctrl = findRunnable('wmctrl', 'linux');
  if (!wmctrl) return fail('wmctrl is not installed (sudo apt install wmctrl).');
  const res = await execFileAsync(wmctrl, ['-i', '-a', target.handle], { timeoutMs: ctx.timeoutMs });
  return res.exitCode === 0 ? { ok: true, data: { window: publicWindow(target), focused: true } } : fail(`wmctrl failed: ${summarizeStderr(res.stderr)}`);
}

export async function windowMoveResize(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const query = readTargetQuery(args);
  if (!query.ok) return fail(query.error);
  const x = reqInt(args, 'x', -100_000, 100_000);
  const y = reqInt(args, 'y', -100_000, 100_000);
  const width = reqInt(args, 'width', 100, 100_000);
  const height = reqInt(args, 'height', 100, 100_000);
  if (!x.ok) return fail(x.error);
  if (!y.ok) return fail(y.error);
  if (!width.ok) return fail(width.error);
  if (!height.ok) return fail(height.error);
  const target = await resolveTargetWindow(query.value, ctx);
  if (!target.ok) return fail(target.error);
  const geometry = [x.value, y.value, width.value, height.value].map(String);

  if (ctx.platform === 'win32') {
    const [tx = '', ty = '', tw = '', th = ''] = geometry;
    return runWin32GuardedAction(WIN32_MOVE_SCRIPT, target.value, ctx, { TTG_X: tx, TTG_Y: ty, TTG_W: tw, TTG_H: th });
  }
  if (ctx.platform === 'darwin') {
    const res = await execFileAsync(
      'osascript',
      ['-l', 'JavaScript', '-e', DARWIN_WINDOW_ACTION_JXA, ...darwinWindowRef(target.value), 'move', ...geometry],
      { timeoutMs: ctx.timeoutMs },
    );
    if (res.exitCode !== 0) return fail(`osascript failed: ${summarizeStderr(res.stderr)}`);
    const parsed = parseJsonOutput(res.stdout);
    return parsed.ok ? { ok: true, data: { window: publicWindow(target.value), ...(parsed.value as object) } } : fail(parsed.error);
  }
  const wmctrl = findRunnable('wmctrl', 'linux');
  if (!wmctrl) return fail('wmctrl is not installed (sudo apt install wmctrl).');
  const res = await execFileAsync(wmctrl, ['-i', '-r', target.value.handle, '-e', `0,${geometry.join(',')}`], { timeoutMs: ctx.timeoutMs });
  return res.exitCode === 0
    ? { ok: true, data: { window: publicWindow(target.value), moved: true, x: x.value, y: y.value, width: width.value, height: height.value } }
    : fail(`wmctrl failed: ${summarizeStderr(res.stderr)}`);
}

const BLOCKED_WIN_LAUNCH_EXTS = /\.(?:bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|msi|msp|scr|pif|reg|lnk|cpl|inf|jar|com)$/i;

export function validateAppName(app: string, platform?: Platform): string | null {
  const trimmed = app.trim();
  if (trimmed === '') return '"app" must not be empty.';
  if (/^\s*-/.test(app)) return '"app" must not start with "-".';
  if (/[\r\n\t\0]/.test(app)) return '"app" must be a single line.';
  if (/^(?:\\\\|\/\/)/.test(trimmed)) return '"app" must not be a UNC or network path.';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^[a-zA-Z]:[\\/]/.test(trimmed)) {
    return '"app" must not be a URL or URI scheme.';
  }
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(trimmed)) return '"app" must not contain path traversal.';
  if (platform === 'win32') {
    if (BLOCKED_WIN_LAUNCH_EXTS.test(trimmed)) {
      return '"app" cannot launch scripts, installers, or shortcut files.';
    }
    if (/[\\/:]/.test(trimmed) && !/\.exe$/i.test(trimmed)) {
      return 'Windows paths passed to window.launch_app must end with ".exe".';
    }
  }
  return null;
}

export async function windowLaunchApp(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const app = reqString(args, 'app', 260);
  if (!app.ok) return fail(app.error);
  const invalid = validateAppName(app.value, ctx.platform);
  if (invalid) return fail(invalid);
  const refused = refuseIfPrivateText(app.value, ctx.privateApps);
  if (refused) return refused;

  if (ctx.platform === 'win32') {
    const res = await runPowerShellJson(WIN32_LAUNCH_SCRIPT, { timeoutMs: ctx.timeoutMs, env: { TTG_APP: app.value } });
    return res.ok ? { ok: true, data: { app: app.value, ...(res.value as object) } } : fail(res.error);
  }
  if (ctx.platform === 'darwin') {
    const res = await execFileAsync('open', ['-a', app.value], { timeoutMs: ctx.timeoutMs });
    return res.exitCode === 0 ? { ok: true, data: { app: app.value, launched: true } } : fail(`open failed: ${summarizeStderr(res.stderr)}`);
  }
  const gtkLaunch = findRunnable('gtk-launch', 'linux');
  if (gtkLaunch) {
    const res = await execFileAsync(gtkLaunch, [app.value], { timeoutMs: ctx.timeoutMs });
    if (res.exitCode === 0) return { ok: true, data: { app: app.value, launched: true, via: 'gtk-launch' } };
  }
  const binary = findRunnable(app.value, 'linux');
  if (!binary) return fail(`No desktop entry or executable named "${app.value}" was found.`);
  const child = spawn(binary, [], { detached: true, stdio: 'ignore' });
  child.on('error', () => {});
  child.unref();
  return { ok: true, data: { app: app.value, launched: true, via: 'exec', pid: child.pid ?? null } };
}
