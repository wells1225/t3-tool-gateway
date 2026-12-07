/**
 * desktop pack: driver capabilities, a bounded accessibility tree for one window, and input injection
 * (click, type, hotkey, scroll). Every input action refuses private apps twice: the requested target
 * window, and the live foreground window checked in the same process right before the input is sent.
 * Typed text is passed on stdin and never logged or echoed.
 */
import { readFileSync } from 'node:fs';
import type { AdapterContext, AdapterResult, BackendHealthItem, Platform } from '../contracts/index.ts';
import { optEnum, optInt, optString, optStringArray, reqInt, type Parsed } from './args.ts';
import { execFileAsync, fail, findExecutable, findRunnable, hostPlatform, isPrivateMatch, parseJsonOutput, runPowerShellJson, summarizeStderr } from './exec.ts';
import { PS_LOAD_NATIVE, PS_PRIVATE_GUARD, privateAppsEnv } from './win32-native.ts';
import { PRIVATE_REFUSAL, refuseIfPrivateText, resolveTargetWindow, type TargetQuery, type WindowInfo } from './window.ts';

type Args = Readonly<Record<string, unknown>>;

const CUA_HINT = 'Register the cua-driver external MCP pack for background desktop control on this platform.';
const MAX_TYPE_CHARS = 10_000;

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

const EXTERNAL_DRIVERS: ReadonlyArray<{ id: string; name: string; purpose: string }> = [
  { id: 'cua-driver', name: 'cua-driver', purpose: 'background computer-use driver (external MCP pack)' },
  { id: 'terminator', name: 'Terminator', purpose: 'Windows UIA automation driver (external MCP pack)' },
  { id: 'peekaboo', name: 'Peekaboo', purpose: 'macOS screen + UI automation (external MCP pack)' },
  { id: 'ffmpeg', name: 'ffmpeg', purpose: 'screen recording, keyframes, clips' },
  { id: 'tesseract', name: 'Tesseract OCR', purpose: 'OCR fallback engine' },
  { id: 'wmctrl', name: 'wmctrl', purpose: 'X11 window listing and control' },
  { id: 'xdotool', name: 'xdotool', purpose: 'X11 input injection' },
  { id: 'ydotool', name: 'ydotool', purpose: 'Wayland uinput injection (detected only; needs cua-driver for guarded use)' },
];

const WIN32_CAPABILITY_SCRIPT = `
$uia = $false; $ocr = 0
try { Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes; $uia = $true } catch { }
try {
  $null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
  $ocr = @([Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages).Count
} catch { }
ConvertTo-Json -InputObject @{ uia = $uia; ocrLanguages = $ocr } -Compress
`;

const DARWIN_TRUST_JXA = `ObjC.import('ApplicationServices'); JSON.stringify({ trusted: $.AXIsProcessTrusted() });`;

async function nativeCapabilities(platform: Platform, timeoutMs: number): Promise<BackendHealthItem[]> {
  if (platform === 'win32') {
    const res = await runPowerShellJson(WIN32_CAPABILITY_SCRIPT, { timeoutMs });
    const v = res.ok ? (res.value as Record<string, unknown>) : {};
    const langs = typeof v['ocrLanguages'] === 'number' ? v['ocrLanguages'] : 0;
    return [
      { id: 'powershell', name: 'Windows PowerShell 5.1', available: res.ok, detail: res.ok ? 'Runs the built-in Win32 adapters.' : res.error },
      { id: 'windows-uia', name: 'Windows UI Automation', available: v['uia'] === true, detail: 'UIAutomationClient for desktop.snapshot_tree.' },
      { id: 'windows-sendinput', name: 'Win32 SendInput', available: res.ok, detail: 'Guarded click/type/hotkey/scroll injection.' },
      { id: 'windows-ocr', name: 'Windows.Media.Ocr', available: langs > 0, detail: langs > 0 ? `${langs} OCR language(s) installed.` : 'No OCR language pack found.' },
    ];
  }
  if (platform === 'darwin') {
    const res = await execFileAsync('osascript', ['-l', 'JavaScript', '-e', DARWIN_TRUST_JXA], { timeoutMs });
    const parsed = res.exitCode === 0 ? parseJsonOutput(res.stdout) : null;
    const trusted = parsed?.ok === true && (parsed.value as Record<string, unknown>)['trusted'] === true;
    return [
      { id: 'screencapture', name: 'screencapture (ScreenCaptureKit)', available: findExecutable('screencapture', 'darwin') !== null, detail: 'Needs Screen Recording permission.' },
      { id: 'jxa', name: 'JXA / System Events', available: res.exitCode === 0, detail: 'Window listing, focus and UI tree.' },
      { id: 'accessibility', name: 'Accessibility permission', available: trusted, detail: trusted ? 'Host app is trusted.' : 'Grant Accessibility to the host app for input and UI tree.' },
      { id: 'apple-vision', name: 'Apple Vision OCR', available: findExecutable('swift', 'darwin') !== null, detail: 'Runs through swift (Xcode command line tools).' },
    ];
  }
  const session = process.env['XDG_SESSION_TYPE'] ?? (process.env['WAYLAND_DISPLAY'] ? 'wayland' : process.env['DISPLAY'] ? 'x11' : 'none');
  return [
    { id: 'x11', name: 'X11 display', available: Boolean(process.env['DISPLAY']), detail: `DISPLAY=${process.env['DISPLAY'] ?? '(unset)'}` },
    { id: 'wayland', name: 'Wayland session', available: Boolean(process.env['WAYLAND_DISPLAY']), detail: `session type: ${session}. ${CUA_HINT}` },
  ];
}

export async function detectDesktopCapabilities(platform: Platform, timeoutMs: number): Promise<BackendHealthItem[]> {
  const host = hostPlatform();
  const external = EXTERNAL_DRIVERS.map((d): BackendHealthItem => {
    const path = platform === host ? findExecutable(d.id, platform) : null;
    return { id: d.id, name: d.name, available: path !== null, detail: path ? `${d.purpose}: ${path}` : `${d.purpose}: not found on PATH` };
  });
  const native = platform === host ? await nativeCapabilities(platform, timeoutMs) : [];
  return [...native, ...external];
}

export async function desktopCapabilities(_args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const capabilities = await detectDesktopCapabilities(ctx.platform, ctx.timeoutMs);
  return { ok: true, data: { platform: ctx.platform, capabilities } };
}

// ---------------------------------------------------------------------------
// Accessibility tree
// ---------------------------------------------------------------------------

export const TREE_DEFAULTS = { maxDepth: 4, maxNodes: 80 } as const;

const WIN32_TREE_SCRIPT = `${PS_LOAD_NATIVE}${PS_PRIVATE_GUARD}
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$h = [IntPtr][int64]$env:TTG_HWND
if (-not [TtgNative]::IsWindow($h)) { throw 'The target window no longer exists.' }
if (Test-TtgPrivate $h) { ConvertTo-Json -InputObject @{ refused = $true } -Compress; exit 0 }
$maxDepth = [int]$env:TTG_MAX_DEPTH
$maxNodes = [int]$env:TTG_MAX_NODES
$script:count = 0
$script:truncated = $false
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
function Limit-TtgText([string]$s) { if ($null -eq $s) { return '' }; if ($s.Length -gt 200) { return $s.Substring(0, 200) }; return $s }
function Convert-TtgNode($el, [int]$depth) {
  $script:count++
  $c = $el.Current
  $r = $c.BoundingRectangle
  $bounds = $null
  if (-not $r.IsEmpty -and -not [double]::IsInfinity($r.Width)) { $bounds = @{ x = [int]$r.X; y = [int]$r.Y; width = [int]$r.Width; height = [int]$r.Height } }
  $children = New-Object System.Collections.ArrayList
  if ($depth -lt $maxDepth) {
    $child = $walker.GetFirstChild($el)
    while ($null -ne $child) {
      if ($script:count -ge $maxNodes) { $script:truncated = $true; break }
      [void]$children.Add((Convert-TtgNode $child ($depth + 1)))
      $child = $walker.GetNextSibling($child)
    }
  } elseif ($null -ne $walker.GetFirstChild($el)) { $script:truncated = $true }
  return [ordered]@{
    role = ($c.ControlType.ProgrammaticName -replace '^ControlType\\.', '')
    name = Limit-TtgText $c.Name
    automationId = Limit-TtgText $c.AutomationId
    enabled = $c.IsEnabled
    bounds = $bounds
    children = @($children)
  }
}
$root = Convert-TtgNode ([System.Windows.Automation.AutomationElement]::FromHandle($h)) 0
ConvertTo-Json -InputObject @{ refused = $false; root = $root; nodeCount = $script:count; truncated = $script:truncated } -Compress -Depth 60
`;

/** JXA run(argv): pid, window index, maxDepth, maxNodes. */
const DARWIN_TREE_JXA = `
function run(argv) {
  const se = Application('System Events');
  const proc = se.applicationProcesses.whose({ unixId: Number(argv[0]) })()[0];
  if (!proc) throw new Error('Process not found');
  const win = proc.windows()[Number(argv[1])];
  if (!win) throw new Error('Window not found');
  const maxDepth = Number(argv[2]), maxNodes = Number(argv[3]);
  let count = 0, truncated = false;
  const safe = (f) => { try { return f(); } catch (e) { return null; } };
  const clip = (s) => (s == null ? '' : String(s)).slice(0, 200);
  function node(el, depth) {
    count++;
    const pos = safe(() => el.position()), size = safe(() => el.size());
    const out = {
      role: clip(safe(() => el.role())),
      name: clip(safe(() => el.name()) || safe(() => el.title())),
      automationId: clip(safe(() => el.attributes.byName('AXIdentifier').value())),
      enabled: safe(() => el.enabled()) !== false,
      bounds: pos && size ? { x: pos[0], y: pos[1], width: size[0], height: size[1] } : null,
      children: [],
    };
    const kids = depth < maxDepth ? (safe(() => el.uiElements()) || []) : [];
    if (depth >= maxDepth && (safe(() => el.uiElements().length) || 0) > 0) truncated = true;
    for (const k of kids) {
      if (count >= maxNodes) { truncated = true; break; }
      out.children.push(node(k, depth + 1));
    }
    return out;
  }
  const root = node(win, 0);
  return JSON.stringify({ root, nodeCount: count, truncated });
}
`;

function darwinRef(w: WindowInfo): [string, string] {
  const [pid = '0', idx = '0'] = w.handle.split(':');
  return [pid, idx];
}

export async function desktopSnapshotTree(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const pid = optInt(args, 'pid', 1, 2 ** 31 - 1);
  if (!pid.ok) return fail(pid.error);
  const title = optString(args, 'titleContains', 256);
  if (!title.ok) return fail(title.error);
  const maxDepth = optInt(args, 'maxDepth', 1, 8);
  if (!maxDepth.ok) return fail(maxDepth.error);
  const maxNodes = optInt(args, 'maxNodes', 10, 250);
  if (!maxNodes.ok) return fail(maxNodes.error);
  const refused = refuseIfPrivateText(title.value, ctx.privateApps);
  if (refused) return refused;
  if (ctx.platform === 'linux') {
    return fail(`desktop.snapshot_tree is not built in on Linux (AT-SPI). ${CUA_HINT}`);
  }

  const query: TargetQuery = {
    ...(pid.value !== undefined ? { pid: pid.value } : {}),
    ...(title.value !== undefined ? { titleContains: title.value } : {}),
  };
  const target = await resolveTargetWindow(query, ctx);
  if (!target.ok) return fail(target.error);
  const depth = maxDepth.value ?? TREE_DEFAULTS.maxDepth;
  const nodes = maxNodes.value ?? TREE_DEFAULTS.maxNodes;
  const { handle: _handle, ...window } = target.value;

  if (ctx.platform === 'win32') {
    const res = await runPowerShellJson(WIN32_TREE_SCRIPT, {
      timeoutMs: Math.max(ctx.timeoutMs, 30_000),
      env: {
        TTG_HWND: target.value.handle,
        TTG_PRIVATE_APPS: privateAppsEnv(ctx.privateApps),
        TTG_MAX_DEPTH: String(depth),
        TTG_MAX_NODES: String(nodes),
      },
    });
    if (!res.ok) return fail(res.error);
    const v = res.value as Record<string, unknown>;
    if (v['refused'] === true) return fail(PRIVATE_REFUSAL);
    return { ok: true, data: { window, maxDepth: depth, maxNodes: nodes, root: v['root'], nodeCount: v['nodeCount'], truncated: v['truncated'] } };
  }
  const res = await execFileAsync('osascript', ['-l', 'JavaScript', '-e', DARWIN_TREE_JXA, ...darwinRef(target.value), String(depth), String(nodes)], {
    timeoutMs: Math.max(ctx.timeoutMs, 30_000),
  });
  if (res.exitCode !== 0) return fail(`osascript failed (grant Accessibility to the host app): ${summarizeStderr(res.stderr)}`);
  const parsed = parseJsonOutput(res.stdout);
  if (!parsed.ok) return fail(parsed.error);
  return { ok: true, data: { window, maxDepth: depth, maxNodes: nodes, ...(parsed.value as object) } };
}

// ---------------------------------------------------------------------------
// Key table
// ---------------------------------------------------------------------------

export interface KeySpec {
  /** Win32 virtual-key code. */
  readonly vk: number;
  readonly extended: boolean;
  /** xdotool keysym name. */
  readonly x11: string;
  /** macOS: a modifier for System Events `using`, a virtual key code, or a literal character for keystroke. */
  readonly mac: { readonly modifier: string } | { readonly keyCode: number } | { readonly char: string };
}

const k = (vk: number, x11: string, mac: KeySpec['mac'], extended = false): KeySpec => ({ vk, extended, x11, mac });

const NAMED_KEYS: Readonly<Record<string, KeySpec>> = {
  control: k(0x11, 'ctrl', { modifier: 'control down' }),
  shift: k(0x10, 'shift', { modifier: 'shift down' }),
  alt: k(0x12, 'alt', { modifier: 'option down' }),
  meta: k(0x5b, 'super', { modifier: 'command down' }, true),
  enter: k(0x0d, 'Return', { keyCode: 36 }),
  tab: k(0x09, 'Tab', { keyCode: 48 }),
  escape: k(0x1b, 'Escape', { keyCode: 53 }),
  space: k(0x20, 'space', { keyCode: 49 }),
  backspace: k(0x08, 'BackSpace', { keyCode: 51 }),
  delete: k(0x2e, 'Delete', { keyCode: 117 }, true),
  insert: k(0x2d, 'Insert', { keyCode: 114 }, true),
  home: k(0x24, 'Home', { keyCode: 115 }, true),
  end: k(0x23, 'End', { keyCode: 119 }, true),
  pageup: k(0x21, 'Prior', { keyCode: 116 }, true),
  pagedown: k(0x22, 'Next', { keyCode: 121 }, true),
  arrowleft: k(0x25, 'Left', { keyCode: 123 }, true),
  arrowright: k(0x27, 'Right', { keyCode: 124 }, true),
  arrowdown: k(0x28, 'Down', { keyCode: 125 }, true),
  arrowup: k(0x26, 'Up', { keyCode: 126 }, true),
};

const KEY_ALIASES: Readonly<Record<string, string>> = {
  ctrl: 'control', option: 'alt', opt: 'alt', menu: 'alt', cmd: 'meta', command: 'meta', win: 'meta', windows: 'meta',
  super: 'meta', return: 'enter', esc: 'escape', del: 'delete', ins: 'insert', pgup: 'pageup', pgdn: 'pagedown',
  left: 'arrowleft', right: 'arrowright', up: 'arrowup', down: 'arrowdown', spacebar: 'space',
};

const MAC_FKEY_CODES = [122, 120, 99, 118, 96, 97, 98, 100, 101, 109, 103, 111, 105, 107, 113, 106, 64, 79, 80, 90];

/** Resolve a key name ("Control", "s", "F5", "ArrowUp") to per-platform codes, or null if unsupported. */
export function resolveKey(raw: string): KeySpec | null {
  const name = raw.trim().toLowerCase().replace(/[\s_-]+/g, '');
  const named = NAMED_KEYS[KEY_ALIASES[name] ?? name];
  if (named) return named;
  if (/^[a-z]$/.test(name)) return k(name.toUpperCase().charCodeAt(0), name, { char: name });
  if (/^[0-9]$/.test(name)) return k(name.charCodeAt(0), name, { char: name });
  const f = /^f([1-9]|1[0-9]|2[0-4])$/.exec(name);
  if (f) {
    const n = Number(f[1]);
    const macCode = MAC_FKEY_CODES[n - 1];
    return k(0x6f + n, `F${n}`, macCode !== undefined ? { keyCode: macCode } : { char: '' });
  }
  return null;
}

// ---------------------------------------------------------------------------
// Input injection
// ---------------------------------------------------------------------------

export type InputAction =
  | { readonly kind: 'click'; readonly x: number; readonly y: number; readonly button: 'left' | 'right' | 'middle'; readonly clickCount: number }
  | { readonly kind: 'type'; readonly text: string }
  | { readonly kind: 'hotkey'; readonly keys: readonly KeySpec[]; readonly names: readonly string[] }
  | { readonly kind: 'scroll'; readonly x?: number; readonly y?: number; readonly deltaX: number; readonly deltaY: number };

const WIN32_INPUT_SCRIPT = `${PS_LOAD_NATIVE}${PS_PRIVATE_GUARD}
function Out-TtgRefused([string]$why) { ConvertTo-Json -InputObject @{ refused = $true; why = $why } -Compress; exit 0 }
if ($env:TTG_HWND) {
  $target = [IntPtr][int64]$env:TTG_HWND
  if (-not [TtgNative]::IsWindow($target)) { throw 'The target window no longer exists.' }
  if (Test-TtgPrivate $target) { Out-TtgRefused 'target' }
  if (-not [TtgNative]::Focus($target)) {
    Start-Sleep -Milliseconds 150
    if ([TtgNative]::GetForegroundWindow() -ne $target) { throw 'Could not bring the target window to the foreground.' }
  }
}
$fg = [TtgNative]::GetForegroundWindow()
if (Test-TtgPrivate $fg) { Out-TtgRefused 'foreground' }
$inputs = New-Object 'System.Collections.Generic.List[TtgNative+INPUT]'
$sent = 0
switch ($env:TTG_ACTION) {
  'click' {
    $x = [int]$env:TTG_X; $y = [int]$env:TTG_Y
    if (Test-TtgPrivate ([TtgNative]::RootAt($x, $y))) { Out-TtgRefused 'point' }
    $flags = @{ left = @(0x0002, 0x0004); right = @(0x0008, 0x0010); middle = @(0x0020, 0x0040) }[$env:TTG_BUTTON]
    [void][TtgNative]::SetCursorPos($x, $y)
    for ($i = 0; $i -lt [int]$env:TTG_CLICKS; $i++) {
      $inputs.Add([TtgNative]::Mouse([uint32]$flags[0], 0))
      $inputs.Add([TtgNative]::Mouse([uint32]$flags[1], 0))
    }
    $sent = [TtgNative]::Send($inputs)
  }
  'scroll' {
    if ($env:TTG_X) {
      $x = [int]$env:TTG_X; $y = [int]$env:TTG_Y
      if (Test-TtgPrivate ([TtgNative]::RootAt($x, $y))) { Out-TtgRefused 'point' }
      [void][TtgNative]::SetCursorPos($x, $y)
    }
    $dy = [int]$env:TTG_DY; $dx = [int]$env:TTG_DX
    if ($dy -ne 0) { $inputs.Add([TtgNative]::Wheel(0x0800, -$dy)) }
    if ($dx -ne 0) { $inputs.Add([TtgNative]::Wheel(0x1000, $dx)) }
    $sent = [TtgNative]::Send($inputs)
  }
  'hotkey' {
    $keys = @($env:TTG_KEYS -split ',' | ForEach-Object { $p = $_ -split ':'; @{ vk = [uint16]$p[0]; ext = ($p[1] -eq '1') } })
    foreach ($key in $keys) { $f = 0; if ($key.ext) { $f = 1 }; $inputs.Add([TtgNative]::Key($key.vk, 0, $f)) }
    for ($i = $keys.Count - 1; $i -ge 0; $i--) { $f = 2; if ($keys[$i].ext) { $f = 3 }; $inputs.Add([TtgNative]::Key($keys[$i].vk, 0, $f)) }
    # Downs and reversed ups go in one SendInput call, so every pressed key is released.
    $sent = [TtgNative]::Send($inputs)
  }
  'type' {
    $text = [Console]::In.ReadToEnd()
    $e = [System.Globalization.StringInfo]::GetTextElementEnumerator($text)
    $typed = 0
    while ($e.MoveNext()) {
      $g = [string]$e.GetTextElement()
      $now = [TtgNative]::GetForegroundWindow()
      if ($now -ne $fg) {
        if (Test-TtgPrivate $now) { ConvertTo-Json -InputObject @{ refused = $true; why = 'foreground-changed'; typedChars = $typed } -Compress; exit 0 }
        $fg = $now
      }
      $one = New-Object 'System.Collections.Generic.List[TtgNative+INPUT]'
      if ($g -eq "\`r\`n" -or $g -eq "\`n" -or $g -eq "\`r") {
        $one.Add([TtgNative]::Key(0x0D, 0, 0)); $one.Add([TtgNative]::Key(0x0D, 0, 2))
      } elseif ($g -eq "\`t") {
        $one.Add([TtgNative]::Key(0x09, 0, 0)); $one.Add([TtgNative]::Key(0x09, 0, 2))
      } else {
        foreach ($ch in $g.ToCharArray()) { $one.Add([TtgNative]::Key(0, [uint16]$ch, 4)) }
        foreach ($ch in $g.ToCharArray()) { $one.Add([TtgNative]::Key(0, [uint16]$ch, 6)) }
      }
      $n = [TtgNative]::Send($one)
      if ($n -ne $one.Count) { throw 'SendInput was blocked (the foreground app may run elevated).' }
      $sent += $n
      $typed += $g.Length
    }
    ConvertTo-Json -InputObject @{ refused = $false; sent = $sent; typedChars = $typed } -Compress
    exit 0
  }
}
if ($sent -ne $inputs.Count) { throw 'SendInput was blocked (the foreground app may run elevated).' }
ConvertTo-Json -InputObject @{ refused = $false; sent = $sent } -Compress
`;

function win32InputEnv(action: InputAction): Record<string, string> {
  switch (action.kind) {
    case 'click':
      return { TTG_ACTION: 'click', TTG_X: String(action.x), TTG_Y: String(action.y), TTG_BUTTON: action.button, TTG_CLICKS: String(action.clickCount) };
    case 'scroll':
      return {
        TTG_ACTION: 'scroll',
        TTG_DX: String(action.deltaX),
        TTG_DY: String(action.deltaY),
        ...(action.x !== undefined && action.y !== undefined ? { TTG_X: String(action.x), TTG_Y: String(action.y) } : {}),
      };
    case 'hotkey':
      return { TTG_ACTION: 'hotkey', TTG_KEYS: action.keys.map((key) => `${key.vk}:${key.extended ? 1 : 0}`).join(',') };
    case 'type':
      return { TTG_ACTION: 'type' };
  }
}

/**
 * JXA input runner. Inputs come from TTG_* env vars and typed text from stdin; the script checks
 * Accessibility trust and the frontmost app/window against TTG_PRIVATE_APPS before posting events.
 */
const DARWIN_INPUT_JXA = `
ObjC.import('Foundation');
ObjC.import('CoreGraphics');
ObjC.import('ApplicationServices');
function env(key) {
  const v = $.NSProcessInfo.processInfo.environment.objectForKey(key);
  return v.isNil() ? '' : ObjC.unwrap(v);
}
function run() {
  if (!$.AXIsProcessTrusted()) throw new Error('Accessibility permission is not granted to the host app.');
  const se = Application('System Events');
  const priv = env('TTG_PRIVATE_APPS').split('\\n').map((s) => s.normalize('NFKC').trim().toLowerCase()).filter(Boolean);
  const isPriv = (s) => { const t = String(s || '').normalize('NFKC').toLowerCase(); return priv.some((p) => t.includes(p)); };
  const targetPid = env('TTG_TARGET_PID');
  if (targetPid) {
    const proc = se.applicationProcesses.whose({ unixId: Number(targetPid) })()[0];
    if (!proc) throw new Error('Target process not found');
    proc.frontmost = true;
    delay(0.2);
  }
  const front = se.applicationProcesses.whose({ frontmost: true })()[0];
  if (!front) return JSON.stringify({ refused: true, why: 'foreground-unknown' });
  let frontName = '', frontTitle = '';
  try { frontName = front.name(); } catch (e) {}
  try { const w = front.windows()[0]; frontTitle = w ? w.name() : ''; } catch (e) {}
  if (isPriv(frontName) || isPriv(frontTitle)) return JSON.stringify({ refused: true, why: 'foreground' });
  const action = env('TTG_ACTION');
  if (action === 'click') {
    const pt = { x: Number(env('TTG_X')), y: Number(env('TTG_Y')) };
    const b = env('TTG_BUTTON');
    const spec = b === 'right' ? [$.kCGEventRightMouseDown, $.kCGEventRightMouseUp, $.kCGMouseButtonRight]
      : b === 'middle' ? [$.kCGEventOtherMouseDown, $.kCGEventOtherMouseUp, $.kCGMouseButtonCenter]
      : [$.kCGEventLeftMouseDown, $.kCGEventLeftMouseUp, $.kCGMouseButtonLeft];
    const clicks = Number(env('TTG_CLICKS'));
    for (let i = 1; i <= clicks; i++) {
      for (const type of [spec[0], spec[1]]) {
        const ev = $.CGEventCreateMouseEvent(null, type, pt, spec[2]);
        $.CGEventSetIntegerValueField(ev, $.kCGMouseEventClickState, i);
        $.CGEventPost($.kCGHIDEventTap, ev);
      }
    }
    return JSON.stringify({ refused: false });
  }
  if (action === 'scroll') {
    if (env('TTG_X')) {
      const mv = $.CGEventCreateMouseEvent(null, $.kCGEventMouseMoved, { x: Number(env('TTG_X')), y: Number(env('TTG_Y')) }, 0);
      $.CGEventPost($.kCGHIDEventTap, mv);
    }
    const ev = $.CGEventCreateScrollWheelEvent2(null, $.kCGScrollEventUnitPixel, 2, -Number(env('TTG_DY')), -Number(env('TTG_DX')), 0);
    $.CGEventPost($.kCGHIDEventTap, ev);
    return JSON.stringify({ refused: false });
  }
  if (action === 'type') {
    const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
    const text = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding)) || '';
    se.keystroke(text);
    return JSON.stringify({ refused: false, typedChars: text.length });
  }
  if (action === 'hotkey') {
    const mods = JSON.parse(env('TTG_MAC_MODIFIERS') || '[]');
    const key = JSON.parse(env('TTG_MAC_KEY') || 'null');
    if (key && typeof key.keyCode === 'number') se.keyCode(key.keyCode, { using: mods });
    else if (key && key.char) se.keystroke(key.char, { using: mods });
    else throw new Error('A hotkey needs one non-modifier key on macOS.');
    return JSON.stringify({ refused: false });
  }
  throw new Error('Unknown action');
}
`;

function darwinInputEnv(action: InputAction): Record<string, string> {
  switch (action.kind) {
    case 'click':
      return { TTG_ACTION: 'click', TTG_X: String(action.x), TTG_Y: String(action.y), TTG_BUTTON: action.button, TTG_CLICKS: String(action.clickCount) };
    case 'scroll':
      return {
        TTG_ACTION: 'scroll',
        TTG_DX: String(action.deltaX),
        TTG_DY: String(action.deltaY),
        ...(action.x !== undefined && action.y !== undefined ? { TTG_X: String(action.x), TTG_Y: String(action.y) } : {}),
      };
    case 'hotkey': {
      const modifiers = action.keys.flatMap((key) => ('modifier' in key.mac ? [key.mac.modifier] : []));
      const main = action.keys.find((key) => !('modifier' in key.mac));
      return { TTG_ACTION: 'hotkey', TTG_MAC_MODIFIERS: JSON.stringify(modifiers), TTG_MAC_KEY: JSON.stringify(main?.mac ?? null) };
    }
    case 'type':
      return { TTG_ACTION: 'type' };
  }
}

/** xdotool argv for the action itself (after the guard). Pure for testing. */
export function buildXdotoolArgs(action: InputAction): readonly string[] {
  switch (action.kind) {
    case 'click': {
      const button = action.button === 'left' ? '1' : action.button === 'middle' ? '2' : '3';
      return ['mousemove', '--sync', String(action.x), String(action.y), 'click', '--repeat', String(action.clickCount), button];
    }
    case 'scroll': {
      const move = action.x !== undefined && action.y !== undefined ? ['mousemove', '--sync', String(action.x), String(action.y)] : [];
      const clicks: string[] = [];
      if (action.deltaY !== 0) clicks.push('click', '--repeat', String(Math.max(1, Math.round(Math.abs(action.deltaY) / 120))), action.deltaY > 0 ? '5' : '4');
      if (action.deltaX !== 0) clicks.push('click', '--repeat', String(Math.max(1, Math.round(Math.abs(action.deltaX) / 120))), action.deltaX > 0 ? '7' : '6');
      return [...move, ...clicks];
    }
    case 'hotkey':
      return ['key', '--clearmodifiers', '--', action.keys.map((key) => key.x11).join('+')];
    case 'type':
      return ['type', '--clearmodifiers', '--file', '-'];
  }
}

/** `window` is an X11 window id, or 'active' for the current foreground window. */
async function xdotoolWindowIsPrivate(xdotool: string, window: string, ctx: AdapterContext): Promise<boolean> {
  const query = (cmd: string): readonly string[] => (window === 'active' ? ['getactivewindow', cmd] : [cmd, window]);
  const name = await execFileAsync(xdotool, query('getwindowname'), { timeoutMs: ctx.timeoutMs });
  const pid = await execFileAsync(xdotool, query('getwindowpid'), { timeoutMs: ctx.timeoutMs });
  // Fail closed: an unreadable foreground window counts as private.
  if (name.exitCode !== 0) return true;
  let proc = '';
  const pidNum = Number(pid.stdout.trim());
  if (pid.exitCode === 0 && Number.isInteger(pidNum) && pidNum > 0) {
    try {
      proc = readFileSync(`/proc/${pidNum}/comm`, 'utf8').trim();
    } catch {
      proc = '';
    }
  }
  return isPrivateMatch(name.stdout.trim(), ctx.privateApps) || isPrivateMatch(proc, ctx.privateApps);
}

async function runLinuxInput(action: InputAction, target: WindowInfo | null, ctx: AdapterContext): Promise<Parsed<Record<string, unknown>>> {
  if (!process.env['DISPLAY']) return { ok: false, error: `No X11 DISPLAY: Wayland input cannot be guarded by the built-in adapter. ${CUA_HINT}` };
  const xdotool = findRunnable('xdotool', 'linux');
  if (!xdotool) return { ok: false, error: `xdotool is not installed (sudo apt install xdotool). ${CUA_HINT}` };
  if (target) {
    const id = String(Number.parseInt(target.handle, 16));
    const act = await execFileAsync(xdotool, ['windowactivate', '--sync', id], { timeoutMs: ctx.timeoutMs });
    if (act.exitCode !== 0) return { ok: false, error: `xdotool could not activate the target window: ${summarizeStderr(act.stderr)}` };
  }
  if (await xdotoolWindowIsPrivate(xdotool, 'active', ctx)) return { ok: false, error: PRIVATE_REFUSAL };
  if (action.kind === 'click' || (action.kind === 'scroll' && action.x !== undefined && action.y !== undefined)) {
    const loc = await execFileAsync(xdotool, ['mousemove', '--sync', String(action.x), String(action.y), 'getmouselocation', '--shell'], {
      timeoutMs: ctx.timeoutMs,
    });
    const win = /WINDOW=(\d+)/.exec(loc.stdout)?.[1];
    if (win === undefined || (await xdotoolWindowIsPrivate(xdotool, win, ctx))) return { ok: false, error: PRIVATE_REFUSAL };
  }
  const res = await execFileAsync(xdotool, buildXdotoolArgs(action), {
    timeoutMs: ctx.timeoutMs,
    ...(action.kind === 'type' ? { input: action.text } : {}),
  });
  if (res.exitCode !== 0) return { ok: false, error: `xdotool failed: ${summarizeStderr(res.stderr)}` };
  return { ok: true, value: action.kind === 'type' ? { typedChars: action.text.length } : {} };
}

async function injectInput(action: InputAction, windowTitle: string | undefined, ctx: AdapterContext): Promise<AdapterResult> {
  const refused = refuseIfPrivateText(windowTitle, ctx.privateApps);
  if (refused) return refused;
  let target: WindowInfo | null = null;
  if (windowTitle !== undefined) {
    const resolved = await resolveTargetWindow({ titleContains: windowTitle }, ctx);
    if (!resolved.ok) return fail(resolved.error);
    target = resolved.value;
  }
  const input = action.kind === 'type' ? action.text : '';

  let outcome: Parsed<Record<string, unknown>>;
  if (ctx.platform === 'win32') {
    const res = await runPowerShellJson(WIN32_INPUT_SCRIPT, {
      timeoutMs: ctx.timeoutMs,
      input,
      env: { ...win32InputEnv(action), TTG_PRIVATE_APPS: privateAppsEnv(ctx.privateApps), ...(target ? { TTG_HWND: target.handle } : {}) },
    });
    outcome = res.ok ? { ok: true, value: res.value as Record<string, unknown> } : res;
  } else if (ctx.platform === 'darwin') {
    const res = await execFileAsync('osascript', ['-l', 'JavaScript', '-e', DARWIN_INPUT_JXA], {
      timeoutMs: ctx.timeoutMs,
      input,
      env: { ...darwinInputEnv(action), TTG_PRIVATE_APPS: privateAppsEnv(ctx.privateApps), ...(target ? { TTG_TARGET_PID: String(target.pid) } : {}) },
    });
    if (res.exitCode !== 0) outcome = { ok: false, error: `osascript failed: ${summarizeStderr(res.stderr)}` };
    else {
      const parsed = parseJsonOutput(res.stdout);
      outcome = parsed.ok ? { ok: true, value: parsed.value as Record<string, unknown> } : parsed;
    }
  } else {
    outcome = await runLinuxInput(action, target, ctx);
  }

  if (!outcome.ok) return fail(outcome.error);
  if (outcome.value['refused'] === true) {
    const typed = outcome.value['typedChars'];
    return fail(typeof typed === 'number' ? `${PRIVATE_REFUSAL} Typing stopped after ${typed} characters.` : PRIVATE_REFUSAL);
  }
  const { refused: _r, why: _w, sent: _s, ...rest } = outcome.value;
  const summary = describeAction(action);
  return { ok: true, data: { ...summary, ...rest, ...(target ? { window: target.title } : {}) } };
}

function describeAction(action: InputAction): Record<string, unknown> {
  switch (action.kind) {
    case 'click':
      return { clicked: true, x: action.x, y: action.y, button: action.button, clickCount: action.clickCount };
    case 'scroll':
      return { scrolled: true, deltaX: action.deltaX, deltaY: action.deltaY };
    case 'hotkey':
      return { pressed: action.names };
    case 'type':
      return { typedChars: action.text.length };
  }
}

export async function desktopClick(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const x = reqInt(args, 'x', -100_000, 100_000);
  if (!x.ok) return fail(x.error);
  const y = reqInt(args, 'y', -100_000, 100_000);
  if (!y.ok) return fail(y.error);
  const button = optEnum(args, 'button', ['left', 'right', 'middle'] as const);
  if (!button.ok) return fail(button.error);
  const clicks = optInt(args, 'clickCount', 1, 3);
  if (!clicks.ok) return fail(clicks.error);
  const title = optString(args, 'windowTitle', 256);
  if (!title.ok) return fail(title.error);
  return injectInput({ kind: 'click', x: x.value, y: y.value, button: button.value ?? 'left', clickCount: clicks.value ?? 1 }, title.value, ctx);
}

export async function desktopType(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const text = optString(args, 'text', MAX_TYPE_CHARS);
  if (!text.ok) return fail(text.error);
  if (text.value === undefined || text.value.length === 0) return fail('"text" is required.');
  const title = optString(args, 'windowTitle', 256);
  if (!title.ok) return fail(title.error);
  return injectInput({ kind: 'type', text: text.value }, title.value, ctx);
}

export async function desktopHotkey(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const names = optStringArray(args, 'keys', 4);
  if (!names.ok) return fail(names.error);
  if (!names.value || names.value.length === 0) return fail('"keys" is required.');
  const keys: KeySpec[] = [];
  for (const name of names.value) {
    const spec = resolveKey(name);
    if (!spec) return fail(`Unsupported key "${name}".`);
    keys.push(spec);
  }
  const title = optString(args, 'windowTitle', 256);
  if (!title.ok) return fail(title.error);
  return injectInput({ kind: 'hotkey', keys, names: names.value }, title.value, ctx);
}

export async function desktopScroll(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const deltaY = reqInt(args, 'deltaY', -100_000, 100_000);
  if (!deltaY.ok) return fail(deltaY.error);
  const deltaX = optInt(args, 'deltaX', -100_000, 100_000);
  if (!deltaX.ok) return fail(deltaX.error);
  const x = optInt(args, 'x', -100_000, 100_000);
  if (!x.ok) return fail(x.error);
  const y = optInt(args, 'y', -100_000, 100_000);
  if (!y.ok) return fail(y.error);
  if ((x.value === undefined) !== (y.value === undefined)) return fail('Provide both "x" and "y", or neither.');
  return injectInput(
    {
      kind: 'scroll',
      deltaX: deltaX.value ?? 0,
      deltaY: deltaY.value,
      ...(x.value !== undefined && y.value !== undefined ? { x: x.value, y: y.value } : {}),
    },
    undefined,
    ctx,
  );
}
