/**
 * clipboard pack: read plain text (refusing concealed password-manager entries) and write text via stdin only.
 * Clipboard contents are never logged.
 */
import { spawn } from 'node:child_process';
import type { AdapterContext, AdapterResult } from '../contracts/index.ts';
import { optString } from './args.ts';
import { execFileAsync, fail, findRunnable, parseJsonOutput, runPowerShellJson, summarizeStderr } from './exec.ts';

type Args = Readonly<Record<string, unknown>>;

export const CONCEALED_REFUSAL = 'Refused: clipboard contains a concealed/password-manager entry.';
const MAX_WRITE_CHARS = 1_000_000;

/** Clipboard formats that password managers set to keep an entry out of history and monitors. */
const WIN32_CLIPBOARD_READ_SCRIPT = `
Add-Type -AssemblyName System.Windows.Forms
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { throw 'Clipboard access requires an STA thread.' }
$d = [System.Windows.Forms.Clipboard]::GetDataObject()
$concealed = $false
$text = ''
if ($null -ne $d) {
  $formats = @($d.GetFormats($false))
  if ($formats -contains 'ExcludeClipboardContentFromMonitorProcessing' -or $formats -contains 'Clipboard Viewer Ignore') { $concealed = $true }
  if (-not $concealed -and $formats -contains 'CanIncludeInClipboardHistory') {
    $v = $d.GetData('CanIncludeInClipboardHistory')
    if ($v -is [System.IO.MemoryStream]) {
      $bytes = $v.ToArray()
      if ($bytes.Length -ge 4 -and [BitConverter]::ToInt32($bytes, 0) -eq 0) { $concealed = $true }
    }
  }
  if (-not $concealed -and [System.Windows.Forms.Clipboard]::ContainsText()) { $text = [System.Windows.Forms.Clipboard]::GetText() }
}
if ($concealed) { $text = '' }
ConvertTo-Json -InputObject @{ concealed = $concealed; text = $text } -Compress
`;

const WIN32_CLIPBOARD_WRITE_SCRIPT = `
Add-Type -AssemblyName System.Windows.Forms
$t = [Console]::In.ReadToEnd()
if ($t.Length -eq 0) { [System.Windows.Forms.Clipboard]::Clear() } else { [System.Windows.Forms.Clipboard]::SetText($t) }
ConvertTo-Json -InputObject @{ written = $true } -Compress
`;

const DARWIN_CLIPBOARD_READ_JXA = `
ObjC.import('AppKit');
const pb = $.NSPasteboard.generalPasteboard;
const types = ObjC.deepUnwrap(pb.types) || [];
const concealed = types.includes('org.nspasteboard.ConcealedType') || types.includes('org.nspasteboard.TransientType');
JSON.stringify(concealed ? { concealed: true, text: '' } : { concealed: false, text: ObjC.unwrap(pb.stringForType($.NSPasteboardTypeString)) || '' });
`;

/** KDE/KeePassXC mark secrets with this MIME type on X11 and Wayland. */
export const LINUX_CONCEALED_TYPES = ['x-kde-passwordManagerHint'];

function readResult(value: unknown): AdapterResult {
  const v = (value ?? {}) as Record<string, unknown>;
  if (v['concealed'] === true) return fail(CONCEALED_REFUSAL);
  const text = typeof v['text'] === 'string' ? v['text'] : '';
  return { ok: true, data: { text, chars: text.length } };
}

async function linuxRead(ctx: AdapterContext): Promise<AdapterResult> {
  const wayland = Boolean(process.env['WAYLAND_DISPLAY']);
  const wlPaste = wayland ? findRunnable('wl-paste', 'linux') : null;
  const xclip = findRunnable('xclip', 'linux');
  if (!wlPaste && !xclip) return fail('Install wl-clipboard (Wayland) or xclip (X11) to read the clipboard.');
  const typesRes = wlPaste
    ? await execFileAsync(wlPaste, ['--list-types'], { timeoutMs: ctx.timeoutMs })
    : await execFileAsync(xclip ?? 'xclip', ['-o', '-selection', 'clipboard', '-t', 'TARGETS'], { timeoutMs: ctx.timeoutMs });
  const types = typesRes.stdout.split(/\r?\n/).map((t) => t.trim());
  if (types.some((t) => LINUX_CONCEALED_TYPES.includes(t))) return fail(CONCEALED_REFUSAL);
  const res = wlPaste
    ? await execFileAsync(wlPaste, ['--no-newline'], { timeoutMs: ctx.timeoutMs })
    : await execFileAsync(xclip ?? 'xclip', ['-o', '-selection', 'clipboard'], { timeoutMs: ctx.timeoutMs });
  // An empty clipboard makes both tools exit non-zero; that is an empty read, not a failure.
  return readResult({ concealed: false, text: res.exitCode === 0 ? res.stdout : '' });
}

export async function clipboardRead(_args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  if (ctx.platform === 'win32') {
    const res = await runPowerShellJson(WIN32_CLIPBOARD_READ_SCRIPT, { timeoutMs: ctx.timeoutMs });
    return res.ok ? readResult(res.value) : fail(res.error);
  }
  if (ctx.platform === 'darwin') {
    const res = await execFileAsync('osascript', ['-l', 'JavaScript', '-e', DARWIN_CLIPBOARD_READ_JXA], { timeoutMs: ctx.timeoutMs });
    if (res.exitCode !== 0) return fail(`osascript failed: ${summarizeStderr(res.stderr)}`);
    const parsed = parseJsonOutput(res.stdout);
    return parsed.ok ? readResult(parsed.value) : fail(parsed.error);
  }
  return linuxRead(ctx);
}

/**
 * Pipe text into a clipboard owner process. wl-copy and xclip fork a daemon that keeps the clipboard,
 * so stdout/stderr are ignored to avoid waiting on the daemon's inherited pipes.
 */
function pipeInto(bin: string, args: readonly string[], input: string, timeoutMs: number): Promise<number | null> {
  return new Promise((resolve) => {
    const child = spawn(bin, [...args], { stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      resolve(null);
    }, timeoutMs);
    timer.unref();
    child.once('error', () => {
      clearTimeout(timer);
      resolve(null);
    });
    child.once('exit', (code) => {
      clearTimeout(timer);
      resolve(code);
    });
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}

export async function clipboardWrite(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const text = optString(args, 'text', MAX_WRITE_CHARS);
  if (!text.ok) return fail(text.error);
  if (text.value === undefined) return fail('"text" is required.');
  const input = text.value;
  const done: AdapterResult = { ok: true, data: { written: true, chars: input.length } };

  if (ctx.platform === 'win32') {
    const res = await runPowerShellJson(WIN32_CLIPBOARD_WRITE_SCRIPT, { timeoutMs: ctx.timeoutMs, input });
    return res.ok ? done : fail(res.error);
  }
  if (ctx.platform === 'darwin') {
    const code = await pipeInto('pbcopy', [], input, ctx.timeoutMs);
    return code === 0 ? done : fail('pbcopy failed.');
  }
  const wlCopy = process.env['WAYLAND_DISPLAY'] ? findRunnable('wl-copy', 'linux') : null;
  const xclip = findRunnable('xclip', 'linux');
  if (!wlCopy && !xclip) return fail('Install wl-clipboard (Wayland) or xclip (X11) to write the clipboard.');
  const code = wlCopy
    ? await pipeInto(wlCopy, [], input, ctx.timeoutMs)
    : await pipeInto(xclip ?? 'xclip', ['-selection', 'clipboard', '-i'], input, ctx.timeoutMs);
  return code === 0 ? done : fail(`${wlCopy ? 'wl-copy' : 'xclip'} failed.`);
}
