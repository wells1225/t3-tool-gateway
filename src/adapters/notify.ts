/**
 * notify pack: native desktop notifications. Title and message travel as env vars or argv, never as script text.
 */
import type { AdapterContext, AdapterResult } from '../contracts/index.ts';
import { reqString } from './args.ts';
import { execFileAsync, fail, findRunnable, runPowerShellJson, summarizeStderr } from './exec.ts';

type Args = Readonly<Record<string, unknown>>;

/** WinRT toast posted under PowerShell's AppUserModelID, with a NotifyIcon balloon fallback. */
const WIN32_NOTIFY_SCRIPT = `
$title = [Security.SecurityElement]::Escape([string]$env:TTG_TITLE)
$message = [Security.SecurityElement]::Escape([string]$env:TTG_MESSAGE)
try {
  $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
  $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
  $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
  $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text>' + $title + '</text><text>' + $message + '</text></binding></visual></toast>')
  $appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe'
  [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show((New-Object Windows.UI.Notifications.ToastNotification $xml))
  $method = 'toast'
} catch {
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing
  $icon = New-Object System.Windows.Forms.NotifyIcon
  $icon.Icon = [System.Drawing.SystemIcons]::Information
  $icon.Visible = $true
  $icon.ShowBalloonTip(5000, [string]$env:TTG_TITLE, [string]$env:TTG_MESSAGE, [System.Windows.Forms.ToolTipIcon]::Info)
  Start-Sleep -Seconds 6
  $icon.Dispose()
  $method = 'balloon'
}
ConvertTo-Json -InputObject @{ sent = $true; method = $method } -Compress
`;

/** osascript argv; the title and message are run() arguments, so no AppleScript is built from them. */
export function buildDarwinNotifyArgs(title: string, message: string): readonly string[] {
  return [
    '-e', 'on run argv',
    '-e', 'display notification (item 2 of argv) with title (item 1 of argv)',
    '-e', 'end run',
    '--', title, message,
  ];
}

export function buildLinuxNotifyArgs(title: string, message: string): readonly string[] {
  return ['--', title, message];
}

export async function notifySend(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const title = reqString(args, 'title', 256);
  if (!title.ok) return fail(title.error);
  const message = reqString(args, 'message', 2000);
  if (!message.ok) return fail(message.error);

  if (ctx.platform === 'win32') {
    const res = await runPowerShellJson(WIN32_NOTIFY_SCRIPT, {
      timeoutMs: Math.max(ctx.timeoutMs, 15_000),
      env: { TTG_TITLE: title.value, TTG_MESSAGE: message.value },
    });
    return res.ok ? { ok: true, data: res.value } : fail(res.error);
  }
  if (ctx.platform === 'darwin') {
    const res = await execFileAsync('osascript', buildDarwinNotifyArgs(title.value, message.value), { timeoutMs: ctx.timeoutMs });
    return res.exitCode === 0 ? { ok: true, data: { sent: true, method: 'osascript' } } : fail(`osascript failed: ${summarizeStderr(res.stderr)}`);
  }
  const bin = findRunnable('notify-send', 'linux');
  if (!bin) return fail('notify-send is not installed (sudo apt install libnotify-bin).');
  const res = await execFileAsync(bin, buildLinuxNotifyArgs(title.value, message.value), { timeoutMs: ctx.timeoutMs });
  return res.exitCode === 0 ? { ok: true, data: { sent: true, method: 'notify-send' } } : fail(`notify-send failed: ${summarizeStderr(res.stderr)}`);
}
