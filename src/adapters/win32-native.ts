/**
 * Static PowerShell + C# building blocks for the Win32 adapters.
 * Nothing here is interpolated with runtime values: scripts read their inputs from TTG_* env vars or stdin.
 */

/** P/Invoke surface compiled once per PowerShell process with Add-Type. */
const TTG_NATIVE_CSHARP = `
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class TtgNative {
  public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
  [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X; public int Y; }

  [StructLayout(LayoutKind.Sequential)] public struct MOUSEINPUT { public int dx; public int dy; public uint mouseData; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
  [StructLayout(LayoutKind.Sequential)] public struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
  [StructLayout(LayoutKind.Sequential)] public struct HARDWAREINPUT { public uint uMsg; public ushort wParamL; public ushort wParamH; }
  [StructLayout(LayoutKind.Explicit)] public struct InputUnion {
    [FieldOffset(0)] public MOUSEINPUT mi;
    [FieldOffset(0)] public KEYBDINPUT ki;
    [FieldOffset(0)] public HARDWAREINPUT hi;
  }
  [StructLayout(LayoutKind.Sequential)] public struct INPUT { public uint type; public InputUnion u; }

  public class WindowRow { public long Handle; public int Pid; public string Title; public int X; public int Y; public int Width; public int Height; }

  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool IsZoomed(IntPtr hWnd);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder sb, int max);
  [DllImport("user32.dll")] public static extern int GetWindowTextLengthW(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr hWnd, int x, int y, int w, int h, bool repaint);
  [DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(POINT p);
  [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr hWnd, uint flags);
  [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool attach);
  [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll", SetLastError = true)] public static extern uint SendInput(uint count, INPUT[] inputs, int size);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr ctx);
  [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr hWnd, int attr, out int value, int size);

  public static void EnableDpiAwareness() {
    try { if (SetProcessDpiAwarenessContext(new IntPtr(-4))) return; } catch (Exception) { }
    try { SetProcessDPIAware(); } catch (Exception) { }
  }

  public static string GetTitle(IntPtr hWnd) {
    int len = GetWindowTextLengthW(hWnd);
    if (len <= 0) return "";
    StringBuilder sb = new StringBuilder(len + 1);
    GetWindowTextW(hWnd, sb, sb.Capacity);
    return sb.ToString();
  }

  public static int GetPid(IntPtr hWnd) { uint pid; GetWindowThreadProcessId(hWnd, out pid); return (int)pid; }

  public static bool IsCloaked(IntPtr hWnd) {
    int cloaked = 0;
    try { DwmGetWindowAttribute(hWnd, 14, out cloaked, 4); } catch (Exception) { return false; }
    return cloaked != 0;
  }

  public static WindowRow Describe(IntPtr hWnd) {
    RECT r; GetWindowRect(hWnd, out r);
    WindowRow row = new WindowRow();
    row.Handle = hWnd.ToInt64(); row.Pid = GetPid(hWnd); row.Title = GetTitle(hWnd);
    row.X = r.Left; row.Y = r.Top; row.Width = r.Right - r.Left; row.Height = r.Bottom - r.Top;
    return row;
  }

  public static List<WindowRow> ListWindows() {
    List<WindowRow> rows = new List<WindowRow>();
    EnumWindows(delegate (IntPtr hWnd, IntPtr lParam) {
      if (!IsWindowVisible(hWnd) || IsCloaked(hWnd)) return true;
      if (GetWindowTextLengthW(hWnd) <= 0) return true;
      rows.Add(Describe(hWnd));
      return true;
    }, IntPtr.Zero);
    return rows;
  }

  public static IntPtr RootAt(int x, int y) {
    POINT p; p.X = x; p.Y = y;
    IntPtr h = WindowFromPoint(p);
    return h == IntPtr.Zero ? h : GetAncestor(h, 2);
  }

  public static bool Focus(IntPtr hWnd) {
    if (IsIconic(hWnd)) ShowWindow(hWnd, 9);
    IntPtr fg = GetForegroundWindow();
    uint ignored;
    uint fgThread = fg == IntPtr.Zero ? 0 : GetWindowThreadProcessId(fg, out ignored);
    uint me = GetCurrentThreadId();
    bool attached = fgThread != 0 && fgThread != me && AttachThreadInput(me, fgThread, true);
    try {
      BringWindowToTop(hWnd);
      SetForegroundWindow(hWnd);
    } finally {
      if (attached) AttachThreadInput(me, fgThread, false);
    }
    return GetForegroundWindow() == hWnd;
  }

  public static INPUT Mouse(uint flags, uint data) {
    INPUT i = new INPUT(); i.type = 0; i.u.mi.dwFlags = flags; i.u.mi.mouseData = data; return i;
  }

  public static INPUT Wheel(uint flags, int delta) {
    INPUT i = new INPUT(); i.type = 0; i.u.mi.dwFlags = flags; i.u.mi.mouseData = unchecked((uint)delta); return i;
  }

  public static INPUT Key(ushort vk, ushort scan, uint flags) {
    INPUT i = new INPUT(); i.type = 1; i.u.ki.wVk = vk; i.u.ki.wScan = scan; i.u.ki.dwFlags = flags; return i;
  }

  public static uint Send(List<INPUT> inputs) {
    if (inputs.Count == 0) return 0;
    return SendInput((uint)inputs.Count, inputs.ToArray(), Marshal.SizeOf(typeof(INPUT)));
  }
}
`;

/** Compiles TtgNative and makes the process per-monitor DPI aware so every coordinate is in physical pixels. */
export const PS_LOAD_NATIVE = `
$ttgSource = @'
${TTG_NATIVE_CSHARP}
'@
Add-Type -TypeDefinition $ttgSource
[TtgNative]::EnableDpiAwareness()
`;

/**
 * Defines Test-TtgPrivate, the in-process private-app guard used right before any action.
 * Reads TTG_PRIVATE_APPS (newline separated) and matches the same way as isPrivateMatch in exec.ts:
 * NFKC + lower-case substring over the root window's title and its process name.
 */
export const PS_PRIVATE_GUARD = `
$ttgPrivate = @(([string]$env:TTG_PRIVATE_APPS) -split "\`n" | ForEach-Object { $_.Normalize([Text.NormalizationForm]::FormKC).Trim().ToLowerInvariant() } | Where-Object { $_.Length -gt 0 })
function Get-TtgProcessName([int]$ttgPid) {
  try { return (Get-Process -Id $ttgPid -ErrorAction Stop).ProcessName } catch { return '' }
}
function Test-TtgPrivate([IntPtr]$hwnd) {
  if ($hwnd -eq [IntPtr]::Zero) { return $true }
  $root = [TtgNative]::GetAncestor($hwnd, 2)
  if ($root -eq [IntPtr]::Zero) { $root = $hwnd }
  $title = [TtgNative]::GetTitle($root).Normalize([Text.NormalizationForm]::FormKC).ToLowerInvariant()
  $proc = (Get-TtgProcessName ([TtgNative]::GetPid($root))).Normalize([Text.NormalizationForm]::FormKC).ToLowerInvariant()
  foreach ($p in $ttgPrivate) {
    if ($title.Contains($p) -or $proc.Contains($p)) { return $true }
  }
  return $false
}
`;

export function privateAppsEnv(privateApps: readonly string[]): string {
  return privateApps
    .map((p) => p.replace(/[\r\n]+/g, ' ').trim())
    .filter(Boolean)
    .join('\n');
}
