import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import test, { describe } from 'node:test';
import type { AdapterContext, Platform } from '../src/contracts/index.ts';
import { BuiltinAdapterRegistry, buildClipArgs, buildFfmpegRecordArgs, buildKeyframeArgs, findExecutable, isPrivateMatch, makeArtifactPath } from '../src/adapters/index.ts';
import { buildPsArgs, execFileAsync, runPowerShellJson } from '../src/adapters/exec.ts';
import { PS_LOAD_NATIVE, PS_PRIVATE_GUARD, privateAppsEnv } from '../src/adapters/win32-native.ts';
import { keyframeTimestamps } from '../src/adapters/media.ts';
import { buildDarwinNotifyArgs, buildLinuxNotifyArgs } from '../src/adapters/notify.ts';
import { parseSystemProfilerDisplays, parseXrandr, readPngSize, ScreenRecorderManager } from '../src/adapters/screen.ts';
import { buildXdotoolArgs, resolveKey } from '../src/adapters/desktop.ts';
import { PRIVATE_REFUSAL, parseWmctrl, selectTargetWindow, type WindowInfo } from '../src/adapters/window.ts';

const PLATFORMS: readonly Platform[] = ['win32', 'darwin', 'linux'];
const PRIVATE = ['1Password', 'KeePassXC', 'bitwarden', '   '];

function makeCtx(platform: Platform, root: string, privateApps: readonly string[] = PRIVATE): AdapterContext {
  return { stateDir: root, artifactsDir: join(root, 'artifacts'), privateApps, timeoutMs: 60_000, platform };
}

function withTempDir<T>(fn: (dir: string) => Promise<T> | T): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), 'ttg-adapters-'));
  return Promise.resolve(fn(dir)).finally(() => rmSync(dir, { recursive: true, force: true }));
}

const win = (over: Partial<WindowInfo>): WindowInfo => ({
  handle: '1', pid: 100, processName: 'notepad', title: 'Untitled - Notepad', x: 0, y: 0, width: 800, height: 600, ...over,
});

describe('private-app matching', () => {
  test('matches case-insensitively as a substring and ignores blank entries', () => {
    assert.equal(isPrivateMatch('1Password 8 — Vault', PRIVATE), true);
    assert.equal(isPrivateMatch('keepassxc.exe', PRIVATE), true);
    assert.equal(isPrivateMatch('Untitled - Notepad', PRIVATE), false);
    assert.equal(isPrivateMatch('', PRIVATE), false);
    assert.equal(isPrivateMatch('anything', ['', '  ']), false);
  });

  test('normalizes full-width lookalikes before matching', () => {
    assert.equal(isPrivateMatch('Ｂｉｔｗａｒｄｅｎ', PRIVATE), true);
  });
});

describe('selectTargetWindow', () => {
  const windows = [
    win({ handle: 'a', pid: 1, processName: '1Password', title: 'Vault - Work' }),
    win({ handle: 'b', pid: 2, processName: 'Code', title: 'Vault - notes.md' }),
    win({ handle: 'c', pid: 3, processName: 'chrome', title: 'Bitwarden Web Vault' }),
  ];

  test('picks the first non-private window that matches the title', () => {
    const r = selectTargetWindow(windows, { titleContains: 'vault' }, PRIVATE);
    assert.ok(r.ok);
    assert.equal(r.value.handle, 'b');
  });

  test('refuses a query that names a private app', () => {
    assert.deepEqual(selectTargetWindow(windows, { titleContains: 'my 1password' }, PRIVATE), { ok: false, error: PRIVATE_REFUSAL });
  });

  test('refuses when the resolved window is private even if the query text is not', () => {
    assert.deepEqual(selectTargetWindow(windows, { titleContains: 'Work' }, PRIVATE), { ok: false, error: PRIVATE_REFUSAL });
    assert.deepEqual(selectTargetWindow(windows, { pid: 1 }, PRIVATE), { ok: false, error: PRIVATE_REFUSAL });
    assert.deepEqual(selectTargetWindow(windows, { titleContains: 'Web Vault' }, PRIVATE), { ok: false, error: PRIVATE_REFUSAL });
  });

  test('requires a target and reports a missing window', () => {
    assert.equal(selectTargetWindow(windows, {}, PRIVATE).ok, false);
    const none = selectTargetWindow(windows, { titleContains: 'Photoshop' }, PRIVATE);
    assert.ok(!none.ok);
    assert.match(none.error, /No visible window/);
  });
});

describe('private apps are refused before any OS call on every platform', () => {
  const cases: ReadonlyArray<[string, Record<string, unknown>]> = [
    ['window.focus', { titleContains: 'KeePassXC - db.kdbx' }],
    ['window.move_resize', { titleContains: '1password', x: 0, y: 0, width: 400, height: 400 }],
    ['window.launch_app', { app: '1Password.exe' }],
    ['screen.screenshot', { windowTitle: 'Bitwarden' }],
    ['ocr.capture_and_read', { windowTitle: 'BITWARDEN vault' }],
    ['desktop.snapshot_tree', { titleContains: 'KeePassXC' }],
    ['desktop.click', { x: 10, y: 10, windowTitle: '1Password' }],
    ['desktop.type', { text: 'hunter2', windowTitle: 'keepassxc' }],
    ['desktop.hotkey', { keys: ['Control', 'v'], windowTitle: 'Bitwarden' }],
  ];
  for (const platform of PLATFORMS) {
    for (const [adapterId, args] of cases) {
      test(`${platform} ${adapterId}`, () =>
        withTempDir(async (dir) => {
          const res = await new BuiltinAdapterRegistry().execute(adapterId, args, makeCtx(platform, dir));
          assert.deepEqual(res, { ok: false, error: PRIVATE_REFUSAL });
          assert.equal(existsSync(join(dir, 'artifacts')), false, 'no artifact may be written for a refused call');
        }));
    }
  }

  test('a refused desktop.type never echoes the typed text', () =>
    withTempDir(async (dir) => {
      const res = await new BuiltinAdapterRegistry().execute('desktop.type', { text: 'hunter2', windowTitle: '1password' }, makeCtx('win32', dir));
      assert.ok(!JSON.stringify(res).includes('hunter2'));
    }));
});

describe('argument validation and registry', () => {
  test('unknown adapters and bad arguments fail without throwing', () =>
    withTempDir(async (dir) => {
      const reg = new BuiltinAdapterRegistry();
      const ctx = makeCtx('linux', dir);
      assert.match((await reg.execute('screen.teleport', {}, ctx)).error ?? '', /Unknown built-in adapter/);
      assert.match((await reg.execute('window.move_resize', { titleContains: 'x', x: 0, y: 0, width: 50, height: 400 }, ctx)).error ?? '', /width/);
      assert.match((await reg.execute('window.launch_app', { app: '--help' }, ctx)).error ?? '', /must not start/);
      assert.match((await reg.execute('desktop.hotkey', { keys: ['Hyper'] }, ctx)).error ?? '', /Unsupported key/);
      assert.match((await reg.execute('media.clip', { videoPath: 'relative.mp4', format: 'mp4' }, ctx)).error ?? '', /absolute/);
      assert.match((await reg.execute('ocr.extract', { imagePath: join(dir, 'missing.png') }, ctx)).error ?? '', /does not exist/);
    }));

  test('every catalog adapter is registered', async () => {
    const { BUILTIN_TOOL_DESCRIPTORS } = await import('../src/contracts/index.ts');
    const ids = new BuiltinAdapterRegistry().adapterIds;
    for (const tool of BUILTIN_TOOL_DESCRIPTORS) {
      if (tool.backend.kind === 'builtin') assert.ok(ids.includes(tool.backend.adapterId), tool.backend.adapterId);
    }
  });

  test('recorder starts empty and stopping nothing is an error', async () => {
    const recorder = new ScreenRecorderManager();
    assert.deepEqual(recorder.status(), { recordings: [] });
    assert.equal((await recorder.stop()).ok, false);
    assert.equal(await recorder.stopAllRecordings(), 0);
    assert.deepEqual(await new BuiltinAdapterRegistry().stopAllBackgroundTasks(), { stoppedRecordings: 0 });
  });

  test('window.launch_app rejects UNC paths, URLs, scripts, and non-exe Windows paths', async () => {
    const reg = new BuiltinAdapterRegistry();
    for (const bad of ['\\\\evil\\share\\run.exe', 'https://example.com', 'file:///c:/x', 'evil.bat', 'run.ps1', 'C:\\tmp\\foo.txt', '..\\cmd.exe']) {
      const res = await reg.execute('window.launch_app', { app: bad }, makeCtx('win32', '/tmp'));
      assert.equal(res.ok, false, `expected refusal for ${bad}`);
    }
  });
});

describe('ffmpeg argv builders', () => {
  const out = '/tmp/out.mp4';

  test('record args use each platform capture device and end with the output path', () => {
    const expectations: Record<Platform, readonly string[]> = {
      win32: ['-f', 'gdigrab', '-framerate', '20', '-i', 'desktop'],
      darwin: ['-f', 'avfoundation', '-framerate', '20'],
      linux: ['-f', 'x11grab', '-framerate', '20', '-i', ':0.0'],
    };
    for (const platform of PLATFORMS) {
      const args = buildFfmpegRecordArgs(platform, { fps: 20, outPath: out, maxDurationSeconds: 60 });
      const joined = args.join(' ');
      assert.ok(joined.includes(expectations[platform].join(' ')), `${platform}: ${joined}`);
      for (const flag of ['-c:v libx264', '-preset ultrafast', '-pix_fmt yuv420p', '-movflags +faststart', '-t 60']) {
        assert.ok(joined.includes(flag), `${platform} missing ${flag}`);
      }
      assert.equal(args.at(-1), out);
      assert.ok(!args.includes('-nostdin'), 'recording must keep stdin so "q" can stop it');
    }
    assert.ok(buildFfmpegRecordArgs('darwin', { fps: 20, outPath: out }).join(' ').includes('-i 1:none'));
  });

  test('record args apply a display region', () => {
    const region = { x: 1920, y: 0, width: 1280, height: 720 };
    const win32 = buildFfmpegRecordArgs('win32', { fps: 30, outPath: out, region }).join(' ');
    assert.ok(win32.includes('-offset_x 1920 -offset_y 0 -video_size 1280x720 -i desktop'));
    const linux = buildFfmpegRecordArgs('linux', { fps: 30, outPath: out, region, x11Display: ':1' }).join(' ');
    assert.ok(linux.includes('-video_size 1280x720 -i :1+1920,0'));
  });

  test('keyframe args seek before the input and write one PNG frame', () => {
    const args = buildKeyframeArgs('/v/a b.mp4', 2.5, '/o/k.png');
    assert.deepEqual(args.slice(args.indexOf('-ss')), ['-ss', '2.500', '-i', '/v/a b.mp4', '-frames:v', '1', '-y', '/o/k.png']);
  });

  test('keyframe timestamps sit at the centre of equal slices', () => {
    assert.deepEqual(keyframeTimestamps(8, 4), [1, 3, 5, 7]);
    assert.deepEqual(keyframeTimestamps(0, 4), [0]);
  });

  test('clip args export mp4 or gif with trim options', () => {
    const mp4 = buildClipArgs({ videoPath: '/v.mp4', outPath: '/c.mp4', format: 'mp4', startSeconds: 2, durationSeconds: 8 }).join(' ');
    assert.ok(mp4.includes('-ss 2.000 -i /v.mp4 -t 8.000'));
    assert.ok(mp4.includes('-c:v libx264') && mp4.endsWith('-y /c.mp4'));
    const gif = buildClipArgs({ videoPath: '/v.mp4', outPath: '/c.gif', format: 'gif' }).join(' ');
    assert.ok(gif.includes('-vf fps=10') && gif.includes('-loop 0') && !gif.includes('-ss'));
  });
});

describe('injection-safe argv', () => {
  const hostile = '"; do shell script "rm -rf ~" --';

  test('notification text is passed as standalone argv after "--"', () => {
    const darwin = buildDarwinNotifyArgs(hostile, '$(whoami)');
    assert.deepEqual(darwin.slice(-3), ['--', hostile, '$(whoami)']);
    assert.ok(darwin.slice(0, -3).every((a) => !a.includes(hostile)));
    assert.deepEqual(buildLinuxNotifyArgs('-u critical', 'x'), ['--', '-u critical', 'x']);
  });

  test('typed text never appears in xdotool argv', () => {
    const args = buildXdotoolArgs({ kind: 'type', text: 'hunter2' });
    assert.ok(!args.join(' ').includes('hunter2'));
    assert.deepEqual(args.slice(-2), ['--file', '-']);
  });

  test('PowerShell argv carries a static script with fixed flags', () => {
    const args = buildPsArgs('Write-Output 1');
    assert.deepEqual(args.slice(0, 5), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command']);
    assert.ok(args[5]?.endsWith('Write-Output 1'));
  });
});

describe('key resolution', () => {
  test('resolves aliases, letters, digits and function keys per platform', () => {
    assert.equal(resolveKey('Ctrl')?.vk, 0x11);
    assert.equal(resolveKey('Control'), resolveKey('ctrl'));
    assert.deepEqual(resolveKey('cmd')?.mac, { modifier: 'command down' });
    assert.equal(resolveKey('s')?.vk, 0x53);
    assert.equal(resolveKey('7')?.x11, '7');
    assert.equal(resolveKey('F5')?.vk, 0x74);
    assert.equal(resolveKey('ArrowUp')?.extended, true);
    assert.equal(resolveKey('Hyper'), null);
  });

  test('xdotool hotkeys join keysyms with "+"', () => {
    const keys = ['Control', 'Shift', 't'].map((k) => resolveKey(k)).filter((k) => k !== null);
    assert.deepEqual(buildXdotoolArgs({ kind: 'hotkey', keys, names: [] }), ['key', '--clearmodifiers', '--', 'ctrl+shift+t']);
  });
});

describe('platform output parsers', () => {
  test('parseXrandr reads connected outputs with geometry', () => {
    const out = [
      'Screen 0: minimum 320 x 200, current 4480 x 1440, maximum 16384 x 16384',
      'DP-1 connected primary 2560x1440+0+0 (normal left inverted right x axis y axis) 597mm x 336mm',
      '   2560x1440     59.95*+',
      'HDMI-1 connected 1920x1080+2560+180 (normal) 527mm x 296mm',
      'HDMI-2 disconnected (normal left inverted right x axis y axis)',
      'DP-2 connected (normal left inverted right x axis y axis)',
    ].join('\n');
    assert.deepEqual(parseXrandr(out), [
      { index: 0, deviceName: 'DP-1', primary: true, x: 0, y: 0, width: 2560, height: 1440 },
      { index: 1, deviceName: 'HDMI-1', primary: false, x: 2560, y: 180, width: 1920, height: 1080 },
    ]);
  });

  test('parseSystemProfilerDisplays reads every GPU display', () => {
    const json = {
      SPDisplaysDataType: [
        {
          spdisplays_ndrvs: [
            { _name: 'Color LCD', _spdisplays_pixels: '3456 x 2234', spdisplays_main: 'spdisplays_yes' },
            { _name: 'LG HDR 4K', _spdisplays_resolution: '3840 x 2160 @ 60.00Hz' },
          ],
        },
      ],
    };
    assert.deepEqual(parseSystemProfilerDisplays(json), [
      { index: 0, deviceName: 'Color LCD', primary: true, x: null, y: null, width: 3456, height: 2234 },
      { index: 1, deviceName: 'LG HDR 4K', primary: false, x: null, y: null, width: 3840, height: 2160 },
    ]);
    assert.deepEqual(parseSystemProfilerDisplays({}), []);
  });

  test('parseWmctrl reads id, pid, geometry and titles with spaces', () => {
    const out = '0x03a00003  0 4242   10 20  800 600 host Terminal - ~/src\n0x04000001 -1 77 0 0 1920 32 host \nnot a row';
    const rows = parseWmctrl(out, (pid) => (pid === 4242 ? 'gnome-terminal' : ''));
    assert.equal(rows.length, 2);
    assert.deepEqual(rows[0], { handle: '0x03a00003', pid: 4242, processName: 'gnome-terminal', title: 'Terminal - ~/src', x: 10, y: 20, width: 800, height: 600 });
    assert.equal(rows[1]?.title, '');
  });

  test('readPngSize reads IHDR dimensions and rejects non-PNG bytes', () => {
    const header = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0x0f, 0, 0, 0, 0x08, 0x70]);
    assert.deepEqual(readPngSize(header), { width: 3840, height: 2160 });
    assert.equal(readPngSize(new Uint8Array(24)), null);
  });
});

describe('filesystem helpers', () => {
  test('makeArtifactPath creates the directory and sanitizes the prefix and extension', () =>
    withTempDir((dir) => {
      const artifacts = join(dir, 'nested', 'artifacts');
      const a = makeArtifactPath(artifacts, '../../etc/pass wd;$(x)', 'p.n/g');
      const b = makeArtifactPath(artifacts, '../../etc/pass wd;$(x)', 'p.n/g');
      assert.equal(dirname(a), artifacts);
      assert.ok(existsSync(artifacts));
      assert.match(basename(a), /^etc-pass-wd-x-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-[0-9a-f]{8}\.png$/);
      assert.notEqual(a, b);
      assert.match(basename(makeArtifactPath(artifacts, '!!!', '')), /^artifact-.*\.bin$/);
    }));

  test('findExecutable searches PATH and prefers .exe over .cmd on Windows', () =>
    withTempDir((dir) => {
      const host: Platform = process.platform === 'win32' ? 'win32' : process.platform === 'darwin' ? 'darwin' : 'linux';
      const bin = join(dir, 'bin');
      mkdirSync(bin);
      if (host === 'win32') {
        writeFileSync(join(bin, 'ttgtool.cmd'), '');
        writeFileSync(join(bin, 'ttgtool.exe'), '');
      } else {
        writeFileSync(join(bin, 'ttgtool'), '');
      }
      const env = { PATH: [join(dir, 'empty'), bin].join(host === 'win32' ? ';' : ':'), PATHEXT: '.COM;.EXE;.BAT;.CMD' };
      const expected = join(bin, host === 'win32' ? 'ttgtool.exe' : 'ttgtool');
      assert.equal(findExecutable('ttgtool', host, env)?.toLowerCase(), expected.toLowerCase());
      assert.equal(findExecutable('ttg-missing', host, env), null);
      assert.equal(findExecutable('relative/ttgtool', host, env), null);
    }));
});

// ---------------------------------------------------------------------------
// Live, read-only checks on this Windows machine.
// ---------------------------------------------------------------------------

describe('live Windows adapters', { skip: process.platform !== 'win32' }, () => {
  const registry = new BuiltinAdapterRegistry();

  test('screen.displays reports at least one monitor with positive size', () =>
    withTempDir(async (dir) => {
      const res = await registry.execute('screen.displays', {}, makeCtx('win32', dir));
      assert.ok(res.ok, res.error);
      const displays = (res.data as { displays: Array<{ width: number; height: number; primary: boolean }> }).displays;
      assert.ok(displays.length >= 1);
      for (const d of displays) assert.ok(d.width > 0 && d.height > 0);
      assert.equal(displays.filter((d) => d.primary).length, 1);
    }));

  test('window.list hides every window that matches a private app', () =>
    withTempDir(async (dir) => {
      const first = await registry.execute('window.list', {}, makeCtx('win32', dir, ['1password']));
      assert.ok(first.ok, first.error);
      const windows = (first.data as { windows: WindowInfo[] }).windows;
      assert.ok(Array.isArray(windows));
      for (const w of windows) assert.equal(isPrivateMatch(`${w.processName} ${w.title}`, ['1password']), false);
      const victim = windows.find((w) => w.processName.length > 0);
      if (!victim) return; // A session with no titled windows has nothing to hide.
      const second = await registry.execute('window.list', {}, makeCtx('win32', dir, [victim.processName]));
      assert.ok(second.ok, second.error);
      const remaining = (second.data as { windows: WindowInfo[] }).windows;
      assert.equal(remaining.some((w) => isPrivateMatch(w.processName, [victim.processName]) || isPrivateMatch(w.title, [victim.processName])), false);
    }));

  test('the in-process PowerShell guard flags a real private window and only that', () =>
    withTempDir(async (dir) => {
      const listed = await registry.execute('window.list', {}, makeCtx('win32', dir, []));
      assert.ok(listed.ok, listed.error);
      const target = (listed.data as { windows: WindowInfo[] }).windows.find((w) => w.processName.length > 0);
      if (!target) return;
      const probe = `${PS_LOAD_NATIVE}${PS_PRIVATE_GUARD}
ConvertTo-Json -InputObject @{ private = [bool](Test-TtgPrivate ([IntPtr][int64]$env:TTG_HWND)); entries = $ttgPrivate.Count } -Compress`;
      const run = (apps: readonly string[]) =>
        runPowerShellJson(probe, { timeoutMs: 60_000, env: { TTG_HWND: target.handle, TTG_PRIVATE_APPS: privateAppsEnv(apps) } });
      assert.deepEqual(await run(['zz-no-match', target.processName.toUpperCase()]), { ok: true, value: { private: true, entries: 2 } });
      assert.deepEqual(await run(['zz-no-match']), { ok: true, value: { private: false, entries: 1 } });
    }));

  test('desktop.capabilities returns structured health entries', () =>
    withTempDir(async (dir) => {
      const res = await registry.execute('desktop.capabilities', {}, makeCtx('win32', dir));
      assert.ok(res.ok, res.error);
      const caps = (res.data as { capabilities: Array<Record<string, unknown>> }).capabilities;
      for (const c of caps) {
        assert.equal(typeof c['id'], 'string');
        assert.equal(typeof c['name'], 'string');
        assert.equal(typeof c['available'], 'boolean');
        assert.equal(typeof c['detail'], 'string');
      }
      const ids = caps.map((c) => c['id']);
      for (const id of ['windows-uia', 'windows-ocr', 'ffmpeg', 'cua-driver']) assert.ok(ids.includes(id), id);
      assert.deepEqual((await registry.detectCapabilities('win32')).map((c) => c.id), ids);
    }));

  test('screen.record_status starts with no recordings', () =>
    withTempDir(async (dir) => {
      assert.deepEqual(await registry.execute('screen.record_status', {}, makeCtx('win32', dir)), { ok: true, data: { recordings: [] } });
    }));

  test('ocr.extract reads text from a synthetic PNG with built-in Windows OCR', () =>
    withTempDir(async (dir) => {
      const png = join(dir, 'ocr input.png');
      const draw = [
        'Add-Type -AssemblyName System.Drawing',
        '$bmp = New-Object System.Drawing.Bitmap 1000, 220',
        '$g = [System.Drawing.Graphics]::FromImage($bmp)',
        '$g.Clear([System.Drawing.Color]::White)',
        '$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit',
        "$font = New-Object System.Drawing.Font 'Arial', 54, ([System.Drawing.FontStyle]::Bold)",
        "$g.DrawString('HELLO GATEWAY 2026', $font, [System.Drawing.Brushes]::Black, 24, 60)",
        '$g.Dispose()',
        '$bmp.Save($env:TTG_OUT_PATH, [System.Drawing.Imaging.ImageFormat]::Png)',
        '$bmp.Dispose()',
      ].join('\n');
      const made = await execFileAsync('powershell.exe', buildPsArgs(draw), { env: { TTG_OUT_PATH: png }, timeoutMs: 60_000 });
      assert.equal(made.exitCode, 0, made.stderr);
      // Forward slashes, as in the catalog example, must work too.
      const res = await registry.execute('ocr.extract', { imagePath: png.replaceAll('\\', '/') }, makeCtx('win32', dir));
      assert.ok(res.ok, res.error);
      const text = String((res.data as { text: string }).text).toUpperCase();
      assert.match(text, /HELLO/);
      assert.match(text, /GATEWAY/);
    }));

  test('screen.screenshot writes a real PNG artifact that is cleaned up', async (t) => {
    let artifactPath = '';
    await withTempDir(async (dir) => {
      const res = await registry.execute('screen.screenshot', {}, makeCtx('win32', dir));
      if (!res.ok && res.error?.includes('Windows desktop is locked')) {
        t.skip('Windows desktop is locked or display is asleep during unattended test run');
        return;
      }
      assert.ok(res.ok, res.error);
      const data = res.data as { path: string; width: number; height: number; displayIndex: number };
      artifactPath = data.path;
      assert.equal(dirname(data.path), join(dir, 'artifacts'));
      assert.ok(data.width > 0 && data.height > 0);
      assert.equal(data.displayIndex >= 0, true);
      const bytes = readFileSync(data.path);
      assert.deepEqual(readPngSize(bytes.subarray(0, 24)), { width: data.width, height: data.height });
      assert.deepEqual(res.artifacts, [{ path: data.path, mimeType: 'image/png', sizeBytes: statSync(data.path).size }]);
      assert.ok(bytes.length > 1000);
    });
    if (artifactPath !== '') {
      assert.ok(!existsSync(artifactPath));
    }
  });
});
