import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after, describe } from 'node:test';
import type { Platform } from '../src/contracts/index.ts';
import {
  buildServiceInstallPlan,
  buildServiceUninstallPlan,
  getGatewayServiceStatus,
  installGatewayService,
  LAUNCHD_PATH,
  resolveDefaultCliPath,
  uninstallGatewayService,
  type CommandRunner,
  type ServiceConfig,
  type ServiceOpOptions,
} from '../src/service/index.ts';

const PLATFORMS: readonly Platform[] = ['darwin', 'linux', 'win32'];
const IS_WINDOWS = process.platform === 'win32';
const roots: string[] = [];

after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true });
});

function tempRoot(): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'ttg-service-')));
  roots.push(root);
  return root;
}

function configFor(platform: Platform, root: string, over: Partial<ServiceConfig> = {}): ServiceConfig {
  return {
    platform,
    stateDir: join(root, "state dir 'q'"),
    homeDir: join(root, 'home'),
    nodeBin: join(root, 'bin', 'node'),
    cliPath: join(root, 'src', 'cli.ts'),
    port: 47920,
    uid: 501,
    windowsUser: 'DESKTOP-1\\tester',
    ...over,
  };
}

function opsFor(platform: Platform, root: string, runner: CommandRunner, over: Partial<ServiceOpOptions> = {}): ServiceOpOptions {
  const { stateDir, homeDir, nodeBin, cliPath, port } = configFor(platform, root);
  return { platform, stateDir, homeDir, nodeBin, cliPath, port, uid: 501, windowsUser: 'DESKTOP-1\\tester', runner, ...over };
}

interface RecordingRunner {
  readonly runner: CommandRunner;
  readonly calls: string[][];
}

function recordingRunner(exitCodeFor: (command: string, args: readonly string[]) => number = () => 0): RecordingRunner {
  const calls: string[][] = [];
  return {
    calls,
    runner: (command, args) => {
      calls.push([command, ...args]);
      const exitCode = exitCodeFor(command, args);
      return { exitCode, stdout: '', stderr: exitCode === 0 ? '' : 'simulated failure' };
    },
  };
}

function flat(steps: ReadonlyArray<{ readonly command: string; readonly args: readonly string[] }>): string[][] {
  return steps.map((step) => [step.command, ...step.args]);
}

function listFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name));
}

describe('pure install plans', () => {
  test('macOS plist escapes every string and runs the loopback app at login with KeepAlive', () => {
    const root = tempRoot();
    const config = configFor('darwin', root, { cliPath: join(root, `a&b <c> "d" 'e'`, 'cli.ts') });
    const plan = buildServiceInstallPlan(config);
    const plistPath = join(config.homeDir, 'Library', 'LaunchAgents', 'com.t3code.tool-gateway.plist');
    assert.equal(plan.serviceName, 'com.t3code.tool-gateway');
    assert.equal(plan.files.length, 1);
    const plist = plan.files[0]!;
    assert.equal(plist.path, plistPath);
    assert.equal(plist.mode, 0o644);
    const xml = plist.content;
    assert.match(xml, /a&amp;b &lt;c&gt; &quot;d&quot; &apos;e&apos;/);
    assert.doesNotMatch(xml, /&(?!amp;|lt;|gt;|quot;|apos;)/, 'every & starts an entity');
    assert.match(xml, /<key>RunAtLoad<\/key>\s*<true\/>/);
    assert.match(xml, /<key>KeepAlive<\/key>\s*<dict>\s*<key>SuccessfulExit<\/key>\s*<false\/>\s*<\/dict>/);
    assert.match(xml, /<key>EnvironmentVariables<\/key>\s*<dict>\s*<key>PATH<\/key>/);
    assert.ok(xml.includes(LAUNCHD_PATH), 'PATH includes Homebrew and system dirs');
    const args = [...xml.matchAll(/<string>([^<]*)<\/string>/g)].map((match) => match[1]);
    const daemonArgs = ['app', '--port', '47920', '--state-dir'];
    assert.deepEqual(args.slice(args.indexOf('app'), args.indexOf('app') + 4), daemonArgs);
    assert.match(xml, new RegExp(`<string>${join(config.stateDir, 'logs', 'daemon.stdout.log').replace(/[\\.]/g, '\\$&').replace(/'/g, '&apos;')}</string>`));
    assert.ok(xml.includes('<key>StandardErrorPath</key>'));
    assert.deepEqual(plan.directories, [join(config.stateDir, 'logs')]);
    assert.deepEqual(flat(plan.commands), [
      ['launchctl', 'bootout', 'gui/501/com.t3code.tool-gateway'],
      ['launchctl', 'bootstrap', 'gui/501', plistPath],
      ['launchctl', 'kickstart', '-k', 'gui/501/com.t3code.tool-gateway'],
    ]);
    assert.deepEqual(plan.commands.map((step) => step.ignoreFailure === true), [true, false, true]);
    if (process.platform === 'darwin') {
      const file = join(root, 'lint.plist');
      writeFileSync(file, xml);
      execFileSync('plutil', ['-lint', file]);
    }
  });

  test('Linux unit quotes ExecStart for systemd and restarts on failure', () => {
    const root = tempRoot();
    const cliPath = join(root, 'we"ird\\dir 100% $HOME', 'cli.ts');
    const config = configFor('linux', root, { cliPath });
    const plan = buildServiceInstallPlan(config);
    const unit = plan.files[0]!;
    assert.equal(unit.path, join(config.homeDir, '.config', 'systemd', 'user', 't3-tool-gateway.service'));
    const quote = (text: string): string =>
      `"${text.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%').replace(/\$/g, '$$$$')}"`;
    const execStart = unit.content.split('\n').find((line) => line.startsWith('ExecStart='));
    assert.equal(execStart, `ExecStart=${quote(config.nodeBin)} ${quote(cliPath)} app --port 47920 --state-dir ${quote(config.stateDir)}`);
    assert.ok(execStart!.includes('100%% $$HOME'), 'specifiers and variables are doubled');
    assert.match(unit.content, /^Restart=on-failure$/m);
    assert.match(unit.content, /^RestartSec=3$/m);
    assert.match(unit.content, /^WantedBy=default\.target$/m);
    assert.deepEqual(flat(plan.commands), [
      ['systemctl', '--user', 'daemon-reload'],
      ['systemctl', '--user', 'enable', 't3-tool-gateway.service'],
      ['systemctl', '--user', 'restart', 't3-tool-gateway.service'],
    ]);
  });

  test('Windows plan writes a hidden launcher chain and a per-user logon task', () => {
    const root = tempRoot();
    const config = configFor('win32', root, { windowsUser: 'CORP\\o<brien>&co' });
    const plan = buildServiceInstallPlan(config);
    const serviceDir = join(config.stateDir, 'service');
    const byName = new Map(plan.files.map((file) => [file.path, file]));
    assert.deepEqual([...byName.keys()].sort(), [
      join(serviceDir, 'launch-hidden.vbs'),
      join(serviceDir, 'run-daemon.ps1'),
      join(serviceDir, 'task.xml'),
    ].sort());
    const xmlFile = byName.get(join(serviceDir, 'task.xml'))!;
    assert.equal(xmlFile.encoding, 'utf16le');
    const xml = xmlFile.content;
    assert.match(xml, /<LogonTrigger>\s*<Enabled>true<\/Enabled>\s*<UserId>CORP\\o&lt;brien&gt;&amp;co<\/UserId>/);
    assert.match(xml, /<RunLevel>LeastPrivilege<\/RunLevel>/);
    assert.match(xml, /<ExecutionTimeLimit>PT0S<\/ExecutionTimeLimit>/);
    assert.match(xml, /<MultipleInstancesPolicy>IgnoreNew<\/MultipleInstancesPolicy>/);
    assert.match(xml, /<DisallowStartIfOnBatteries>false<\/DisallowStartIfOnBatteries>/);
    assert.ok(xml.includes(`<Arguments>"${join(serviceDir, 'launch-hidden.vbs').replace(/'/g, '&apos;')}"</Arguments>`));
    const vbs = byName.get(join(serviceDir, 'launch-hidden.vbs'))!.content;
    assert.match(vbs, /powershell\.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File """ & script & """", 0, True\)/);
    assert.match(vbs, /^[\x20-\x7e\n]*$/, 'wscript reads the launcher as ASCII');
    const ps1 = byName.get(join(serviceDir, 'run-daemon.ps1'))!.content;
    assert.ok(ps1.startsWith('\uFEFF'), 'UTF-8 BOM for Windows PowerShell 5.1');
    assert.ok(ps1.includes(`$stateDir = '${config.stateDir.replace(/'/g, "''")}'`));
    assert.ok(ps1.includes('& $nodeBin $cliPath app --port $port --state-dir $stateDir'));
    assert.deepEqual(plan.directories, [serviceDir, join(config.stateDir, 'logs')]);
    assert.deepEqual(flat(plan.commands), [
      ['schtasks.exe', '/End', '/TN', 'T3ToolGateway'],
      ['schtasks.exe', '/Create', '/TN', 'T3ToolGateway', '/XML', join(serviceDir, 'task.xml'), '/F'],
      ['schtasks.exe', '/Run', '/TN', 'T3ToolGateway'],
    ]);
    assert.deepEqual(plan.commands.map((step) => step.ignoreFailure === true), [true, false, true]);
  });

  test('run-daemon.ps1 parses cleanly and its literals round-trip hostile paths', { skip: !IS_WINDOWS && 'needs Windows PowerShell' }, () => {
    const root = tempRoot();
    const hostile = join(root, "it's $env:USERNAME `n \u2019curly\u2018 & (x) ; $(whoami)", 'cli.ts');
    const config = configFor('win32', root, { cliPath: hostile, nodeBin: join(root, "no'de", 'node.exe') });
    const ps1 = buildServiceInstallPlan(config).files.find((file) => file.path.endsWith('run-daemon.ps1'))!;
    const file = join(root, 'check.ps1');
    writeFileSync(file, ps1.content, 'utf8');
    const script = [
      '$t = $null; $e = $null',
      '$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:TTG_PS1, [ref]$t, [ref]$e)',
      '$vals = @{}',
      'foreach ($a in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) { $vals[$a.Left.VariablePath.UserPath] = $a.Right.Expression.Value }',
      '[Console]::OutputEncoding = [Text.Encoding]::UTF8',
      '@{ errors = $e.Count; vals = $vals } | ConvertTo-Json -Compress',
    ].join('\n');
    const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
      encoding: 'utf8',
      env: { ...process.env, TTG_PS1: file },
      windowsHide: true,
    });
    const parsed = JSON.parse(out) as { errors: number; vals: Record<string, string> };
    assert.equal(parsed.errors, 0);
    assert.equal(parsed.vals['cliPath'], hostile);
    assert.equal(parsed.vals['nodeBin'], config.nodeBin);
    assert.equal(parsed.vals['stateDir'], config.stateDir);
    assert.equal(parsed.vals['port'], '47920');
  });

  test('no plan for any platform ever leaves loopback', () => {
    const root = tempRoot();
    for (const platform of PLATFORMS) {
      const plan = buildServiceInstallPlan(configFor(platform, root));
      const text = [...plan.files.map((file) => file.content), ...plan.commands.flatMap((step) => step.args)].join('\n');
      assert.doesNotMatch(text, /--lan|--host|0\.0\.0\.0/, platform);
    }
  });

  test('uninstall plans stop the service, then remove only gateway-owned files', () => {
    const root = tempRoot();
    const darwin = buildServiceUninstallPlan(configFor('darwin', root));
    assert.deepEqual(flat(darwin.commands), [['launchctl', 'bootout', 'gui/501/com.t3code.tool-gateway']]);
    assert.deepEqual(darwin.removePaths, [join(root, 'home', 'Library', 'LaunchAgents', 'com.t3code.tool-gateway.plist')]);

    const linux = buildServiceUninstallPlan(configFor('linux', root));
    assert.deepEqual(flat(linux.commands), [['systemctl', '--user', 'disable', '--now', 't3-tool-gateway.service']]);
    assert.deepEqual(flat(linux.afterRemove), [['systemctl', '--user', 'daemon-reload']]);

    const win = buildServiceUninstallPlan(configFor('win32', root));
    assert.deepEqual(flat(win.commands), [
      ['schtasks.exe', '/End', '/TN', 'T3ToolGateway'],
      ['schtasks.exe', '/Delete', '/TN', 'T3ToolGateway', '/F'],
    ]);
    const serviceDir = join(configFor('win32', root).stateDir, 'service');
    assert.deepEqual([...win.removePaths].sort(), ['launch-hidden.vbs', 'run-daemon.ps1', 'task.xml'].map((name) => join(serviceDir, name)).sort());
    for (const plan of [darwin, linux, win]) assert.ok(plan.commands.every((step) => step.ignoreFailure === true));
  });

  test('resolveDefaultCliPath points at the real CLI entry', () => {
    const cli = resolveDefaultCliPath();
    assert.ok(cli.endsWith(join('src', 'cli.ts')));
    assert.ok(statSync(cli).isFile());
  });
});

describe('config validation', () => {
  test('control characters in any path are rejected on every platform', () => {
    const root = tempRoot();
    for (const platform of PLATFORMS) {
      for (const field of ['stateDir', 'homeDir', 'nodeBin', 'cliPath'] as const) {
        for (const bad of ['\n', '\r', '\0']) {
          const config = configFor(platform, root, { [field]: join(root, `x${bad}y`) });
          assert.throws(() => buildServiceInstallPlan(config), /control characters/, `${platform} ${field} ${JSON.stringify(bad)}`);
          assert.throws(() => buildServiceUninstallPlan(config), /control characters/);
        }
      }
    }
  });

  test('relative paths, bad ports, a missing macOS uid, and % in a Windows state dir are rejected', () => {
    const root = tempRoot();
    assert.throws(() => buildServiceInstallPlan(configFor('linux', root, { cliPath: 'src/cli.ts' })), /absolute/);
    for (const port of [0, 65_536, 1.5, Number.NaN]) {
      assert.throws(() => buildServiceInstallPlan(configFor('linux', root, { port })), /port/);
    }
    const { uid: _uid, ...noUid } = configFor('darwin', root);
    assert.throws(() => buildServiceInstallPlan(noUid), /uid/);
    assert.throws(() => buildServiceInstallPlan(configFor('win32', root, { stateDir: join(root, '%TEMP%') })), /%/);
    assert.throws(() => buildServiceInstallPlan(configFor('win32', root, { windowsUser: 'a\nb' })), /control characters/);
  });

  test('stateful operations reject hostile options before touching disk or running anything', async () => {
    const root = tempRoot();
    const { runner, calls } = recordingRunner();
    await assert.rejects(installGatewayService(opsFor('linux', root, runner, { cliPath: join(root, 'a\nb') })), /control characters/);
    assert.equal(calls.length, 0);
    assert.deepEqual(listFiles(root), []);
  });
});

describe('dry run', () => {
  for (const platform of PLATFORMS) {
    test(`${platform}: writes nothing and runs nothing`, async () => {
      const root = tempRoot();
      const { runner, calls } = recordingRunner();
      const ops = opsFor(platform, root, runner, { dryRun: true });
      const installed = await installGatewayService(ops);
      assert.equal(installed.ok, true);
      assert.equal(installed.dryRun, true);
      assert.equal(installed.installed, false);
      assert.deepEqual(installed.filesWritten, []);
      assert.ok(installed.commands.length > 0, 'the plan is still reported');
      const removed = await uninstallGatewayService(ops);
      assert.deepEqual(removed.filesRemoved, []);
      const status = await getGatewayServiceStatus(ops);
      assert.equal(status.installed, false);
      assert.equal(status.daemonRunning, false);
      assert.equal(calls.length, 0);
      assert.deepEqual(listFiles(root), []);
    });
  }
});

describe('install and uninstall converge', () => {
  for (const platform of PLATFORMS) {
    test(`${platform}: install, reinstall, status, uninstall, uninstall again`, async () => {
      const root = tempRoot();
      const { runner, calls } = recordingRunner();
      const ops = opsFor(platform, root, runner);
      const plan = buildServiceInstallPlan(configFor(platform, root));

      const first = await installGatewayService(ops);
      assert.equal(first.ok, true);
      assert.equal(first.installed, true);
      assert.deepEqual([...first.filesWritten!].sort(), plan.files.map((file) => file.path).sort());
      assert.deepEqual(calls, flat(plan.commands));
      for (const file of plan.files) {
        const bytes = readFileSync(file.path);
        if (file.encoding === 'utf16le') {
          assert.deepEqual([...bytes.subarray(0, 2)], [0xff, 0xfe]);
          assert.equal(bytes.subarray(2).toString('utf16le'), file.content);
        } else {
          assert.equal(bytes.toString('utf8'), file.content);
        }
        if (!IS_WINDOWS) assert.equal(statSync(file.path).mode & 0o777, file.mode);
      }
      const snapshot = new Map(plan.files.map((file) => [file.path, statSync(file.path).mtimeMs]));

      calls.length = 0;
      const second = await installGatewayService(ops);
      assert.equal(second.ok, true);
      assert.equal(second.installed, true);
      assert.deepEqual(second.filesWritten, [], 'unchanged files are not rewritten');
      assert.deepEqual(calls, flat(plan.commands), 'activation is re-applied');
      for (const [file, mtime] of snapshot) assert.equal(statSync(file).mtimeMs, mtime);

      calls.length = 0;
      const status = await getGatewayServiceStatus(ops);
      assert.equal(status.installed, true);
      assert.equal(status.daemonRunning, false);
      assert.equal(status.daemonPort, undefined);
      const expectedQuery =
        platform === 'win32'
          ? [['schtasks.exe', '/Query', '/TN', 'T3ToolGateway']]
          : platform === 'darwin'
            ? [['launchctl', 'print', 'gui/501/com.t3code.tool-gateway']]
            : [['systemctl', '--user', 'is-enabled', 't3-tool-gateway.service']];
      assert.deepEqual(calls, expectedQuery);

      calls.length = 0;
      const removed = await uninstallGatewayService(ops);
      const uninstall = buildServiceUninstallPlan(configFor(platform, root));
      assert.equal(removed.ok, true);
      assert.equal(removed.installed, false);
      assert.deepEqual([...removed.filesRemoved!].sort(), [...uninstall.removePaths].sort());
      assert.deepEqual(calls, flat([...uninstall.commands, ...uninstall.afterRemove]));
      for (const file of uninstall.removePaths) assert.equal(existsSync(file), false);

      const again = await uninstallGatewayService(ops);
      assert.equal(again.ok, true);
      assert.deepEqual(again.filesRemoved, []);
      const after = await getGatewayServiceStatus({ ...ops, runner: recordingRunner(() => 1).runner });
      assert.equal(after.installed, false);
    });
  }

  test('a failing required command fails the install and stops the sequence; ignorable ones are noted', async () => {
    const root = tempRoot();
    const { runner, calls } = recordingRunner((_command, args) => (args.includes('daemon-reload') ? 1 : 0));
    const result = await installGatewayService(opsFor('linux', root, runner));
    assert.equal(result.ok, false);
    assert.equal(result.installed, true, 'the unit file is on disk; a rerun converges');
    assert.deepEqual(calls, [['systemctl', '--user', 'daemon-reload']]);
    assert.ok(result.notes.some((note) => note.startsWith('Failed: `systemctl --user daemon-reload` exited 1: simulated failure')));

    const darwin = recordingRunner((_command, args) => (args[0] === 'bootout' ? 3 : 0));
    const ok = await installGatewayService(opsFor('darwin', root, darwin.runner));
    assert.equal(ok.ok, true);
    assert.equal(darwin.calls.length, 3);
    assert.ok(ok.notes.some((note) => note.startsWith('Ignored: `launchctl bootout')));
  });

  test('status reports a mismatch when service files and registration disagree on every platform', async () => {
    for (const platform of PLATFORMS) {
      const root = tempRoot();
      const registeredOnly = await getGatewayServiceStatus(opsFor(platform, root, recordingRunner(() => 0).runner));
      assert.equal(registeredOnly.installed, false, `${platform}: registered without files`);
      assert.ok(registeredOnly.notes.length > 0, `${platform}: mismatch is noted`);

      await installGatewayService(opsFor(platform, root, recordingRunner().runner));
      const filesOnly = await getGatewayServiceStatus(opsFor(platform, root, recordingRunner(() => 1).runner));
      assert.equal(filesOnly.installed, false, `${platform}: files without registration`);
      assert.ok(filesOnly.notes.length > 0, `${platform}: missing registration is noted`);
    }
  });
});

describe('with a live daemon', () => {
  interface FakeDaemon {
    readonly pid: number;
    readonly port: number;
    stop(): void;
  }

  /** A loopback health endpoint vouching for `pid`, recorded in the state dir like the real daemon does. */
  async function startFakeDaemon(stateDir: string, pid?: number): Promise<FakeDaemon> {
    const child = pid === undefined ? spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' }) : null;
    const daemonPid = pid ?? (child!.pid as number);
    const server = createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(req.url === '/api/v1/health' ? { ok: true, pid: daemonPid, version: '0.1.0' } : {}));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    mkdirSync(join(stateDir, 'run'), { recursive: true });
    writeFileSync(
      join(stateDir, 'run', 'daemon.json'),
      JSON.stringify({ pid: daemonPid, host: '127.0.0.1', port, startedAt: new Date().toISOString(), version: '0.1.0' }),
    );
    return {
      pid: daemonPid,
      port,
      stop: () => {
        server.close();
        child?.kill();
      },
    };
  }

  test('status reports the running daemon and its port', async () => {
    const root = tempRoot();
    const daemon = await startFakeDaemon(configFor('linux', root).stateDir);
    try {
      const status = await getGatewayServiceStatus(opsFor('linux', root, recordingRunner().runner));
      assert.equal(status.daemonRunning, true);
      assert.equal(status.daemonPort, daemon.port);
    } finally {
      daemon.stop();
    }
  });

  test('Windows reinstall and uninstall stop the health-verified service daemon after ending the task', async () => {
    const root = tempRoot();
    const daemon = await startFakeDaemon(configFor('win32', root).stateDir);
    const kill = ['taskkill.exe', '/PID', String(daemon.pid), '/T', '/F'];
    const end = ['schtasks.exe', '/End', '/TN', 'T3ToolGateway'];
    try {
      const notInstalled = recordingRunner();
      await uninstallGatewayService(opsFor('win32', root, notInstalled.runner));
      assert.ok(notInstalled.calls.every((call) => call[0] !== 'taskkill.exe'), 'a hand-started daemon survives when no service is installed');

      const first = recordingRunner();
      await installGatewayService(opsFor('win32', root, first.runner));
      assert.ok(first.calls.every((call) => call[0] !== 'taskkill.exe'), 'nothing to stop before the launcher exists');

      const dry = await installGatewayService(opsFor('win32', root, recordingRunner().runner, { dryRun: true }));
      assert.deepEqual(flat(dry.commands).slice(0, 2), [end, kill]);

      const reinstall = recordingRunner();
      await installGatewayService(opsFor('win32', root, reinstall.runner));
      assert.deepEqual(reinstall.calls.map((call) => call[1]), ['/End', '/PID', '/Create', '/Run']);
      assert.deepEqual(reinstall.calls[1], kill);

      const uninstall = recordingRunner();
      await uninstallGatewayService(opsFor('win32', root, uninstall.runner));
      assert.deepEqual(uninstall.calls, [end, kill, ['schtasks.exe', '/Delete', '/TN', 'T3ToolGateway', '/F']]);

      const linux = recordingRunner();
      await installGatewayService(opsFor('linux', root, linux.runner, { stateDir: configFor('win32', root).stateDir }));
      await uninstallGatewayService(opsFor('linux', root, linux.runner, { stateDir: configFor('win32', root).stateDir }));
      assert.ok(linux.calls.every((call) => call[0] !== 'taskkill.exe'), 'systemd stops its own daemon');
    } finally {
      daemon.stop();
    }
  });

  test('Windows refuses to stop a daemon that is the calling process', async () => {
    const root = tempRoot();
    const { runner, calls } = recordingRunner();
    await installGatewayService(opsFor('win32', root, runner));
    const daemon = await startFakeDaemon(configFor('win32', root).stateDir, process.pid);
    try {
      calls.length = 0;
      await assert.rejects(installGatewayService(opsFor('win32', root, runner)), /this process/);
      await assert.rejects(uninstallGatewayService(opsFor('win32', root, runner)), /this process/);
      assert.equal(calls.length, 0);
    } finally {
      daemon.stop();
    }
  });
});
