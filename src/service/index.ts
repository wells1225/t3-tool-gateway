/**
 * Background auto-start service for the loopback approval daemon.
 *
 *   darwin  ~/Library/LaunchAgents/com.t3code.tool-gateway.plist      (launchd LaunchAgent)
 *   linux   ~/.config/systemd/user/t3-tool-gateway.service           (systemd --user unit)
 *   win32   <stateDir>/service/{task.xml,launch-hidden.vbs,run-daemon.ps1}
 *           registered as the per-user logon Scheduled Task T3ToolGateway
 *
 * Every flavor runs `<node> <cli.ts> app --port <port> --state-dir <stateDir>`, and `app`
 * binds 127.0.0.1 only: no host or LAN flag is ever written. The builders are pure, so every
 * flavor's plan can be checked on any OS; the operations apply a plan and converge, so
 * running install or uninstall twice ends in the same state as running it once.
 *
 * Windows uses an XML task definition instead of `schtasks /SC ONLOGON`, because a
 * non-elevated `/SC ONLOGON` create is refused ("Access is denied") while a logon trigger
 * scoped to the current user is not. The XML also lifts the default 72-hour run limit and
 * the on-battery stop that would otherwise kill a long-running daemon.
 */
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_DAEMON_PORT } from '../contracts/limits.ts';
import type { Platform } from '../contracts/types.ts';
import { isDaemonRunning, readDaemonRuntimeInfo } from '../mcp/daemon-bridge.ts';
import { ensurePrivateDir, resolveStateDir, safeWriteFile } from '../security/safe-fs.ts';

export interface ServiceConfig {
  readonly platform: Platform;
  readonly stateDir: string;
  readonly homeDir: string;
  readonly nodeBin: string;
  readonly cliPath: string;
  readonly port: number;
  /** macOS: the user id for the launchctl `gui/<uid>` domain. Required on darwin. */
  readonly uid?: number;
  /** Windows: the account the logon trigger and task principal belong to (`DOMAIN\user`). Required on win32. */
  readonly windowsUser?: string;
}

export interface ServiceCommandStep {
  readonly command: string;
  readonly args: readonly string[];
  readonly ignoreFailure?: boolean;
}

export interface ServiceFile {
  readonly path: string;
  readonly content: string;
  readonly mode?: number;
  /** `utf16le` writes a byte-order mark then UTF-16LE (Task Scheduler XML); default UTF-8. */
  readonly encoding?: 'utf8' | 'utf16le';
}

export interface ServiceInstallPlan {
  readonly platform: Platform;
  readonly serviceName: string;
  /** Private directories under the state dir to create before writing files. */
  readonly directories?: readonly string[];
  readonly files: readonly ServiceFile[];
  readonly commands: readonly ServiceCommandStep[];
  /**
   * Windows only: Task Scheduler's /End leaves the daemon running, so the operation stops the
   * recorded daemon (pid confirmed by its loopback health check) after this many commands.
   */
  readonly stopRunningDaemonAfter?: number;
}

export interface ServiceUninstallPlan {
  readonly platform: Platform;
  readonly serviceName: string;
  readonly removePaths: readonly string[];
  /** Run before the files are removed. */
  readonly commands: readonly ServiceCommandStep[];
  /** Run after the files are removed. */
  readonly afterRemove: readonly ServiceCommandStep[];
  /** Same meaning as on the install plan, counted within `commands`. */
  readonly stopRunningDaemonAfter?: number;
}

export interface ServiceActionResult {
  readonly ok: boolean;
  readonly action: 'install' | 'uninstall' | 'status';
  readonly platform: Platform;
  readonly serviceName: string;
  readonly dryRun: boolean;
  readonly installed: boolean;
  readonly servicePath: string;
  readonly daemonRunning?: boolean;
  readonly daemonPort?: number;
  readonly filesWritten?: readonly string[];
  readonly filesRemoved?: readonly string[];
  readonly commands: readonly ServiceCommandStep[];
  readonly notes: readonly string[];
}

export interface CommandRunResult {
  /** 127 when the binary could not be started. */
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

export type CommandRunner = (command: string, args: readonly string[]) => CommandRunResult;

export interface ServiceOpOptions {
  readonly platform?: Platform;
  readonly stateDir?: string;
  readonly homeDir?: string;
  readonly nodeBin?: string;
  readonly cliPath?: string;
  readonly port?: number;
  readonly uid?: number;
  readonly windowsUser?: string;
  /** Report the plan without writing files or running commands. */
  readonly dryRun?: boolean;
  readonly runner?: CommandRunner;
}

export const LAUNCHD_LABEL = 'com.t3code.tool-gateway';
export const SYSTEMD_UNIT = 't3-tool-gateway.service';
export const WINDOWS_TASK_NAME = 'T3ToolGateway';
export const LAUNCHD_PATH = '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin';

const SUPPORTED_PLATFORMS: readonly Platform[] = ['darwin', 'linux', 'win32'];
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const STATE_FILE_MODE = 0o600;
const USER_CONFIG_FILE_MODE = 0o644;
const COMMAND_TIMEOUT_MS = 30_000;
const MAX_NOTE_DETAIL_CHARS = 300;

export function resolveDefaultCliPath(): string {
  return fileURLToPath(new URL('../cli.ts', import.meta.url));
}

// ---------------------------------------------------------------------------
// Config validation (the one boundary every builder passes through)

function requireText(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.length === 0 || CONTROL_CHARS.test(value)) {
    throw new Error(`service: ${label} must be non-empty text without control characters (NUL, CR, LF)`);
  }
  return value;
}

function requireAbsolutePath(value: unknown, label: string): string {
  const text = requireText(value, label);
  if (!path.isAbsolute(text)) throw new Error(`service: ${label} must be an absolute path: ${text}`);
  return text;
}

function validateConfig(config: ServiceConfig): ServiceConfig {
  if (!SUPPORTED_PLATFORMS.includes(config.platform)) {
    throw new Error(`service: unsupported platform: ${String(config.platform)}`);
  }
  requireAbsolutePath(config.stateDir, 'stateDir');
  requireAbsolutePath(config.homeDir, 'homeDir');
  requireAbsolutePath(config.nodeBin, 'nodeBin');
  requireAbsolutePath(config.cliPath, 'cliPath');
  if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65_535) {
    throw new Error(`service: port must be an integer between 1 and 65535: ${String(config.port)}`);
  }
  if (config.platform === 'darwin' && (config.uid === undefined || !Number.isInteger(config.uid) || config.uid < 0)) {
    throw new Error('service: macOS needs a numeric uid for the launchctl gui/<uid> domain');
  }
  if (config.platform === 'win32') {
    requireText(config.windowsUser, 'windowsUser');
    // Task Scheduler and WScript.Shell.Run both expand %VAR%, and neither has an escape for it.
    if (config.stateDir.includes('%')) throw new Error(`service: stateDir must not contain % on Windows: ${config.stateDir}`);
  }
  return config;
}

// ---------------------------------------------------------------------------
// Escaping for each file format

const XML_ESCAPES: Readonly<Record<string, string>> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' };

export function xmlEscape(text: string): string {
  return text.replace(/[&<>"']/g, (char) => XML_ESCAPES[char] as string);
}

// systemd expands %specifiers and $VARIABLES even inside double quotes, so both are doubled.
const SYSTEMD_ESCAPES: Readonly<Record<string, string>> = { '\\': '\\\\', '"': '\\"', '%': '%%', $: '$$' };

export function systemdQuote(text: string): string {
  return `"${text.replace(/[\\"%$]/g, (char) => SYSTEMD_ESCAPES[char] as string)}"`;
}

// PowerShell treats the typographic single quotes as quote characters too; doubling escapes each.
export function powerShellLiteral(text: string): string {
  return `'${text.replace(/['\u2018\u2019\u201A\u201B]/g, (char) => char + char)}'`;
}

// ---------------------------------------------------------------------------
// Pure builders, one flavor per platform

interface ServiceStatusCheck {
  readonly step: ServiceCommandStep;
  readonly missingFilesNote: string;
  readonly unregisteredNote: string;
}

interface ServiceFlavor {
  readonly serviceName: string;
  servicePath(config: ServiceConfig): string;
  install(config: ServiceConfig): ServiceInstallPlan;
  uninstall(config: ServiceConfig): ServiceUninstallPlan;
  statusCheck(config: ServiceConfig): ServiceStatusCheck;
  readonly notes: readonly string[];
}

function daemonArgs(config: ServiceConfig): readonly string[] {
  return [config.cliPath, 'app', '--port', String(config.port), '--state-dir', config.stateDir];
}

function logsDir(config: ServiceConfig): string {
  return path.join(config.stateDir, 'logs');
}

function launchdTarget(config: ServiceConfig): string {
  return `gui/${String(config.uid)}/${LAUNCHD_LABEL}`;
}

function launchdPlistPath(config: ServiceConfig): string {
  return path.join(config.homeDir, 'Library', 'LaunchAgents', `${LAUNCHD_LABEL}.plist`);
}

export function renderLaunchdPlist(config: ServiceConfig): string {
  const programArguments = [config.nodeBin, ...daemonArgs(config)]
    .map((arg) => `    <string>${xmlEscape(arg)}</string>`)
    .join('\n');
  const nodeDir = path.dirname(config.nodeBin);
  const searchPath = LAUNCHD_PATH.split(':').includes(nodeDir) ? LAUNCHD_PATH : `${nodeDir}:${LAUNCHD_PATH}`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
${programArguments}
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>${xmlEscape(searchPath)}</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>StandardOutPath</key>
  <string>${xmlEscape(path.join(logsDir(config), 'daemon.stdout.log'))}</string>
  <key>StandardErrorPath</key>
  <string>${xmlEscape(path.join(logsDir(config), 'daemon.stderr.log'))}</string>
</dict>
</plist>
`;
}

const darwinFlavor: ServiceFlavor = {
  serviceName: LAUNCHD_LABEL,
  servicePath: launchdPlistPath,
  notes: ['LaunchAgent starts the daemon at login and restarts it after an abnormal exit (KeepAlive SuccessfulExit=false).'],
  install(config) {
    const plistPath = launchdPlistPath(config);
    const domain = `gui/${String(config.uid)}`;
    return {
      platform: 'darwin',
      serviceName: LAUNCHD_LABEL,
      directories: [logsDir(config)],
      files: [{ path: plistPath, content: renderLaunchdPlist(config), mode: USER_CONFIG_FILE_MODE }],
      commands: [
        { command: 'launchctl', args: ['bootout', launchdTarget(config)], ignoreFailure: true },
        { command: 'launchctl', args: ['bootstrap', domain, plistPath] },
        { command: 'launchctl', args: ['kickstart', '-k', launchdTarget(config)], ignoreFailure: true },
      ],
    };
  },
  uninstall(config) {
    return {
      platform: 'darwin',
      serviceName: LAUNCHD_LABEL,
      removePaths: [launchdPlistPath(config)],
      commands: [{ command: 'launchctl', args: ['bootout', launchdTarget(config)], ignoreFailure: true }],
      afterRemove: [],
    };
  },
  statusCheck(config) {
    return {
      step: { command: 'launchctl', args: ['print', launchdTarget(config)], ignoreFailure: true },
      missingFilesNote: 'LaunchAgent job is loaded but its plist file is missing. Reinstall to repair.',
      unregisteredNote: 'LaunchAgent plist exists but the job is not loaded in launchd. Reinstall to repair.',
    };
  },
};

function systemdUnitPath(config: ServiceConfig): string {
  return path.join(config.homeDir, '.config', 'systemd', 'user', SYSTEMD_UNIT);
}

export function renderSystemdUnit(config: ServiceConfig): string {
  const execStart = [
    systemdQuote(config.nodeBin),
    systemdQuote(config.cliPath),
    'app',
    '--port',
    String(config.port),
    '--state-dir',
    systemdQuote(config.stateDir),
  ].join(' ');
  return `[Unit]
Description=T3 Tool Gateway loopback approval daemon (127.0.0.1)

[Service]
Type=simple
ExecStart=${execStart}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
`;
}

const linuxFlavor: ServiceFlavor = {
  serviceName: SYSTEMD_UNIT,
  servicePath: systemdUnitPath,
  notes: [
    'systemd user units start at login. To start the daemon at boot before login, run `loginctl enable-linger $USER` once.',
  ],
  install(config) {
    return {
      platform: 'linux',
      serviceName: SYSTEMD_UNIT,
      files: [{ path: systemdUnitPath(config), content: renderSystemdUnit(config), mode: USER_CONFIG_FILE_MODE }],
      commands: [
        { command: 'systemctl', args: ['--user', 'daemon-reload'] },
        { command: 'systemctl', args: ['--user', 'enable', SYSTEMD_UNIT] },
        { command: 'systemctl', args: ['--user', 'restart', SYSTEMD_UNIT] },
      ],
    };
  },
  uninstall(config) {
    return {
      platform: 'linux',
      serviceName: SYSTEMD_UNIT,
      removePaths: [systemdUnitPath(config)],
      commands: [{ command: 'systemctl', args: ['--user', 'disable', '--now', SYSTEMD_UNIT], ignoreFailure: true }],
      afterRemove: [{ command: 'systemctl', args: ['--user', 'daemon-reload'], ignoreFailure: true }],
    };
  },
  statusCheck() {
    return {
      step: { command: 'systemctl', args: ['--user', 'is-enabled', SYSTEMD_UNIT], ignoreFailure: true },
      missingFilesNote: 'systemd reports the unit enabled but its unit file is missing. Reinstall to repair.',
      unregisteredNote: 'systemd unit file exists but the unit is not enabled. Reinstall to repair.',
    };
  },
};

interface WindowsServicePaths {
  readonly dir: string;
  readonly taskXml: string;
  readonly launcherVbs: string;
  readonly runnerPs1: string;
}

function windowsPaths(config: ServiceConfig): WindowsServicePaths {
  const dir = path.join(config.stateDir, 'service');
  return {
    dir,
    taskXml: path.join(dir, 'task.xml'),
    launcherVbs: path.join(dir, 'launch-hidden.vbs'),
    runnerPs1: path.join(dir, 'run-daemon.ps1'),
  };
}

export function renderRunDaemonPs1(config: ServiceConfig): string {
  // The BOM makes Windows PowerShell 5.1 read the file as UTF-8 instead of the ANSI code page.
  return `\uFEFF# T3 Tool Gateway: runs the loopback approval daemon. Generated by the service installer; reinstall to change.
$nodeBin = ${powerShellLiteral(config.nodeBin)}
$cliPath = ${powerShellLiteral(config.cliPath)}
$port = ${powerShellLiteral(String(config.port))}
$stateDir = ${powerShellLiteral(config.stateDir)}
$logPath = ${powerShellLiteral(path.join(logsDir(config), 'daemon.log'))}
& $nodeBin $cliPath app --port $port --state-dir $stateDir 2>&1 | ForEach-Object { "$_" } | Out-File -LiteralPath $logPath -Append -Encoding utf8
exit $LASTEXITCODE
`;
}

/**
 * Holds no path: it finds run-daemon.ps1 beside itself, so it stays ASCII (wscript cannot read
 * UTF-8) and needs no escaping. Window style 0 starts PowerShell hidden, so no console flashes;
 * waiting keeps the task instance alive for as long as the daemon runs.
 */
export const LAUNCH_HIDDEN_VBS = `' T3 Tool Gateway: starts run-daemon.ps1 with no window. Generated by the service installer.
Option Explicit
Dim shell, fso, script
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
script = fso.BuildPath(fso.GetParentFolderName(WScript.ScriptFullName), "run-daemon.ps1")
WScript.Quit shell.Run("%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File """ & script & """", 0, True)
`;

export function renderWindowsTaskXml(config: ServiceConfig): string {
  const user = xmlEscape(config.windowsUser as string);
  const vbs = xmlEscape(windowsPaths(config).launcherVbs);
  return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>T3 Tool Gateway loopback approval daemon (127.0.0.1)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>${user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>${user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%SystemRoot%\\System32\\wscript.exe</Command>
      <Arguments>"${vbs}"</Arguments>
    </Exec>
  </Actions>
</Task>
`;
}

const win32Flavor: ServiceFlavor = {
  serviceName: WINDOWS_TASK_NAME,
  servicePath: (config) => windowsPaths(config).launcherVbs,
  notes: [
    'Scheduled Task T3ToolGateway starts the daemon hidden at your logon. It does not restart the daemon if it exits.',
    'Install and uninstall stop the daemon recorded for this state dir, even one started by hand, because ending the task does not.',
  ],
  install(config) {
    const paths = windowsPaths(config);
    return {
      platform: 'win32',
      serviceName: WINDOWS_TASK_NAME,
      directories: [paths.dir, logsDir(config)],
      files: [
        { path: paths.runnerPs1, content: renderRunDaemonPs1(config), mode: STATE_FILE_MODE },
        { path: paths.launcherVbs, content: LAUNCH_HIDDEN_VBS, mode: STATE_FILE_MODE },
        { path: paths.taskXml, content: renderWindowsTaskXml(config), mode: STATE_FILE_MODE, encoding: 'utf16le' },
      ],
      commands: [
        { command: 'schtasks.exe', args: ['/End', '/TN', WINDOWS_TASK_NAME], ignoreFailure: true },
        { command: 'schtasks.exe', args: ['/Create', '/TN', WINDOWS_TASK_NAME, '/XML', paths.taskXml, '/F'] },
        { command: 'schtasks.exe', args: ['/Run', '/TN', WINDOWS_TASK_NAME], ignoreFailure: true },
      ],
      stopRunningDaemonAfter: 1,
    };
  },
  uninstall(config) {
    const paths = windowsPaths(config);
    return {
      platform: 'win32',
      serviceName: WINDOWS_TASK_NAME,
      removePaths: [paths.launcherVbs, paths.runnerPs1, paths.taskXml],
      commands: [
        { command: 'schtasks.exe', args: ['/End', '/TN', WINDOWS_TASK_NAME], ignoreFailure: true },
        { command: 'schtasks.exe', args: ['/Delete', '/TN', WINDOWS_TASK_NAME, '/F'], ignoreFailure: true },
      ],
      afterRemove: [],
      stopRunningDaemonAfter: 1,
    };
  },
  statusCheck() {
    return {
      step: { command: 'schtasks.exe', args: ['/Query', '/TN', WINDOWS_TASK_NAME], ignoreFailure: true },
      missingFilesNote: 'The scheduled task exists but its launcher files are missing. Reinstall to repair.',
      unregisteredNote: 'Launcher files exist but the scheduled task is not registered. Reinstall to repair.',
    };
  },
};

const FLAVORS: Readonly<Record<Platform, ServiceFlavor>> = { darwin: darwinFlavor, linux: linuxFlavor, win32: win32Flavor };

export function buildServiceInstallPlan(config: ServiceConfig): ServiceInstallPlan {
  return FLAVORS[validateConfig(config).platform].install(config);
}

export function buildServiceUninstallPlan(config: ServiceConfig): ServiceUninstallPlan {
  return FLAVORS[validateConfig(config).platform].uninstall(config);
}

// ---------------------------------------------------------------------------
// Stateful operations

function errorCode(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === 'string' ? code : undefined;
  }
  return undefined;
}

export const defaultCommandRunner: CommandRunner = (command, args) => {
  try {
    const stdout = execFileSync(command, [...args], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: COMMAND_TIMEOUT_MS,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { exitCode: 0, stdout, stderr: '' };
  } catch (error) {
    const failed = error as { status?: unknown; stdout?: unknown; stderr?: unknown };
    const text = (value: unknown): string => (typeof value === 'string' ? value : Buffer.isBuffer(value) ? value.toString('utf8') : '');
    const exitCode = typeof failed.status === 'number' ? failed.status : errorCode(error) === 'ENOENT' ? 127 : 1;
    return { exitCode, stdout: text(failed.stdout), stderr: text(failed.stderr) };
  }
};

function currentPlatform(): Platform {
  const platform = process.platform;
  if (platform === 'darwin' || platform === 'linux' || platform === 'win32') return platform;
  throw new Error(`service: unsupported platform: ${platform}`);
}

function defaultWindowsUser(): string {
  const { USERDOMAIN, USERNAME } = process.env;
  if (USERDOMAIN && USERNAME) return `${USERDOMAIN}\\${USERNAME}`;
  return os.userInfo().username;
}

function resolveServiceConfig(options: ServiceOpOptions): ServiceConfig {
  const platform = options.platform ?? currentPlatform();
  const uid = options.uid ?? process.getuid?.();
  return validateConfig({
    platform,
    stateDir: resolveStateDir(options.stateDir),
    homeDir: options.homeDir ?? os.homedir(),
    nodeBin: options.nodeBin ?? process.execPath,
    cliPath: options.cliPath ?? resolveDefaultCliPath(),
    port: options.port ?? DEFAULT_DAEMON_PORT,
    ...(platform === 'darwin' && uid !== undefined ? { uid } : {}),
    ...(platform === 'win32' ? { windowsUser: options.windowsUser ?? defaultWindowsUser() } : {}),
  });
}

function isInside(parent: string, child: string): boolean {
  const relative = path.relative(parent, child);
  return relative.length > 0 && !relative.startsWith('..') && !path.isAbsolute(relative);
}

function encodeFile(file: ServiceFile): Buffer {
  if (file.encoding === 'utf16le') return Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(file.content, 'utf16le')]);
  return Buffer.from(file.content, 'utf8');
}

/** The bytes at `filePath` when it is a plain file, else null (missing, link, or not a file). */
function readPlainFile(filePath: string): Buffer | null {
  try {
    return fs.lstatSync(filePath).isFile() ? fs.readFileSync(filePath) : null;
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return null;
    throw error;
  }
}

function isPlainFile(filePath: string): boolean {
  try {
    return fs.lstatSync(filePath).isFile();
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return false;
    throw error;
  }
}

/**
 * Atomic write for files in the user's own launchd/systemd directories. safe-fs is not used
 * there: it would chmod those shared directories to 0700 and refuse a symlinked ~/.config.
 * Renaming over the target replaces a link at that name rather than writing through it.
 */
function writeUserConfigFile(filePath: string, data: Buffer, mode: number): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tempPath = path.join(path.dirname(filePath), `.${path.basename(filePath)}.${randomBytes(8).toString('hex')}.tmp`);
  try {
    fs.writeFileSync(tempPath, data, { mode, flag: 'wx' });
    fs.chmodSync(tempPath, mode);
    fs.renameSync(tempPath, filePath);
  } catch (error) {
    fs.rmSync(tempPath, { force: true });
    throw error;
  }
}

/** Writes only the files whose bytes differ from what is on disk; returns the paths written. */
function applyFiles(config: ServiceConfig, plan: ServiceInstallPlan): string[] {
  for (const dir of plan.directories ?? []) ensurePrivateDir(dir);
  const written: string[] = [];
  for (const file of plan.files) {
    const data = encodeFile(file);
    const current = readPlainFile(file.path);
    if (current !== null && current.equals(data)) continue;
    if (isInside(config.stateDir, file.path)) {
      ensurePrivateDir(path.dirname(file.path));
      safeWriteFile(file.path, data, file.mode ?? STATE_FILE_MODE);
    } else {
      writeUserConfigFile(file.path, data, file.mode ?? USER_CONFIG_FILE_MODE);
    }
    written.push(file.path);
  }
  return written;
}

function describeStep(step: ServiceCommandStep): string {
  return [step.command, ...step.args].join(' ');
}

/** Runs steps in order; stops at the first failure that is not ignorable. Returns false on that failure. */
function runSteps(steps: readonly ServiceCommandStep[], runner: CommandRunner, notes: string[]): boolean {
  for (const step of steps) {
    const result = runner(step.command, step.args);
    if (result.exitCode === 0) continue;
    const detail = (result.stderr.trim() || result.stdout.trim()).slice(0, MAX_NOTE_DETAIL_CHARS);
    const summary = `\`${describeStep(step)}\` exited ${result.exitCode}${detail ? `: ${detail}` : ''}`;
    if (step.ignoreFailure) {
      notes.push(`Ignored: ${summary}`);
      continue;
    }
    notes.push(`Failed: ${summary}`);
    return false;
  }
  return true;
}

function removeFiles(paths: readonly string[], notes: string[]): { readonly removed: string[]; readonly ok: boolean } {
  const removed: string[] = [];
  let ok = true;
  for (const filePath of paths) {
    let stats: fs.Stats;
    try {
      stats = fs.lstatSync(filePath);
    } catch (error) {
      if (errorCode(error) === 'ENOENT') continue;
      throw error;
    }
    if (stats.isDirectory()) {
      notes.push(`Refused to remove ${filePath}: it is a directory, not a service file.`);
      ok = false;
      continue;
    }
    fs.unlinkSync(filePath); // removes a link itself, never its target
    removed.push(filePath);
  }
  return { removed, ok };
}

/**
 * The plan's commands with a step that stops this state dir's live daemon spliced in where the
 * plan asks for one. Only a daemon whose /api/v1/health answer matches its recorded pid counts,
 * so a recycled pid is never killed. /T also ends the downstream MCP servers it started.
 * With no launcher installed there is no service daemon to stop, so a hand-started one is left alone.
 */
async function withDaemonStop(
  config: ServiceConfig,
  commands: readonly ServiceCommandStep[],
  stopAfter: number | undefined,
  servicePath: string,
): Promise<readonly ServiceCommandStep[]> {
  if (stopAfter === undefined || !isPlainFile(servicePath) || !(await isDaemonRunning(config.stateDir))) return commands;
  const info = readDaemonRuntimeInfo(config.stateDir);
  if (info === null) return commands;
  if (info.pid === process.pid) {
    throw new Error('service: the running daemon is this process, so stopping it would end this command. Run it from the CLI, not through the daemon.');
  }
  const stop: ServiceCommandStep = { command: 'taskkill.exe', args: ['/PID', String(info.pid), '/T', '/F'], ignoreFailure: true };
  return [...commands.slice(0, stopAfter), stop, ...commands.slice(stopAfter)];
}

export async function installGatewayService(options: ServiceOpOptions = {}): Promise<ServiceActionResult> {
  const config = resolveServiceConfig(options);
  const flavor = FLAVORS[config.platform];
  const plan = flavor.install(config);
  const dryRun = options.dryRun === true;
  const servicePath = flavor.servicePath(config);
  const notes = [...flavor.notes];
  const commands = await withDaemonStop(config, plan.commands, plan.stopRunningDaemonAfter, servicePath);
  const base = { action: 'install', platform: config.platform, serviceName: plan.serviceName, dryRun, servicePath, commands } as const;
  if (dryRun) {
    notes.push('Dry run: no files were written and no commands were run.');
    return { ...base, ok: true, installed: isPlainFile(servicePath), filesWritten: [], notes };
  }
  const filesWritten = applyFiles(config, plan);
  if (filesWritten.length === 0) notes.push('Service files were already up to date.');
  const ok = runSteps(commands, options.runner ?? defaultCommandRunner, notes);
  return { ...base, ok, installed: isPlainFile(servicePath), filesWritten, notes };
}

export async function uninstallGatewayService(options: ServiceOpOptions = {}): Promise<ServiceActionResult> {
  const config = resolveServiceConfig(options);
  const flavor = FLAVORS[config.platform];
  const plan = flavor.uninstall(config);
  const dryRun = options.dryRun === true;
  const servicePath = flavor.servicePath(config);
  const stopCommands = await withDaemonStop(config, plan.commands, plan.stopRunningDaemonAfter, servicePath);
  const commands = [...stopCommands, ...plan.afterRemove];
  const base = { action: 'uninstall', platform: config.platform, serviceName: plan.serviceName, dryRun, servicePath, commands } as const;
  const notes = [...flavor.notes];
  if (dryRun) {
    notes.push('Dry run: no files were removed and no commands were run.');
    return { ...base, ok: true, installed: isPlainFile(servicePath), filesRemoved: [], notes };
  }
  const runner = options.runner ?? defaultCommandRunner;
  const stopped = runSteps(stopCommands, runner, notes);
  const removal = removeFiles(plan.removePaths, notes);
  const reloaded = runSteps(plan.afterRemove, runner, notes);
  if (removal.removed.length === 0) notes.push('No service files were present.');
  return { ...base, ok: stopped && removal.ok && reloaded, installed: isPlainFile(servicePath), filesRemoved: removal.removed, notes };
}

export async function getGatewayServiceStatus(options: ServiceOpOptions = {}): Promise<ServiceActionResult> {
  const config = resolveServiceConfig(options);
  const flavor = FLAVORS[config.platform];
  const dryRun = options.dryRun === true;
  const servicePath = flavor.servicePath(config);
  const notes: string[] = [];
  const fileInstalled = isPlainFile(servicePath);
  let installed = fileInstalled;
  const check = flavor.statusCheck(config);
  const commands: ServiceCommandStep[] = [check.step];
  if (!dryRun) {
    const registered = (options.runner ?? defaultCommandRunner)(check.step.command, check.step.args).exitCode === 0;
    installed = fileInstalled && registered;
    if (fileInstalled !== registered) {
      notes.push(registered ? check.missingFilesNote : check.unregisteredNote);
    }
  }
  const daemonRunning = await isDaemonRunning(config.stateDir);
  const info = daemonRunning ? readDaemonRuntimeInfo(config.stateDir) : null;
  return {
    ok: true,
    action: 'status',
    platform: config.platform,
    serviceName: flavor.serviceName,
    dryRun,
    installed,
    servicePath,
    daemonRunning,
    ...(info !== null ? { daemonPort: info.port } : {}),
    commands,
    notes,
  };
}
