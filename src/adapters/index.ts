/**
 * Built-in OS adapter registry: maps each catalog adapterId to its handler and owns background tasks.
 */
import type { AdapterContext, AdapterResult, BackendHealthItem, Platform } from '../contracts/index.ts';
import { clipboardRead, clipboardWrite } from './clipboard.ts';
import { desktopCapabilities, desktopClick, desktopHotkey, desktopScroll, desktopSnapshotTree, desktopType, detectDesktopCapabilities } from './desktop.ts';
import { hostPlatform } from './exec.ts';
import { mediaClip, mediaKeyframes } from './media.ts';
import { notifySend } from './notify.ts';
import { ocrCaptureAndRead, ocrExtract } from './ocr.ts';
import { ScreenRecorderManager, screenDisplays, screenRecordStart, screenRecordStatus, screenRecordStop, screenScreenshot } from './screen.ts';
import { windowFocus, windowLaunchApp, windowList, windowMoveResize } from './window.ts';

type Args = Readonly<Record<string, unknown>>;
type Handler = (args: Args, ctx: AdapterContext) => Promise<AdapterResult> | AdapterResult;

const CAPABILITY_TIMEOUT_MS = 20_000;

export class BuiltinAdapterRegistry {
  readonly #recorder = new ScreenRecorderManager();
  readonly #handlers: ReadonlyMap<string, Handler>;

  constructor() {
    const recorder = this.#recorder;
    this.#handlers = new Map<string, Handler>([
      ['screen.displays', screenDisplays],
      ['screen.screenshot', screenScreenshot],
      ['screen.record_start', (args, ctx) => screenRecordStart(args, ctx, recorder)],
      ['screen.record_stop', (args, ctx) => screenRecordStop(args, ctx, recorder)],
      ['screen.record_status', () => screenRecordStatus(recorder)],
      ['window.list', windowList],
      ['window.focus', windowFocus],
      ['window.move_resize', windowMoveResize],
      ['window.launch_app', windowLaunchApp],
      ['ocr.extract', ocrExtract],
      ['ocr.capture_and_read', ocrCaptureAndRead],
      ['clipboard.read', clipboardRead],
      ['clipboard.write', clipboardWrite],
      ['notify.send', notifySend],
      ['media.keyframes', mediaKeyframes],
      ['media.clip', mediaClip],
      ['desktop.capabilities', desktopCapabilities],
      ['desktop.snapshot_tree', desktopSnapshotTree],
      ['desktop.click', desktopClick],
      ['desktop.type', desktopType],
      ['desktop.hotkey', desktopHotkey],
      ['desktop.scroll', desktopScroll],
    ]);
  }

  get adapterIds(): readonly string[] {
    return [...this.#handlers.keys()];
  }

  /** Run one adapter. Never throws: unexpected failures come back as `{ ok: false }`. */
  async execute(adapterId: string, args: Args, ctx: AdapterContext): Promise<AdapterResult> {
    const handler = this.#handlers.get(adapterId);
    if (!handler) return { ok: false, error: `Unknown built-in adapter: ${adapterId}` };
    try {
      return await handler(args, ctx);
    } catch (error) {
      return { ok: false, error: `${adapterId} failed: ${error instanceof Error ? error.message : String(error)}` };
    }
  }

  detectCapabilities(platform: Platform = hostPlatform()): Promise<readonly BackendHealthItem[]> {
    return detectDesktopCapabilities(platform, CAPABILITY_TIMEOUT_MS);
  }

  async stopAllBackgroundTasks(): Promise<{ stoppedRecordings: number }> {
    return { stoppedRecordings: await this.#recorder.stopAllRecordings() };
  }
}

export { ScreenRecorderManager, buildFfmpegRecordArgs } from './screen.ts';
export { buildClipArgs, buildKeyframeArgs, extractVideoKeyframes } from './media.ts';
export { execFileAsync, findExecutable, isPrivateMatch, makeArtifactPath, buildPsArgs } from './exec.ts';
