/**
 * media pack: ffmpeg/ffprobe keyframe extraction and clip export. Argv builders are pure for testing.
 */
import { statSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import type { AdapterContext, AdapterResult, ArtifactInfo } from '../contracts/index.ts';
import { optInt, optNumber, reqString, type Parsed } from './args.ts';
import { execFileAsync, fail, findRunnable, makeArtifactPath, summarizeStderr } from './exec.ts';

type Args = Readonly<Record<string, unknown>>;

export const FFMPEG_MISSING =
  'ffmpeg is not installed on PATH. Install it to enable screen recording (Windows: winget install Gyan.FFmpeg, macOS: brew install ffmpeg, Linux: sudo apt install ffmpeg).';

const QUIET = ['-hide_banner', '-loglevel', 'error', '-nostdin'] as const;

export function formatSeconds(s: number): string {
  return (Math.round(s * 1000) / 1000).toFixed(3);
}

/** One PNG frame at `atSeconds`; `-ss` before `-i` seeks fast. */
export function buildKeyframeArgs(videoPath: string, atSeconds: number, outPath: string): readonly string[] {
  return [...QUIET, '-ss', formatSeconds(atSeconds), '-i', videoPath, '-frames:v', '1', '-y', outPath];
}

export interface ClipOptions {
  readonly videoPath: string;
  readonly outPath: string;
  readonly format: 'mp4' | 'gif';
  readonly startSeconds?: number;
  readonly durationSeconds?: number;
}

export function buildClipArgs(opts: ClipOptions): readonly string[] {
  const seek = opts.startSeconds !== undefined && opts.startSeconds > 0 ? ['-ss', formatSeconds(opts.startSeconds)] : [];
  const duration = opts.durationSeconds !== undefined ? ['-t', formatSeconds(opts.durationSeconds)] : [];
  const encode =
    opts.format === 'gif'
      ? ['-vf', 'fps=10,scale=960:-1:flags=lanczos', '-loop', '0']
      : ['-c:v', 'libx264', '-preset', 'veryfast', '-pix_fmt', 'yuv420p', '-movflags', '+faststart'];
  return [...QUIET, ...seek, '-i', opts.videoPath, ...duration, ...encode, '-y', opts.outPath];
}

export function buildProbeDurationArgs(videoPath: string): readonly string[] {
  return ['-v', 'error', '-show_entries', 'format=duration', '-of', 'default=noprint_wrappers=1:nokey=1', videoPath];
}

/** Evenly spaced timestamps at the centre of `count` equal slices of the video. */
export function keyframeTimestamps(durationSeconds: number, count: number): number[] {
  if (!(durationSeconds > 0) || count <= 0) return [0];
  return Array.from({ length: count }, (_, i) => (durationSeconds * (i + 0.5)) / count);
}

function fileSize(path: string): number {
  try {
    return statSync(path).size;
  } catch {
    return 0;
  }
}

/** Resolve a user-supplied media path: absolute, existing, regular file. */
export function resolveInputFile(raw: string, label: string): Parsed<string> {
  if (!isAbsolute(raw)) return { ok: false, error: `"${label}" must be an absolute path.` };
  const full = resolve(raw);
  try {
    if (!statSync(full).isFile()) return { ok: false, error: `"${label}" is not a regular file.` };
  } catch {
    return { ok: false, error: `"${label}" does not exist.` };
  }
  return { ok: true, value: full };
}

export async function extractVideoKeyframes(
  videoPath: string,
  count: number,
  artifactsDir: string,
  timeoutMs: number,
): Promise<Parsed<ArtifactInfo[]>> {
  const ffmpeg = findRunnable('ffmpeg');
  if (!ffmpeg) return { ok: false, error: FFMPEG_MISSING };
  const ffprobe = findRunnable('ffprobe');
  let duration = 0;
  if (ffprobe) {
    const probe = await execFileAsync(ffprobe, buildProbeDurationArgs(videoPath), { timeoutMs });
    duration = Number.parseFloat(probe.stdout.trim());
  }
  const artifacts: ArtifactInfo[] = [];
  const times = Number.isFinite(duration) && duration > 0 ? keyframeTimestamps(duration, count) : [0];
  for (const [i, t] of times.entries()) {
    const out = makeArtifactPath(artifactsDir, `keyframe-${i + 1}`, 'png');
    const res = await execFileAsync(ffmpeg, buildKeyframeArgs(videoPath, t, out), { timeoutMs });
    const size = fileSize(out);
    if (res.exitCode !== 0 || size === 0) {
      if (artifacts.length === 0) return { ok: false, error: `ffmpeg keyframe extraction failed: ${summarizeStderr(res.stderr)}` };
      break;
    }
    artifacts.push({ path: out, mimeType: 'image/png', sizeBytes: size, label: `t=${formatSeconds(t)}s` });
  }
  return { ok: true, value: artifacts };
}

export async function mediaKeyframes(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const video = reqString(args, 'videoPath', 4096);
  if (!video.ok) return fail(video.error);
  const count = optInt(args, 'count', 1, 12);
  if (!count.ok) return fail(count.error);
  const path = resolveInputFile(video.value, 'videoPath');
  if (!path.ok) return fail(path.error);
  const frames = await extractVideoKeyframes(path.value, count.value ?? 4, ctx.artifactsDir, ctx.timeoutMs);
  if (!frames.ok) return fail(frames.error);
  return { ok: true, data: { videoPath: path.value, frames: frames.value.map((f) => f.path) }, artifacts: frames.value };
}

export async function mediaClip(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const video = reqString(args, 'videoPath', 4096);
  if (!video.ok) return fail(video.error);
  const format = args['format'];
  if (format !== 'mp4' && format !== 'gif') return fail('"format" must be "mp4" or "gif".');
  const start = optNumber(args, 'startSeconds', 0, 86_400);
  if (!start.ok) return fail(start.error);
  const duration = optNumber(args, 'durationSeconds', 0.5, 180);
  if (!duration.ok) return fail(duration.error);
  const path = resolveInputFile(video.value, 'videoPath');
  if (!path.ok) return fail(path.error);
  const ffmpeg = findRunnable('ffmpeg');
  if (!ffmpeg) return fail(FFMPEG_MISSING);

  const outPath = makeArtifactPath(ctx.artifactsDir, 'clip', format);
  const res = await execFileAsync(
    ffmpeg,
    buildClipArgs({
      videoPath: path.value,
      outPath,
      format,
      ...(start.value !== undefined ? { startSeconds: start.value } : {}),
      ...(duration.value !== undefined ? { durationSeconds: duration.value } : {}),
    }),
    { timeoutMs: ctx.timeoutMs },
  );
  const size = fileSize(outPath);
  if (res.exitCode !== 0 || size === 0) return fail(`ffmpeg clip export failed: ${summarizeStderr(res.stderr)}`);
  return {
    ok: true,
    data: { path: outPath, format },
    artifacts: [{ path: outPath, mimeType: format === 'gif' ? 'image/gif' : 'video/mp4', sizeBytes: size }],
  };
}
