/**
 * ocr pack: offline text extraction (Windows WinRT OcrEngine, macOS Vision or Tesseract, Linux Tesseract).
 */
import type { AdapterContext, AdapterResult } from '../contracts/index.ts';
import { reqString, type Parsed } from './args.ts';
import { asArray, execFileAsync, fail, findRunnable, parseJsonOutput, runPowerShellJson, summarizeStderr } from './exec.ts';
import { resolveInputFile } from './media.ts';
import { captureScreenshot, readScreenshotRequest, screenshotArtifact } from './screen.ts';

type Args = Readonly<Record<string, unknown>>;

export interface OcrText {
  readonly text: string;
  readonly lines: readonly string[];
  readonly engine: string;
}

const IMAGE_EXT = /\.(png|jpe?g|bmp|gif|tiff?)$/i;

/**
 * Windows 10/11 built-in OCR. PowerShell 5.1 cannot `await` WinRT operations, so each IAsyncOperation is
 * bridged through the generic WindowsRuntimeSystemExtensions.AsTask overload.
 */
const WIN32_OCR_SCRIPT = `
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType = WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation\`1'
})[0]
function Wait-TtgAsync($op, [Type]$resultType) {
  $task = $asTask.MakeGenericMethod($resultType).Invoke($null, @($op))
  $null = $task.Wait(-1)
  return $task.Result
}
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $engine) { throw 'No OCR language pack is installed for the user profile languages.' }
$file = Wait-TtgAsync ([Windows.Storage.StorageFile]::GetFileFromPathAsync($env:TTG_IMAGE_PATH)) ([Windows.Storage.StorageFile])
$stream = Wait-TtgAsync ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
try {
  $decoder = Wait-TtgAsync ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
  $bitmap = Wait-TtgAsync ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
  if ($bitmap.PixelWidth -gt [Windows.Media.Ocr.OcrEngine]::MaxImageDimension -or $bitmap.PixelHeight -gt [Windows.Media.Ocr.OcrEngine]::MaxImageDimension) {
    throw ('Image exceeds the OCR maximum dimension of ' + [Windows.Media.Ocr.OcrEngine]::MaxImageDimension + ' pixels.')
  }
  $result = Wait-TtgAsync ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
} finally {
  $stream.Dispose()
}
$lines = @($result.Lines | ForEach-Object { $_.Text })
ConvertTo-Json -InputObject @{ text = [string]$result.Text; lines = $lines; language = $engine.RecognizerLanguage.LanguageTag } -Compress
`;

/** Apple Vision text recognition; the script arrives on stdin and the image path in TTG_IMAGE_PATH. */
const DARWIN_VISION_SWIFT = `
import Foundation
import Vision
import AppKit
let path = ProcessInfo.processInfo.environment["TTG_IMAGE_PATH"] ?? ""
guard let image = NSImage(contentsOfFile: path),
      let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
  FileHandle.standardError.write("Could not decode image".data(using: .utf8)!)
  exit(2)
}
let request = VNRecognizeTextRequest()
request.recognitionLevel = .accurate
try VNImageRequestHandler(cgImage: cg, options: [:]).perform([request])
let lines = (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }
let data = try JSONSerialization.data(withJSONObject: ["lines": lines])
print(String(data: data, encoding: .utf8)!)
`;

function splitLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

async function tesseract(imagePath: string, ctx: AdapterContext): Promise<Parsed<OcrText>> {
  const bin = findRunnable('tesseract', ctx.platform);
  if (!bin) {
    return { ok: false, error: 'tesseract is not installed (macOS: brew install tesseract, Linux: sudo apt install tesseract-ocr).' };
  }
  const res = await execFileAsync(bin, [imagePath, 'stdout'], { timeoutMs: ctx.timeoutMs });
  if (res.exitCode !== 0) return { ok: false, error: `tesseract failed: ${summarizeStderr(res.stderr)}` };
  const lines = splitLines(res.stdout);
  return { ok: true, value: { text: lines.join('\n'), lines, engine: 'tesseract' } };
}

export async function recognizeImage(imagePath: string, ctx: AdapterContext): Promise<Parsed<OcrText>> {
  if (ctx.platform === 'win32') {
    const res = await runPowerShellJson(WIN32_OCR_SCRIPT, { timeoutMs: ctx.timeoutMs, env: { TTG_IMAGE_PATH: imagePath } });
    if (!res.ok) return res;
    const v = res.value as Record<string, unknown>;
    const lines = asArray(v['lines']).map(String);
    return { ok: true, value: { text: lines.join('\n'), lines, engine: `windows-ocr (${String(v['language'] ?? 'unknown')})` } };
  }
  if (ctx.platform === 'darwin') {
    const swift = findRunnable('swift', 'darwin');
    if (swift) {
      const res = await execFileAsync(swift, ['-'], { timeoutMs: Math.max(ctx.timeoutMs, 60_000), input: DARWIN_VISION_SWIFT, env: { TTG_IMAGE_PATH: imagePath } });
      const parsed = res.exitCode === 0 ? parseJsonOutput(res.stdout) : null;
      if (parsed?.ok) {
        const lines = asArray((parsed.value as Record<string, unknown>)['lines']).map(String);
        return { ok: true, value: { text: lines.join('\n'), lines, engine: 'apple-vision' } };
      }
    }
    return tesseract(imagePath, ctx);
  }
  return tesseract(imagePath, ctx);
}

export async function ocrExtract(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const raw = reqString(args, 'imagePath', 4096);
  if (!raw.ok) return fail(raw.error);
  const path = resolveInputFile(raw.value, 'imagePath');
  if (!path.ok) return fail(path.error);
  if (!IMAGE_EXT.test(path.value)) return fail('"imagePath" must be a PNG, JPG, BMP, GIF or TIFF image.');
  const res = await recognizeImage(path.value, ctx);
  return res.ok ? { ok: true, data: { imagePath: path.value, ...res.value } } : fail(res.error);
}

export async function ocrCaptureAndRead(args: Args, ctx: AdapterContext): Promise<AdapterResult> {
  const req = readScreenshotRequest(args);
  if (!req.ok) return fail(req.error);
  const shot = await captureScreenshot(req.value, ctx);
  if (!shot.ok) return fail(shot.error);
  const artifacts = [screenshotArtifact(shot.value)];
  const res = await recognizeImage(shot.value.path, ctx);
  if (!res.ok) return { ok: false, error: res.error, artifacts };
  return { ok: true, data: { text: res.value.text, lines: res.value.lines, engine: res.value.engine, imagePath: shot.value.path }, artifacts };
}
