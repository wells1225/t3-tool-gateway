/**
 * Boundary parsing for adapter arguments. Each reader returns the typed value or an error string.
 */
export type Parsed<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: string };

type Args = Readonly<Record<string, unknown>>;

const ok = <T>(value: T): Parsed<T> => ({ ok: true, value });
const bad = (error: string): Parsed<never> => ({ ok: false, error });

export function optInt(args: Args, key: string, min: number, max: number): Parsed<number | undefined> {
  const v = args[key];
  if (v === undefined || v === null) return ok(undefined);
  if (typeof v !== 'number' || !Number.isInteger(v)) return bad(`"${key}" must be an integer.`);
  if (v < min || v > max) return bad(`"${key}" must be between ${min} and ${max}.`);
  return ok(v);
}

export function reqInt(args: Args, key: string, min: number, max: number): Parsed<number> {
  const r = optInt(args, key, min, max);
  if (!r.ok) return r;
  return r.value === undefined ? bad(`"${key}" is required.`) : ok(r.value);
}

export function optNumber(args: Args, key: string, min: number, max: number): Parsed<number | undefined> {
  const v = args[key];
  if (v === undefined || v === null) return ok(undefined);
  if (typeof v !== 'number' || !Number.isFinite(v)) return bad(`"${key}" must be a number.`);
  if (v < min || v > max) return bad(`"${key}" must be between ${min} and ${max}.`);
  return ok(v);
}

export function optString(args: Args, key: string, maxLen = 512): Parsed<string | undefined> {
  const v = args[key];
  if (v === undefined || v === null) return ok(undefined);
  if (typeof v !== 'string') return bad(`"${key}" must be a string.`);
  if (v.length > maxLen) return bad(`"${key}" must be at most ${maxLen} characters.`);
  if (v.includes('\0')) return bad(`"${key}" must not contain NUL characters.`);
  return ok(v);
}

export function reqString(args: Args, key: string, maxLen = 512): Parsed<string> {
  const r = optString(args, key, maxLen);
  if (!r.ok) return r;
  return r.value === undefined || r.value.trim() === '' ? bad(`"${key}" is required.`) : ok(r.value);
}

export function optEnum<T extends string>(args: Args, key: string, values: readonly T[]): Parsed<T | undefined> {
  const v = args[key];
  if (v === undefined || v === null) return ok(undefined);
  if (typeof v !== 'string' || !(values as readonly string[]).includes(v)) {
    return bad(`"${key}" must be one of: ${values.join(', ')}.`);
  }
  return ok(v as T);
}

export interface Rect {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export function optRegion(args: Args, key: string): Parsed<Rect | undefined> {
  const v = args[key];
  if (v === undefined || v === null) return ok(undefined);
  if (typeof v !== 'object' || Array.isArray(v)) return bad(`"${key}" must be an object.`);
  const r = v as Args;
  const x = reqInt(r, 'x', -100_000, 100_000);
  const y = reqInt(r, 'y', -100_000, 100_000);
  const width = reqInt(r, 'width', 1, 100_000);
  const height = reqInt(r, 'height', 1, 100_000);
  if (!x.ok) return bad(`"${key}": ${x.error}`);
  if (!y.ok) return bad(`"${key}": ${y.error}`);
  if (!width.ok) return bad(`"${key}": ${width.error}`);
  if (!height.ok) return bad(`"${key}": ${height.error}`);
  return ok({ x: x.value, y: y.value, width: width.value, height: height.value });
}

export function optStringArray(args: Args, key: string, maxItems: number, maxLen = 64): Parsed<string[] | undefined> {
  const v = args[key];
  if (v === undefined || v === null) return ok(undefined);
  if (!Array.isArray(v) || v.length > maxItems || v.some((s) => typeof s !== 'string' || s.length === 0 || s.length > maxLen)) {
    return bad(`"${key}" must be an array of 1-${maxItems} non-empty strings.`);
  }
  return ok(v as string[]);
}
