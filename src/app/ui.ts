export interface DashboardRenderOptions {
  readonly csrfToken: string;
  readonly nonce: string;
  readonly version: string;
}

export function renderDashboardHtml(opts: DashboardRenderOptions): string {
  return `<!doctype html><html><head><meta name="gateway-csrf" content="${opts.csrfToken}"><style nonce="${opts.nonce}"></style></head><body>T3 Tool Gateway ${opts.version}<script nonce="${opts.nonce}"></script></body></html>`;
}
