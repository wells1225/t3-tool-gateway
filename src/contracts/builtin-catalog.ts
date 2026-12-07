/**
 * Authoritative definitions of the 5 static gateway MCP tools and the 7 built-in cross-OS tool packs.
 */
import type { McpToolDefinition, Platform, ToolDescriptor } from './types.ts';
import { unsafePackId, unsafeToolId } from './types.ts';

const ALL_PLATFORMS: readonly Platform[] = ['win32', 'darwin', 'linux'];

export const GATEWAY_MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: 'tool_search',
    description:
      'Search the on-demand backend tool catalog (screen recording, screenshots, OS desktop control, OCR, window management, clipboard, notifications, media editing, and lazy external MCP servers). Always call this first to discover tool IDs before describing or calling them.',
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Natural-language keywords describing the capability needed (e.g. "screen recording", "screenshot", "click window", "ocr", "clipboard").',
        },
        category: {
          type: 'string',
          enum: ['screen', 'desktop', 'window', 'ocr', 'clipboard', 'media', 'notify', 'terminal', 'browser', 'external-mcp'],
          description: 'Optional category filter.',
        },
        riskMax: {
          type: 'string',
          enum: ['read-only', 'screen-read', 'write', 'screen-record', 'input-control', 'destructive'],
          description: 'Optional maximum risk tier filter.',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 25,
          description: 'Maximum results to return (default 8).',
        },
      },
      required: ['query'],
      additionalProperties: false,
    },
  },
  {
    name: 'tool_describe',
    description:
      'Fetch the full JSON input schema, risk tier, permissions, and examples for one discovered backend tool ID. Call this before tool_call when you need exact parameter names.',
    inputSchema: {
      type: 'object',
      properties: {
        toolId: {
          type: 'string',
          description: 'Exact tool ID returned by tool_search (e.g. "screen.screenshot", "screen.record_start").',
        },
      },
      required: ['toolId'],
      additionalProperties: false,
    },
  },
  {
    name: 'tool_call',
    description:
      'Execute a backend tool by ID through the gateway policy engine and lazy process supervisor. Large outputs spill to local artifact files and return a summary plus file path. Gated tools may prompt for approval when the approval switch is ON.',
    inputSchema: {
      type: 'object',
      properties: {
        toolId: {
          type: 'string',
          description: 'Exact tool ID to invoke.',
        },
        args: {
          type: 'object',
          description: 'Arguments matching tool_describe inputSchema.',
        },
        reason: {
          type: 'string',
          description: 'Short explanation shown in the approval card and audit log when a gated tool runs.',
        },
        timeoutMs: {
          type: 'integer',
          minimum: 1000,
          maximum: 300000,
          description: 'Optional per-call execution timeout in milliseconds.',
        },
      },
      required: ['toolId'],
      additionalProperties: false,
    },
  },
  {
    name: 'tool_request',
    description:
      'Request a timed session lease for a gated tool pack (such as screen, desktop, window, or an external MCP pack) so multiple calls in that pack do not re-prompt individually.',
    inputSchema: {
      type: 'object',
      properties: {
        packId: {
          type: 'string',
          description: 'Pack ID to request access to (e.g. "screen", "desktop", "window", "repo-warden").',
        },
        reason: {
          type: 'string',
          description: 'Why this session needs the pack.',
        },
        durationMinutes: {
          type: 'integer',
          minimum: 1,
          maximum: 240,
          description: 'Requested lease duration in minutes (default 15).',
        },
      },
      required: ['packId', 'reason'],
      additionalProperties: false,
    },
  },
  {
    name: 'tool_status',
    description:
      'Inspect gateway health, approval switch mode (risk-tiered vs auto-allow-guarded), OS tool capabilities (ffmpeg, OCR, desktop drivers), active leases, and lazy external MCP servers.',
    inputSchema: {
      type: 'object',
      properties: {
        includeCapabilities: {
          type: 'boolean',
          description: 'Include OS binary/driver availability checks (default true).',
        },
      },
      additionalProperties: false,
    },
  },
];

export const BUILTIN_TOOL_DESCRIPTORS: readonly ToolDescriptor[] = [
  // --- Pack: screen ---
  {
    id: unsafeToolId('screen.displays'),
    packId: unsafePackId('screen'),
    name: 'List displays',
    summary: 'List connected monitors with dimensions, scale factor, bounds, and primary display flag.',
    keywords: ['monitor', 'display', 'screen', 'resolution', 'dpi', 'multi-monitor', 'bounds'],
    category: 'screen',
    risk: 'read-only',
    platforms: ALL_PLATFORMS,
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    examples: ['{}'],
    backend: { kind: 'builtin', adapterId: 'screen.displays' },
  },
  {
    id: unsafeToolId('screen.screenshot'),
    packId: unsafePackId('screen'),
    name: 'Capture screenshot',
    summary: 'Capture a display or specific non-private window to a local PNG artifact and return its path and dimensions.',
    keywords: ['screenshot', 'capture', 'screen', 'snap', 'png', 'image', 'visual', 'display', 'window'],
    category: 'screen',
    risk: 'screen-read',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['Screen Recording (macOS)'],
    inputSchema: {
      type: 'object',
      properties: {
        displayIndex: { type: 'integer', minimum: 0, description: '0-based monitor index (default 0 / primary).' },
        windowTitle: { type: 'string', description: 'Optional substring of a specific non-private window title to capture.' },
        region: {
          type: 'object',
          properties: {
            x: { type: 'integer' },
            y: { type: 'integer' },
            width: { type: 'integer', minimum: 1 },
            height: { type: 'integer', minimum: 1 },
          },
          required: ['x', 'y', 'width', 'height'],
          additionalProperties: false,
        },
      },
      additionalProperties: false,
    },
    examples: ['{}', '{"displayIndex":0}', '{"windowTitle":"Chrome"}'],
    backend: { kind: 'builtin', adapterId: 'screen.screenshot' },
  },
  {
    id: unsafeToolId('screen.record_start'),
    packId: unsafePackId('screen'),
    name: 'Start screen recording',
    summary: 'Start recording the desktop screen to an MP4 video file using native OS capture or ffmpeg.',
    keywords: ['record', 'recording', 'screen record', 'video', 'mp4', 'bug repro', 'capture video', 'screencast'],
    category: 'screen',
    risk: 'screen-record',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['Screen Recording (macOS)', 'ffmpeg on PATH'],
    inputSchema: {
      type: 'object',
      properties: {
        displayIndex: { type: 'integer', minimum: 0, description: '0-based monitor index (default 0).' },
        fps: { type: 'integer', minimum: 5, maximum: 60, description: 'Frames per second (default 20).' },
        maxDurationSeconds: { type: 'integer', minimum: 3, maximum: 600, description: 'Automatic stop safety limit in seconds (default 120).' },
        label: { type: 'string', description: 'Short alphanumeric label for the output filename.' },
      },
      additionalProperties: false,
    },
    examples: ['{"fps":20,"maxDurationSeconds":60,"label":"login-repro"}'],
    backend: { kind: 'builtin', adapterId: 'screen.record_start' },
  },
  {
    id: unsafeToolId('screen.record_stop'),
    packId: unsafePackId('screen'),
    name: 'Stop screen recording',
    summary: 'Stop an active screen recording, finalize the MP4 video file, and optionally extract PNG keyframes for visual inspection.',
    keywords: ['stop recording', 'finish recording', 'screen record', 'video', 'keyframes', 'mp4'],
    category: 'screen',
    risk: 'screen-record',
    platforms: ALL_PLATFORMS,
    inputSchema: {
      type: 'object',
      properties: {
        recordingId: { type: 'string', description: 'Recording ID returned by screen.record_start (omit to stop the latest active recording).' },
        extractKeyframes: { type: 'integer', minimum: 0, maximum: 12, description: 'Number of PNG keyframes to extract for quick inspection (default 4).' },
      },
      additionalProperties: false,
    },
    examples: ['{"extractKeyframes":4}'],
    backend: { kind: 'builtin', adapterId: 'screen.record_stop' },
  },
  {
    id: unsafeToolId('screen.record_status'),
    packId: unsafePackId('screen'),
    name: 'Screen recording status',
    summary: 'List currently active screen recordings, elapsed seconds, and output file paths.',
    keywords: ['recording status', 'active recordings', 'screen record'],
    category: 'screen',
    risk: 'read-only',
    platforms: ALL_PLATFORMS,
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    examples: ['{}'],
    backend: { kind: 'builtin', adapterId: 'screen.record_status' },
  },

  // --- Pack: window ---
  {
    id: unsafeToolId('window.list'),
    packId: unsafePackId('window'),
    name: 'List open windows',
    summary: 'List visible desktop windows with app/process name, PID, title, and pixel bounds while excluding private apps.',
    keywords: ['window', 'windows', 'list apps', 'open apps', 'foreground', 'bounds', 'pid', 'desktop'],
    category: 'window',
    risk: 'read-only',
    platforms: ALL_PLATFORMS,
    inputSchema: {
      type: 'object',
      properties: {
        filter: { type: 'string', description: 'Optional case-insensitive substring filter over title or process name.' },
      },
      additionalProperties: false,
    },
    examples: ['{}', '{"filter":"Code"}'],
    backend: { kind: 'builtin', adapterId: 'window.list' },
  },
  {
    id: unsafeToolId('window.focus'),
    packId: unsafePackId('window'),
    name: 'Focus window',
    summary: 'Bring a non-private application window to the foreground by PID or title substring.',
    keywords: ['focus', 'activate', 'bring to front', 'switch window', 'window'],
    category: 'window',
    risk: 'input-control',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['Accessibility (macOS)'],
    inputSchema: {
      type: 'object',
      properties: {
        pid: { type: 'integer', minimum: 1, description: 'Process ID of the target window.' },
        titleContains: { type: 'string', description: 'Case-insensitive substring of the window title.' },
      },
      additionalProperties: false,
    },
    examples: ['{"titleContains":"Notepad"}'],
    backend: { kind: 'builtin', adapterId: 'window.focus' },
  },
  {
    id: unsafeToolId('window.move_resize'),
    packId: unsafePackId('window'),
    name: 'Move or resize window',
    summary: 'Move and resize a non-private window to explicit screen coordinates and dimensions.',
    keywords: ['move window', 'resize window', 'tile', 'position', 'bounds', 'arrange'],
    category: 'window',
    risk: 'input-control',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['Accessibility (macOS)'],
    inputSchema: {
      type: 'object',
      properties: {
        pid: { type: 'integer', minimum: 1 },
        titleContains: { type: 'string' },
        x: { type: 'integer' },
        y: { type: 'integer' },
        width: { type: 'integer', minimum: 100 },
        height: { type: 'integer', minimum: 100 },
      },
      required: ['x', 'y', 'width', 'height'],
      additionalProperties: false,
    },
    examples: ['{"titleContains":"Chrome","x":0,"y":0,"width":1280,"height":800}'],
    backend: { kind: 'builtin', adapterId: 'window.move_resize' },
  },
  {
    id: unsafeToolId('window.launch_app'),
    packId: unsafePackId('window'),
    name: 'Launch application',
    summary: 'Open a local desktop application by name or executable while blocking private credential apps.',
    keywords: ['open app', 'launch', 'start app', 'application'],
    category: 'window',
    risk: 'input-control',
    platforms: ALL_PLATFORMS,
    inputSchema: {
      type: 'object',
      properties: {
        app: { type: 'string', description: 'Application name (e.g. "Calculator", "Safari", "notepad.exe").' },
      },
      required: ['app'],
      additionalProperties: false,
    },
    examples: ['{"app":"notepad.exe"}'],
    backend: { kind: 'builtin', adapterId: 'window.launch_app' },
  },

  // --- Pack: ocr ---
  {
    id: unsafeToolId('ocr.extract'),
    packId: unsafePackId('ocr'),
    name: 'Local OCR on image',
    summary: 'Extract text from a local PNG or JPG image offline using Windows WinRT OCR, macOS Apple Vision, or Linux Tesseract.',
    keywords: ['ocr', 'read text', 'image text', 'vision', 'extract text', 'stack trace', 'screenshot text'],
    category: 'ocr',
    risk: 'read-only',
    platforms: ALL_PLATFORMS,
    inputSchema: {
      type: 'object',
      properties: {
        imagePath: { type: 'string', description: 'Absolute path to a local PNG or JPG image.' },
      },
      required: ['imagePath'],
      additionalProperties: false,
    },
    examples: ['{"imagePath":"C:/path/to/screenshot.png"}'],
    backend: { kind: 'builtin', adapterId: 'ocr.extract' },
  },
  {
    id: unsafeToolId('ocr.capture_and_read'),
    packId: unsafePackId('ocr'),
    name: 'Screenshot and OCR',
    summary: 'Capture a display or window screenshot and immediately run offline OCR to return both text and the PNG path.',
    keywords: ['ocr', 'read screen', 'screen text', 'capture and read', 'error message'],
    category: 'ocr',
    risk: 'screen-read',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['Screen Recording (macOS)'],
    inputSchema: {
      type: 'object',
      properties: {
        displayIndex: { type: 'integer', minimum: 0 },
        windowTitle: { type: 'string' },
      },
      additionalProperties: false,
    },
    examples: ['{}', '{"windowTitle":"Terminal"}'],
    backend: { kind: 'builtin', adapterId: 'ocr.capture_and_read' },
  },

  // --- Pack: clipboard ---
  {
    id: unsafeToolId('clipboard.read'),
    packId: unsafePackId('clipboard'),
    name: 'Read clipboard (redacted)',
    summary: 'Read plain text from the OS clipboard while refusing concealed password-manager items and redacting secret patterns.',
    keywords: ['clipboard', 'paste', 'copy', 'copied text', 'stack trace'],
    category: 'clipboard',
    risk: 'screen-read',
    platforms: ALL_PLATFORMS,
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    examples: ['{}'],
    backend: { kind: 'builtin', adapterId: 'clipboard.read' },
  },
  {
    id: unsafeToolId('clipboard.write'),
    packId: unsafePackId('clipboard'),
    name: 'Write clipboard',
    summary: 'Copy plain text onto the local OS clipboard safely via stdin without shell interpolation.',
    keywords: ['clipboard', 'copy to clipboard', 'set clipboard'],
    category: 'clipboard',
    risk: 'write',
    platforms: ALL_PLATFORMS,
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Text to place on the clipboard.' },
      },
      required: ['text'],
      additionalProperties: false,
    },
    examples: ['{"text":"hello world"}'],
    backend: { kind: 'builtin', adapterId: 'clipboard.write' },
  },

  // --- Pack: notify ---
  {
    id: unsafeToolId('notify.send'),
    packId: unsafePackId('notify'),
    name: 'Send desktop notification',
    summary: 'Display a native desktop notification on Windows, macOS, or Linux.',
    keywords: ['notify', 'notification', 'toast', 'alert', 'ping', 'done'],
    category: 'notify',
    risk: 'write',
    platforms: ALL_PLATFORMS,
    inputSchema: {
      type: 'object',
      properties: {
        title: { type: 'string', description: 'Notification title.' },
        message: { type: 'string', description: 'Notification body text.' },
      },
      required: ['title', 'message'],
      additionalProperties: false,
    },
    examples: ['{"title":"Build Complete","message":"All checks passed."}'],
    backend: { kind: 'builtin', adapterId: 'notify.send' },
  },

  // --- Pack: media ---
  {
    id: unsafeToolId('media.keyframes'),
    packId: unsafePackId('media'),
    name: 'Extract video keyframes',
    summary: 'Extract evenly spaced PNG frames from a local MP4/WebM/MOV video using ffmpeg so agents can visually inspect recordings.',
    keywords: ['video', 'keyframes', 'frames', 'ffmpeg', 'inspect recording', 'mp4', 'png'],
    category: 'media',
    risk: 'read-only',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['ffmpeg on PATH'],
    inputSchema: {
      type: 'object',
      properties: {
        videoPath: { type: 'string', description: 'Absolute path to a local video file.' },
        count: { type: 'integer', minimum: 1, maximum: 12, description: 'Number of frames to extract (default 4).' },
      },
      required: ['videoPath'],
      additionalProperties: false,
    },
    examples: ['{"videoPath":"C:/path/to/recording.mp4","count":6}'],
    backend: { kind: 'builtin', adapterId: 'media.keyframes' },
  },
  {
    id: unsafeToolId('media.clip'),
    packId: unsafePackId('media'),
    name: 'Trim or convert media clip',
    summary: 'Trim a local video recording by start time and duration and export as MP4 or GIF using ffmpeg.',
    keywords: ['trim', 'clip', 'gif', 'mp4', 'ffmpeg', 'convert', 'video edit'],
    category: 'media',
    risk: 'write',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['ffmpeg on PATH'],
    inputSchema: {
      type: 'object',
      properties: {
        videoPath: { type: 'string' },
        startSeconds: { type: 'number', minimum: 0 },
        durationSeconds: { type: 'number', minimum: 0.5, maximum: 180 },
        format: { type: 'string', enum: ['mp4', 'gif'] },
      },
      required: ['videoPath', 'format'],
      additionalProperties: false,
    },
    examples: ['{"videoPath":"C:/path/to/recording.mp4","startSeconds":2,"durationSeconds":8,"format":"gif"}'],
    backend: { kind: 'builtin', adapterId: 'media.clip' },
  },

  // --- Pack: desktop ---
  {
    id: unsafeToolId('desktop.capabilities'),
    packId: unsafePackId('desktop'),
    name: 'Desktop driver capabilities',
    summary: 'Inspect available desktop control drivers on this machine (Windows UIA, cua-driver, Terminator, Peekaboo, accessibility permissions).',
    keywords: ['desktop', 'computer use', 'cua', 'peekaboo', 'terminator', 'accessibility', 'control pc', 'control mac', 'control linux'],
    category: 'desktop',
    risk: 'read-only',
    platforms: ALL_PLATFORMS,
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    examples: ['{}'],
    backend: { kind: 'builtin', adapterId: 'desktop.capabilities' },
  },
  {
    id: unsafeToolId('desktop.snapshot_tree'),
    packId: unsafePackId('desktop'),
    name: 'Inspect window accessibility tree',
    summary: 'Read a bounded UI accessibility tree (controls, names, roles, bounds) for one targeted non-private window.',
    keywords: ['accessibility', 'ui tree', 'inspect ui', 'elements', 'buttons', 'desktop', 'computer use', 'uia'],
    category: 'desktop',
    risk: 'screen-read',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['Accessibility (macOS)'],
    inputSchema: {
      type: 'object',
      properties: {
        pid: { type: 'integer', minimum: 1 },
        titleContains: { type: 'string', description: 'Window title substring to inspect (locks to one window to avoid token spikes).' },
        maxDepth: { type: 'integer', minimum: 1, maximum: 8, description: 'Tree traversal depth cap (default 4).' },
        maxNodes: { type: 'integer', minimum: 10, maximum: 250, description: 'Maximum UI elements to return (default 80).' },
      },
      additionalProperties: false,
    },
    examples: ['{"titleContains":"Notepad","maxDepth":4,"maxNodes":60}'],
    backend: { kind: 'builtin', adapterId: 'desktop.snapshot_tree' },
  },
  {
    id: unsafeToolId('desktop.click'),
    packId: unsafePackId('desktop'),
    name: 'Click desktop point or window',
    summary: 'Click a screen or window coordinate using the configured desktop driver while refusing private apps.',
    keywords: ['click', 'mouse', 'computer use', 'desktop control', 'press button', 'gui'],
    category: 'desktop',
    risk: 'input-control',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['Accessibility / PostEvent (macOS)', 'Desktop input permission'],
    inputSchema: {
      type: 'object',
      properties: {
        x: { type: 'integer' },
        y: { type: 'integer' },
        button: { type: 'string', enum: ['left', 'right', 'middle'] },
        clickCount: { type: 'integer', minimum: 1, maximum: 3 },
        windowTitle: { type: 'string', description: 'Optional target window title to verify before clicking.' },
      },
      required: ['x', 'y'],
      additionalProperties: false,
    },
    examples: ['{"x":420,"y":310,"button":"left","clickCount":1}'],
    backend: { kind: 'builtin', adapterId: 'desktop.click' },
  },
  {
    id: unsafeToolId('desktop.type'),
    packId: unsafePackId('desktop'),
    name: 'Type text into desktop app',
    summary: 'Send grapheme-safe Unicode text input to the active non-private desktop control (typed text is never logged).',
    keywords: ['type', 'keyboard', 'input text', 'desktop control', 'computer use'],
    category: 'desktop',
    risk: 'input-control',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['Accessibility / PostEvent (macOS)'],
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Literal text to type.' },
        windowTitle: { type: 'string', description: 'Optional window title to focus and verify first.' },
      },
      required: ['text'],
      additionalProperties: false,
    },
    examples: ['{"text":"npm test"}'],
    backend: { kind: 'builtin', adapterId: 'desktop.type' },
  },
  {
    id: unsafeToolId('desktop.hotkey'),
    packId: unsafePackId('desktop'),
    name: 'Send keyboard shortcut',
    summary: 'Press and cleanly release a keyboard shortcut combination (e.g. Ctrl+S, Alt+Tab, Cmd+L) on the active non-private window.',
    keywords: ['hotkey', 'shortcut', 'key combo', 'keyboard', 'press key', 'desktop control'],
    category: 'desktop',
    risk: 'input-control',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['Accessibility / PostEvent (macOS)'],
    inputSchema: {
      type: 'object',
      properties: {
        keys: {
          type: 'array',
          items: { type: 'string' },
          minItems: 1,
          maxItems: 4,
          description: 'Keys to press together (e.g. ["Control", "s"] or ["Enter"]).',
        },
        windowTitle: { type: 'string' },
      },
      required: ['keys'],
      additionalProperties: false,
    },
    examples: ['{"keys":["Control","s"]}'],
    backend: { kind: 'builtin', adapterId: 'desktop.hotkey' },
  },
  {
    id: unsafeToolId('desktop.scroll'),
    packId: unsafePackId('desktop'),
    name: 'Scroll desktop window',
    summary: 'Send a vertical or horizontal mouse wheel scroll event at the given coordinates.',
    keywords: ['scroll', 'wheel', 'desktop control', 'computer use'],
    category: 'desktop',
    risk: 'input-control',
    platforms: ALL_PLATFORMS,
    requiresPermissions: ['Accessibility / PostEvent (macOS)'],
    inputSchema: {
      type: 'object',
      properties: {
        x: { type: 'integer' },
        y: { type: 'integer' },
        deltaY: { type: 'integer', description: 'Positive scrolls down, negative scrolls up.' },
        deltaX: { type: 'integer', description: 'Positive scrolls right, negative scrolls left.' },
      },
      required: ['deltaY'],
      additionalProperties: false,
    },
    examples: ['{"deltaY":300}'],
    backend: { kind: 'builtin', adapterId: 'desktop.scroll' },
  },
];
