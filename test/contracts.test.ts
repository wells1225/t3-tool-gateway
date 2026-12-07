import assert from 'node:assert/strict';
import test from 'node:test';
import {
  BUILTIN_TOOL_DESCRIPTORS,
  GATEWAY_MCP_TOOLS,
  compareRisk,
  parsePackId,
  parseToolId,
} from '../src/contracts/index.ts';

test('static gateway MCP surface exposes exactly 5 compact tools under token budget', () => {
  assert.equal(GATEWAY_MCP_TOOLS.length, 5);
  assert.deepEqual(
    GATEWAY_MCP_TOOLS.map((t) => t.name),
    ['tool_search', 'tool_describe', 'tool_call', 'tool_request', 'tool_status'],
  );
  const serialized = JSON.stringify(GATEWAY_MCP_TOOLS);
  // Rough 4 chars/token check: keep static tool schema well under 1200 tokens (~4800 chars)
  assert.ok(serialized.length < 4800, `Gateway tool schemas too large: ${serialized.length} chars`);
});

test('all built-in tool descriptors have unique valid IDs and matching pack prefixes', () => {
  const seen = new Set<string>();
  for (const tool of BUILTIN_TOOL_DESCRIPTORS) {
    assert.ok(parseToolId(tool.id), `Invalid toolId: ${tool.id}`);
    assert.ok(parsePackId(tool.packId), `Invalid packId: ${tool.packId}`);
    assert.ok(tool.id.startsWith(`${tool.packId}.`), `Tool ${tool.id} does not start with ${tool.packId}.`);
    assert.ok(!seen.has(tool.id), `Duplicate toolId: ${tool.id}`);
    seen.add(tool.id);
    assert.ok(tool.summary.length >= 10 && tool.summary.length <= 220);
    assert.ok(tool.keywords.length >= 2);
  }
});

test('compareRisk orders read-only lowest and destructive highest', () => {
  assert.ok(compareRisk('read-only', 'screen-read') < 0);
  assert.ok(compareRisk('screen-read', 'write') < 0);
  assert.ok(compareRisk('write', 'screen-record') < 0);
  assert.ok(compareRisk('screen-record', 'input-control') < 0);
  assert.ok(compareRisk('input-control', 'destructive') < 0);
  assert.equal(compareRisk('write', 'write'), 0);
});
