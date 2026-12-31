import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../src/graph.html', import.meta.url), 'utf8');
const start = html.indexOf('function formatLogMessage(');
const end = html.indexOf('function short(', start);
assert(start >= 0 && end > start);
const format = runInNewContext(html.slice(start, end) + '\nformatLogMessage');

test('preserves actual multiline evidence without reconstructing it', () => {
  const message = 'Connected processes {\n    "example" = {\n        "Process ID" = 241;\n    };\n}';
  assert.equal(format(message).text, message);
  assert.equal(format(message).inferred, false);
});

test('recovers flattened indentation without doubling existing spaces', () => {
  const message = 'Connected processes { | �    "example" = { | �        "Process ID" = 241; | �    }; | �}';
  const result = format(message);
  assert.equal(result.text, 'Connected processes {\n    "example" = {\n        "Process ID" = 241;\n    };\n    }');
  assert.equal(result.inferred, true);
});

test('does not rewrite replacement characters in unrelated messages', () => {
  const message = 'Other log | �    value';
  assert.equal(format(message).text, message);
  assert.equal(format(message).inferred, false);
});

test('handles markers without explicit spacing', () => {
  assert.equal(format('Connected processes { | ��value').text, 'Connected processes {\n        value');
});
