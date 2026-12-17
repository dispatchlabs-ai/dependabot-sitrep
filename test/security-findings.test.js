import test from 'node:test';
import assert from 'node:assert/strict';
import { compareFindingPriority, findingCounts, knownCount, openFindings } from '../public/security-findings.js';

const counts = ({ high = 0, low = 0, unrated = 0 } = {}) => ({ total: high + low + unrated, critical: 0, high, medium: 0, low });
const repository = (dependabot, codeql) => ({
  scanState: dependabot ? 'complete' : 'disabled', counts: dependabot,
  codeql: { state: codeql ? 'complete' : 'unavailable', counts: codeql },
});

test('combined totals preserve available findings and the selected lens scopes counts', () => {
  const repos = [repository(counts({ high: 2 }), counts({ unrated: 1 })), repository(null, counts({ low: 3 }))];
  const combined = findingCounts(repos);
  assert.equal(combined.partial, true);
  assert.equal(knownCount(combined), 6);
  assert.deepEqual(combined.totals, { dependabot: 2, codeql: 4 });
  assert.equal(knownCount(combined, 'high'), 2);
  assert.equal(knownCount(combined, 'critical'), null);
  assert.equal(knownCount(findingCounts(repos, 'dependabot')), 2);
  assert.equal(knownCount(findingCounts(repos, 'codeql')), 4);
  assert.equal(knownCount(findingCounts(repos, 'codeql'), 'critical'), 0);
});

test('only successful reads of every selected source can verify a zero', () => {
  const readableDependabot = repository(counts(), null);
  assert.equal(knownCount(findingCounts([readableDependabot], 'dependabot')), 0);
  assert.equal(knownCount(findingCounts([readableDependabot], 'codeql')), null);
  assert.equal(knownCount(findingCounts([readableDependabot])), null);
  assert.equal(knownCount(findingCounts([repository(counts(), counts())])), 0);
  assert.equal(knownCount(findingCounts([])), null);
});

test('priority ranks higher severity first and puts observed findings above missing results', () => {
  const rows = [
    ['missing', repository(null, null)],
    ['verified zero', repository(counts(), counts())],
    ['low', repository(null, counts({ low: 4 }))],
    ['high', repository(counts({ high: 1 }), null)],
  ].map(([name, repo]) => ({ name, findings: findingCounts([repo]) }));
  const order = direction => [...rows].sort((a, b) => compareFindingPriority(a.findings, b.findings, direction)).map(row => row.name);
  assert.deepEqual(order(-1), ['high', 'low', 'verified zero', 'missing']);
  assert.deepEqual(order(1), ['verified zero', 'low', 'high', 'missing']);
});

test('the detail list sorts by severity and keeps matching alert numbers separate by source', () => {
  const findings = openFindings({
    alerts: [{ number: 1, severity: 'low' }],
    codeql: { alerts: [{ number: 1, severity: 'high' }, { number: 2, severity: 'unknown' }] },
  });
  assert.deepEqual(findings.map(({ source, number }) => [source, number]), [['codeql', 1], ['dependabot', 1], ['codeql', 2]]);
});
