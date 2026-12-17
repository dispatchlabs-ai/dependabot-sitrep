export const severities = ['critical', 'high', 'medium', 'low'];
export const sources = { dependabot: 'Dependabot', codeql: 'CodeQL' };
const countKeys = [...severities, 'total'];

export function sourceCounts(repo, source) {
  if (source === 'codeql') return repo.codeql?.state === 'complete' ? repo.codeql.counts : null;
  return repo.scanState === 'complete' ? repo.counts : null;
}

export function findingCounts(repositories, source = 'all') {
  const selected = source === 'all' ? Object.keys(sources) : [source];
  const counts = Object.fromEntries(countKeys.map(key => [key, 0]));
  const totals = Object.fromEntries(selected.map(key => [key, null]));
  let complete = 0;
  for (const repo of repositories) {
    let read = 0;
    for (const key of selected) {
      const result = sourceCounts(repo, key);
      if (!result) continue;
      read++;
      totals[key] = (totals[key] ?? 0) + result.total;
      for (const field of countKeys) counts[field] += result[field];
    }
    if (read === selected.length) complete++;
  }
  return {
    counts, totals, complete,
    readable: Object.values(totals).some(total => total !== null),
    partial: complete < repositories.length,
  };
}

// A partial scan can establish that findings exist, but cannot verify a zero.
export function knownCount(findings, key = 'total') {
  return findings.readable && (!findings.partial || findings.counts[key] > 0) ? findings.counts[key] : null;
}

// Missing totals stay last, even when sorting lowest severity first.
export function compareFindingPriority(a, b, direction = -1) {
  const aMissing = knownCount(a) === null, bMissing = knownCount(b) === null;
  if (aMissing || bMissing) return Number(aMissing) - Number(bMissing);
  for (const key of countKeys) {
    const difference = a.counts[key] - b.counts[key];
    if (difference) return direction * difference;
  }
  return Number(a.partial) - Number(b.partial);
}

export function openFindings(repo) {
  const rank = severity => severities.includes(severity) ? severities.indexOf(severity) : severities.length;
  return [
    ...repo.alerts.map(alert => ({ ...alert, source: 'dependabot' })),
    ...repo.codeql.alerts.map(alert => ({ ...alert, source: 'codeql' })),
  ].sort((a, b) => rank(a.severity) - rank(b.severity));
}
