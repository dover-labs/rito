// SPDX-License-Identifier: Apache-2.0
// Opt-in plug-and-play adapter filter helper.
// By default all built-in nested adapters are discoverable on demand; operators may
// restrict active adapters with DOVER_RAILS_ENABLED_<CATEGORY>=id1,id2 (or disable with "none").

export function filterEnabledAdapters(category, adapterMap) {
  const envKey = `DOVER_RAILS_ENABLED_${String(category).toUpperCase()}`;
  const raw = process.env[envKey];
  if (raw === undefined || raw.trim() === '' || raw.trim() === '*') {
    return adapterMap;
  }
  if (raw.trim().toLowerCase() === 'none') {
    return Object.freeze({});
  }
  const allow = new Set(
    raw
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
  const filtered = {};
  for (const [k, v] of Object.entries(adapterMap)) {
    if (allow.has(k.toLowerCase())) filtered[k] = v;
  }
  return Object.freeze(filtered);
}
