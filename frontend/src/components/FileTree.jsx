import { useMemo, useState } from 'react';
import { bytes, plural } from '../lib/format.js';
import { Button, cx } from './ui.jsx';

const ROW = 36;
const STEP = 20;
const GROUP_ABOVE = 24; // with more files than this, runs of unchanged files share one row
const MAX_ROWS = 60;

// One row per file of the uploaded app, in the order the Merkle tree hashes them.
function buildRows(files, comparison) {
  const changes = new Map();
  for (const kind of ['modified', 'added', 'signature_files_changed']) {
    for (const c of comparison[kind] || []) changes.set(c.path, { ...c, state: kind === 'signature_files_changed' ? 'signature' : kind });
  }
  const rows = files.map((f) => ({ path: f.path, size: f.size, state: 'same', ...changes.get(f.path) }));
  if (rows.length <= GROUP_ABOVE) return rows;
  const grouped = [];
  let run = [];
  const flush = () => {
    if (run.length > 2) grouped.push({ path: null, count: run.length, state: 'same' });
    else grouped.push(...run);
    run = [];
  };
  for (const r of rows) {
    if (r.state === 'same') run.push(r);
    else { flush(); grouped.push(r); }
  }
  flush();
  return grouped;
}

// 2: content changed. 1: only signature files differ (re-signed). 0: identical.
const WEIGHT = { modified: 2, added: 2, signature: 1 };

// Pair neighbours level by level, as core/merkle.py does: a node without a partner moves up unchanged.
function buildLevels(rows) {
  let level = rows.map((r, i) => ({ y: i * ROW + ROW / 2, hit: WEIGHT[r.state] || 0 }));
  const levels = [level];
  while (level.length > 1) {
    const up = [];
    for (let i = 0; i < level.length; i += 2) {
      const [a, b] = [level[i], level[i + 1]];
      up.push(b ? { y: (a.y + b.y) / 2, hit: Math.max(a.hit, b.hit) } : { ...a });
      a.parent = up[up.length - 1];
      if (b) b.parent = up[up.length - 1];
    }
    levels.push(up);
    level = up;
  }
  return levels;
}

function Lines({ rows, missing }) {
  const levels = useMemo(() => buildLevels(rows), [rows]);
  const width = levels.length * STEP + 8;
  const x = (depth) => width - depth * STEP;
  const paths = ['', '', ''];
  levels.forEach((level, depth) => level.forEach((n) => {
    if (n.parent) paths[n.hit] += `M${x(depth)} ${n.y}H${x(depth + 1)}V${n.parent.y}`;
  }));
  const top = levels[levels.length - 1][0];
  // A file missing from this app has no leaf to draw a line from, but it changes the root too.
  const root = { y: top.y, hit: Math.max(top.hit, missing) };
  const rx = x(levels.length - 1);
  return (
    <svg width={width} height={rows.length * ROW} className="shrink-0" role="img"
      aria-label={['All files lead to the trusted root fingerprint', 'Only signature files lead to a different root fingerprint',
        'Changed files lead to a different root fingerprint'][root.hit]}>
      <path d={paths[0]} fill="none" className="stroke-line-strong" strokeWidth="1.25" />
      <path d={paths[1]} fill="none" className="stroke-ink-3" strokeWidth="1.75" />
      <path d={paths[2]} fill="none" className="stroke-bad" strokeWidth="1.75" />
      <rect x={rx - 7} y={root.y - 7} width="14" height="14" rx="2" className={['fill-good', 'fill-ink-3', 'fill-bad'][root.hit]} />
    </svg>
  );
}

const STATE = {
  modified: ['text-bad', 'Changed'], added: ['text-bad', 'Added'], deleted: ['text-bad', 'Removed'],
  signature: ['text-ink-3', 'Signature file'], same: ['text-ink-3', ''],
};

function sizeText(r) {
  if (r.state === 'modified') {
    return r.baseline_size === r.current_size ? `${bytes(r.current_size)}, same size` : `${bytes(r.baseline_size)} to ${bytes(r.current_size)}`;
  }
  return bytes(r.current_size ?? r.baseline_size ?? r.size);
}

function Row({ r, selected, onSelect }) {
  const [tone, word] = STATE[r.state];
  const changed = r.state !== 'same' && r.state !== 'signature';
  const Tag = onSelect && changed ? 'button' : 'div';
  return (
    <Tag type={Tag === 'button' ? 'button' : undefined} onClick={Tag === 'button' ? () => onSelect(r.path) : undefined}
      aria-pressed={Tag === 'button' ? selected : undefined} style={{ height: ROW }}
      className={cx('flex w-full items-center gap-4 rounded-md px-2 text-left', Tag === 'button' && 'transition-colors hover:bg-sunk', selected && 'bg-sunk')}>
      {r.path === null
        ? <span className="text-ink-3">{plural(r.count, 'unchanged file')}</span>
        : <span title={r.path} className={cx('min-w-0 flex-1 truncate font-mono text-[13px]', changed ? 'font-medium text-ink' : 'text-ink-2', r.state === 'deleted' && 'line-through')}>{r.path}</span>}
      {word && <span className={cx('shrink-0 text-[13px]', tone)}>{word}</span>}
      {r.path !== null && <span className="hidden w-40 shrink-0 text-right font-mono text-[13px] tabular-nums text-ink-3 sm:block">{sizeText(r)}</span>}
    </Tag>
  );
}

// The uploaded app's files joined into one root. A red line runs from every changed file to the root.
export default function FileTree({ files, comparison, selected, onSelect }) {
  const all = useMemo(() => buildRows(files, comparison), [files, comparison]);
  const [expanded, setExpanded] = useState(false);
  const rows = expanded ? all : all.slice(0, MAX_ROWS);
  const deleted = (comparison.deleted || []).map((c) => ({ ...c, state: 'deleted' }));
  const unsigned = (comparison.signature_files_changed || []).filter((c) => c.change_type === 'deleted').map((c) => ({ ...c, state: 'signature' }));
  const missing = deleted.length ? 2 : Math.min(unsigned.length, 1);
  return (
    <div>
      {rows.length > 0 && (
        <div className="flex">
          <Lines rows={rows} missing={missing} />
          <div className="min-w-0 flex-1">
            {rows.map((r, i) => <Row key={r.path ?? `group-${i}`} r={r} selected={selected === r.path && r.path !== null} onSelect={onSelect} />)}
          </div>
        </div>
      )}
      {all.length > rows.length && (
        <Button variant="secondary" small className="mt-3" onClick={() => setExpanded(true)}>Show {all.length - rows.length} more</Button>
      )}
      {missing > 0 && (
        <div className="mt-4 border-t border-line pt-4">
          <p className="mb-1 px-2 text-ink-2">In the trusted version but missing here</p>
          {[...deleted, ...unsigned].map((r) => <Row key={r.path} r={r} selected={selected === r.path} onSelect={onSelect} />)}
        </div>
      )}
    </div>
  );
}
