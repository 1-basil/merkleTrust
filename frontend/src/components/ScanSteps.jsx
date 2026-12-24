import { AlertTriangle, Check, Loader2 } from 'lucide-react';
import { cx } from './ui.jsx';

// The four steps a person can follow, each backed by one or more pipeline engines.
const STEPS = [
  ['Fingerprint every part of the file', ['integrity']],
  ['Inspect structure, code and signature', ['static', 'tamper', 'dynamic', 'content']],
  ['Score the findings', ['score']],
  ['Sign and record the result', ['repository']],
];

const FINISHED = new Set(['ok', 'partial', 'failed', 'skipped']);

function stepState(engines, names, jobStatus) {
  const present = names.map((n) => engines?.[n]?.status).filter((s) => s && s !== 'skipped');
  if (present.includes('running')) return 'running';
  if (present.length && present.every((s) => FINISHED.has(s))) return present.includes('failed') ? 'failed' : 'done';
  if (jobStatus === 'done' || jobStatus === 'failed') return present.length ? 'failed' : 'done';
  return 'pending';
}

export default function ScanSteps({ scan }) {
  const states = STEPS.map(([, engines]) => stepState(scan?.engines, engines, scan?.status));
  // Between two engine updates nothing is marked running: show the first unfinished step.
  const next = states.indexOf('pending');
  if (next >= 0 && !states.includes('running') && scan && scan.status !== 'queued') states[next] = 'running';
  return (
    <ol className="space-y-3" aria-live="polite">
      {STEPS.map(([label], i) => {
        const st = states[i];
        return (
          <li key={label} className={cx('flex items-center gap-3 text-[15px]', st === 'pending' ? 'text-ink-3' : 'text-ink')}>
            <span className="grid size-5 place-items-center">
              {st === 'done' && <Check className="size-4 text-good" strokeWidth={2} aria-label="Done" />}
              {st === 'running' && <Loader2 className="size-4 animate-spin text-accent" strokeWidth={2} aria-label="Running" />}
              {st === 'failed' && <AlertTriangle className="size-4 text-warn" strokeWidth={1.5} aria-label="Finished with problems" />}
              {st === 'pending' && <span className="size-1.5 rounded-full bg-line-strong" />}
            </span>
            {label}
          </li>
        );
      })}
    </ol>
  );
}
