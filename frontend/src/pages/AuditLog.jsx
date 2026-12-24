import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown } from 'lucide-react';
import { Barcode, Button, ErrorBox, Hash, Notice, PageHeader, Panel, Spinner, cx } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { TONES, dateTime, plural, saveJson } from '../lib/format.js';

const PAGE = 50;

const LABELS = {
  GENESIS: 'Log started', APK_UPLOADED: 'File uploaded', ANALYSIS_COMPLETED: 'File checked and sealed',
  INTEGRITY_ALERT: 'File differs from its trusted version', BASELINE_ENROLLED: 'Trusted version added',
  BASELINE_APPROVED: 'Trusted version approved', BASELINE_REJECTED: 'Trusted version rejected', BASELINE_REVOKED: 'Trusted version revoked',
  REPORT_VERIFIED: 'Report verified', CHAIN_VERIFIED: 'Log verified', USER_LOGIN: 'Signed in', LOGIN_FAILED: 'Sign-in failed',
};
const NOTABLE = { INTEGRITY_ALERT: 'bad', LOGIN_FAILED: 'warn', BASELINE_REVOKED: 'warn' };

function about(p) {
  return p.filename || p.package_name || (p.username && `as ${p.username}`) || '';
}

function Entry({ entry }) {
  const [open, setOpen] = useState(false);
  const valid = entry.verification?.valid !== false;
  const scanId = entry.payload.scan_id || entry.payload.job_id;
  return (
    <li className={cx(!valid && 'bg-bad-wash')}>
      <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open}
        className="grid w-full grid-cols-[40px_1fr_auto] items-center gap-x-4 px-4 py-3 text-left transition-colors hover:bg-page md:grid-cols-[48px_minmax(0,1fr)_120px_170px_176px_16px] md:px-6">
        <span className="font-mono text-[13px] tabular-nums text-ink-3">{entry.index}</span>
        <span className="min-w-0">
          <span className={cx('block truncate', NOTABLE[entry.event_type] && TONES[NOTABLE[entry.event_type]].text)}>
            {LABELS[entry.event_type] || entry.event_label}
            {!valid && <span className="font-medium text-bad"> (altered)</span>}
          </span>
          <span className="block truncate text-[13px] text-ink-3">{about(entry.payload)}<span className="md:hidden">{about(entry.payload) && ', '}{dateTime(entry.timestamp)}</span></span>
        </span>
        <span className="hidden truncate text-ink-2 md:block">{entry.actor}</span>
        <span className="hidden whitespace-nowrap text-ink-2 md:block">{dateTime(entry.timestamp)}</span>
        <Barcode value={entry.block_hash} tone={valid ? undefined : 'bad'} className="hidden md:block" />
        <ChevronDown className={cx('size-4 text-ink-3 transition-transform', open && 'rotate-180')} strokeWidth={1.5} aria-hidden="true" />
      </button>
      {open && (
        <div className="space-y-4 px-4 pb-6 md:pl-[88px] md:pr-6">
          {!valid && <Notice tone="bad" className="bg-surface">{(entry.verification.reasons || []).join(' ')}</Notice>}
          <dl className="grid gap-x-12 gap-y-4 lg:grid-cols-2">
            {[['Fingerprint of the entry before', entry.previous_hash], ['Fingerprint of this entry', entry.block_hash]].map(([label, value]) => (
              <div key={label}>
                <dt className="mb-1.5 text-[13px] text-ink-3">{label}</dt>
                <dd className="flex flex-wrap items-center gap-x-6 gap-y-1"><Barcode value={value} /><Hash value={value} /></dd>
              </div>
            ))}
          </dl>
          <div>
            <p className="mb-1.5 text-[13px] text-ink-3">Recorded data, signed with key {entry.key_id}</p>
            <pre className="max-h-72 overflow-auto rounded-lg bg-sunk p-4 font-mono text-[13px] leading-5">{JSON.stringify(entry.payload, null, 2)}</pre>
          </div>
          {scanId && <Link to={`/results/${scanId}`} className="inline-block text-accent hover:underline">Open the result</Link>}
        </div>
      )}
    </li>
  );
}

export default function AuditLog() {
  const [data, setData] = useState(null);
  const [items, setItems] = useState([]);
  const [root, setRoot] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(null);
  const [result, setResult] = useState(null);

  const run = useCallback(async (name, fn) => {
    setBusy(name);
    setError(null);
    try { await fn(); } catch (err) { setError(err); } finally { setBusy(null); }
  }, []);
  const load = useCallback(async () => {
    const [d, r] = await Promise.all([api.get('/audit/blocks', { limit: PAGE }), api.get('/audit/merkle-root')]);
    setData(d);
    setItems(d.items);
    setRoot(r);
  }, []);
  useEffect(() => { run('load', load); }, [run, load]);

  const more = () => run('more', async () => {
    // Entries are only ever added at the top, so continue below the oldest one shown.
    const oldest = items[items.length - 1].index;
    const d = await api.get('/audit/blocks', { limit: PAGE, offset: items.length });
    setItems((cur) => [...cur, ...d.items.filter((b) => b.index < oldest)]);
  });
  const verify = () => run('verify', async () => {
    setResult(await api.post('/audit/verify'));
    await load(); // a successful check is itself recorded
  });
  const saveHead = () => run('head', async () => {
    const head = await api.get('/audit/head');
    saveJson(`merkletrust-log-head-${head.head.index}.json`, head);
  });

  const chain = data?.chain;
  return (
    <>
      <PageHeader title="Audit log"
        description="Every upload, check, approval and sign-in. Each entry is signed and carries the fingerprint of the one before it, so an edited or missing entry breaks the sequence."
        action={(
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" onClick={saveHead} loading={busy === 'head'}>Save signed head</Button>
            <Button onClick={verify} loading={busy === 'verify'}>Verify log</Button>
          </div>
        )} />
      <ErrorBox error={error} className="mb-6" />
      {result && (
        <Notice tone={result.valid ? 'good' : 'bad'} role="status" className="mb-6">
          {result.valid ? `Verified. All ${result.length} entries are in order, unaltered and correctly signed.` : result.summary}
        </Notice>
      )}
      {!data && !error && <Spinner label="Loading the audit log" />}
      {chain && (
        <Panel className="mb-6 grid divide-y divide-line md:grid-cols-[auto_auto_1fr] md:divide-x md:divide-y-0">
          <div className="px-6 py-4">
            <p className="text-[13px] text-ink-3">Entries</p>
            <p className="mt-1 text-2xl tabular-nums">{chain.length}</p>
          </div>
          <div className="px-6 py-4">
            <p className="text-[13px] text-ink-3">State</p>
            <p className={cx('mt-1 text-2xl', chain.valid ? 'text-good' : 'text-bad')}>{chain.valid ? 'Intact' : `Broken at ${chain.first_invalid_index}`}</p>
          </div>
          {root && (
            <div className="min-w-0 px-6 py-4">
              <p className="text-[13px] text-ink-3">{root.length > 0 ? `Merkle root of ${plural(root.length, 'sealed report')}` : 'No reports sealed yet'}</p>
              {root.length > 0 && <div className="mt-2 flex flex-wrap items-center gap-x-6 gap-y-1"><Barcode value={root.root} /><Hash value={root.root} /></div>}
            </div>
          )}
        </Panel>
      )}
      {items.length > 0 && (
        <>
          <Panel className="overflow-hidden"><ol className="divide-y divide-line">{items.map((b) => <Entry key={b.index} entry={b} />)}</ol></Panel>
          {items.length < data.total && <Button variant="secondary" className="mt-4" onClick={more} loading={busy === 'more'}>Load older entries</Button>}
          <p className="mt-6 max-w-[80ch] text-[13px] leading-5 text-ink-3">{data.notice}</p>
        </>
      )}
    </>
  );
}
