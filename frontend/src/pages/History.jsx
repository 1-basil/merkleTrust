import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Button, Empty, ErrorBox, FIELD, PageHeader, Panel, Spinner, Tag, cx } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { FILE_TYPES, TONES, categoryFromName, dateTime, riskLabel, riskTone, verdict } from '../lib/format.js';

const PAGE = 100;
const finished = (s) => s.status === 'done' || s.status === 'failed';

function Verdict({ scan }) {
  if (!finished(scan)) return <Tag>Running</Tag>;
  const [tone, label] = verdict(scan.result?.verdict || 'ANALYSIS_FAILED', scan.result?.integrity_status);
  return <Tag tone={tone}>{label}</Tag>;
}

function Risk({ scan }) {
  const r = scan.result;
  if (typeof r?.risk_score !== 'number') return <span className="text-ink-3">Not scored</span>;
  return (
    <span className={cx('whitespace-nowrap', TONES[riskTone(r.risk_level)].text)}>
      <span className="inline-block w-8 font-mono tabular-nums">{r.risk_score}</span>{riskLabel(r.risk_level)}
    </span>
  );
}

export default function History() {
  const [items, setItems] = useState(null);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [query, setQuery] = useState('');

  const load = async (offset) => {
    setLoading(true);
    try {
      const d = await api.get('/scans', { limit: PAGE, offset });
      setItems((cur) => (offset ? [...cur, ...d.items] : d.items));
      setTotal(d.total);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => { load(0); }, []);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items || [];
    return items.filter((s) => [s.filename, s.package_name, s.apk_sha256, s.submitted_by]
      .some((v) => v && v.toLowerCase().includes(q)));
  }, [items, query]);

  return (
    <>
      <PageHeader title="History" description="Every file checked on this server, newest first."
        action={<Link to="/scan" className="inline-flex h-10 items-center rounded-lg bg-ink px-4 font-medium text-white transition-colors hover:bg-ink-2">Check a file</Link>} />
      <ErrorBox error={error} className="mb-6" />
      {!items && !error && <Spinner label="Loading history" />}
      {items && (
        <>
          <div className="mb-4 flex items-center gap-4">
            <label className="w-full max-w-md">
              <span className="sr-only">Search history</span>
              <input value={query} onChange={(e) => setQuery(e.target.value)} type="search" placeholder="File, package, SHA-256 or user" className={FIELD} />
            </label>
            <span className="shrink-0 text-ink-3 tabular-nums">{shown.length} of {total}</span>
          </div>
          <Panel className="overflow-hidden">
            {shown.length === 0 ? (
              <Empty title={items.length ? 'No file matches this search' : 'Nothing has been checked yet'}>
                {items.length ? 'Search covers the files loaded on this page.' : 'Add a file and its result is kept here.'}
              </Empty>
            ) : (
              <table className="block w-full text-left md:table">
                <thead className="hidden text-[13px] text-ink-3 md:table-header-group">
                  <tr className="border-b border-line">
                    {['File', 'Result', 'Risk', 'Type', 'Checked by', 'Date'].map((h) => <th key={h} className="px-4 py-2.5 font-normal">{h}</th>)}
                  </tr>
                </thead>
                <tbody className="block divide-y divide-line md:table-row-group">
                  {shown.map((s) => (
                    <tr key={s.id} className="relative flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 transition-colors hover:bg-page md:table-row">
                      <td className="w-full md:w-auto md:max-w-[320px] md:px-4 md:py-3">
                        <Link to={`/results/${s.id}`} title={s.filename} className="block truncate font-medium after:absolute after:inset-0 hover:underline">{s.filename}</Link>
                        {s.package_name && <span className="block truncate font-mono text-[13px] text-ink-3">{s.package_name}</span>}
                      </td>
                      <td className="md:px-4"><Verdict scan={s} /></td>
                      <td className="md:px-4"><Risk scan={s} /></td>
                      <td className="hidden whitespace-nowrap px-4 text-ink-2 md:table-cell">{FILE_TYPES[categoryFromName(s.filename)]}</td>
                      <td className="hidden px-4 text-ink-2 md:table-cell">{s.submitted_by}</td>
                      <td className="whitespace-nowrap text-ink-2 md:px-4">{dateTime(s.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>
          {items.length < total && <Button variant="secondary" className="mt-4" onClick={() => load(items.length)} loading={loading}>Load older checks</Button>}
        </>
      )}
    </>
  );
}
