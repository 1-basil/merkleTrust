import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import ScanSteps from '../components/ScanSteps.jsx';
import { Button, ErrorBox, Notice, PageHeader, Panel, Section, Tag, cx } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { ACCEPT, FILE_TYPES, bytes, dateTime, detectFile, verdict } from '../lib/format.js';

const HOW = [
  ['Fingerprint', 'Every file inside the app gets a SHA-256 fingerprint, and all of them are joined into one Merkle root.'],
  ['Compare', 'Apps are compared with their approved version file by file, including who signed them. Other files are checked for hidden data, unsafe scripts and leaked metadata.'],
  ['Record', 'The report is signed and added to the audit log, so a later edit to it can be detected.'],
];

function Recent() {
  const [items, setItems] = useState(null);
  useEffect(() => {
    let alive = true;
    api.get('/scans', { limit: 6 }).then((d) => alive && setItems(d.items), () => alive && setItems([]));
    return () => { alive = false; };
  }, []);
  if (!items) return null;
  return (
    <aside>
      <div className="flex items-baseline justify-between">
        <h2 className="text-lg leading-6">Recent checks</h2>
        {items.length > 0 && <Link to="/history" className="text-accent hover:underline">All checks</Link>}
      </div>
      {items.length === 0 && <p className="mt-3 leading-5 text-ink-2">Nothing has been checked yet. Results appear here once you add a file.</p>}
      <ul className="mt-3 divide-y divide-line border-y border-line empty:hidden">
        {items.map((s) => {
          const finished = s.status === 'done' || s.status === 'failed';
          const [tone, label] = finished ? verdict(s.result?.verdict || 'ANALYSIS_FAILED', s.result?.integrity_status) : ['neutral', 'Running'];
          return (
            <li key={s.id}>
              <Link to={`/results/${s.id}`} className="group flex items-center gap-4 py-3">
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium group-hover:underline">{s.filename}</span>
                  <span className="block text-[13px] text-ink-3">{dateTime(s.created_at)}</span>
                </span>
                <Tag tone={tone}>{label}</Tag>
              </Link>
            </li>
          );
        })}
      </ul>
    </aside>
  );
}

export default function Scan() {
  const navigate = useNavigate();
  const inputRef = useRef(null);
  const [file, setFile] = useState(null);
  const [detected, setDetected] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [phase, setPhase] = useState('idle'); // idle | uploading | analysing
  const [progress, setProgress] = useState(0);
  const [scan, setScan] = useState(null);
  const [error, setError] = useState(null);
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);

  const choose = async (f) => {
    if (!f || phase !== 'idle') return;
    setError(null);
    setFile(f);
    setDetected(null);
    setDetected(await detectFile(f));
  };

  const reset = () => {
    setFile(null);
    setDetected(null);
    setError(null);
    if (inputRef.current) inputRef.current.value = '';
  };

  const analyse = async () => {
    setError(null);
    setProgress(0);
    setPhase('uploading');
    try {
      const created = await api.upload('/scans', file, setProgress);
      if (!alive.current) return;
      setScan(created);
      setPhase('analysing');
      for (let i = 0; i < 900 && alive.current; i += 1) {
        const s = await api.get(`/scans/${created.id}`);
        if (!alive.current) return;
        setScan(s);
        if (s.status === 'done' || s.status === 'failed') {
          navigate(`/results/${s.id}`);
          return;
        }
        await new Promise((r) => setTimeout(r, 800));
      }
    } catch (err) {
      if (!alive.current) return;
      setError(err);
      setPhase('idle');
      setScan(null);
    }
  };

  const idle = phase === 'idle';
  const blocked = detected && (!detected.supported || detected.mismatch);

  return (
    <>
      <PageHeader title="Check a file"
        description="Add an Android app to compare it with its approved version. Images, media, web pages and PDFs can be checked for hidden or unsafe content." />
      <div className="grid gap-x-16 gap-y-12 lg:grid-cols-[minmax(0,1fr)_340px]">
        <Panel className="flex flex-col">
          {idle && !file && (
            <label htmlFor="file-input"
              onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => { e.preventDefault(); setDragging(false); choose(e.dataTransfer.files[0]); }}
              className={cx('m-2 flex min-h-72 flex-1 cursor-pointer flex-col items-start justify-end rounded-lg border border-dashed p-6 transition-colors sm:p-8',
                'focus-within:border-accent', dragging ? 'border-accent bg-accent-wash' : 'border-line-strong hover:bg-page')}>
              <input ref={inputRef} id="file-input" type="file" accept={ACCEPT} className="sr-only" onChange={(e) => choose(e.target.files[0])} />
              <span className="text-xl">{dragging ? 'Drop to add this file' : 'Drop a file here'}</span>
              <span className="mt-1 text-[15px] text-ink-2">or <span className="text-accent underline underline-offset-2">choose one from your computer</span></span>
              <span className="mt-6 text-[13px] leading-5 text-ink-3">APK, PNG, JPG, GIF, WebP, MP4, MKV, WebM, MP3, WAV, M4A, HTML, JS or PDF</span>
            </label>
          )}
          {file && (
            <div className="p-6 sm:p-8">
              <p className="break-all text-xl">{file.name}</p>
              <p className="mt-1 text-ink-2">{bytes(file.size)}{detected && `, ${FILE_TYPES[detected.category]}`}</p>
              {detected && !detected.supported && <Notice tone="warn" className="mt-6">This file type cannot be checked. Choose an APK, image, audio or video file, web page or PDF.</Notice>}
              {detected?.mismatch && (
                <Notice tone="warn" className="mt-6">
                  The contents are {detected.format}, which does not match the file’s extension. The server refuses renamed files, because renaming is a common disguise.
                </Notice>
              )}
              {idle && (
                <div className="mt-8 flex flex-wrap gap-2">
                  <Button onClick={analyse} disabled={!detected || blocked}>Check this file</Button>
                  <Button variant="secondary" onClick={reset}>Choose another</Button>
                </div>
              )}
              {phase === 'uploading' && (
                <div className="mt-8">
                  <div className="flex justify-between text-ink-2"><span>Uploading</span><span className="font-mono tabular-nums">{Math.round(progress * 100)}%</span></div>
                  <div className="mt-2 h-1 overflow-hidden rounded-full bg-sunk" role="progressbar" aria-label="Upload" aria-valuenow={Math.round(progress * 100)} aria-valuemin={0} aria-valuemax={100}>
                    <div className="h-full origin-left bg-accent transition-transform" style={{ transform: `scaleX(${progress})` }} />
                  </div>
                </div>
              )}
              {phase === 'analysing' && <div className="mt-8 border-t border-line pt-6"><ScanSteps scan={scan} /></div>}
            </div>
          )}
          {error && <div className="px-6 pb-6 sm:px-8"><ErrorBox error={error} /></div>}
        </Panel>
        <Recent />
      </div>
      <Section title="What happens to it">
        <dl className="grid gap-x-12 gap-y-6 md:grid-cols-3">
          {HOW.map(([term, text]) => (
            <div key={term} className="border-t border-line-strong pt-3">
              <dt className="font-medium">{term}</dt>
              <dd className="mt-1 leading-5 text-ink-2">{text}</dd>
            </div>
          ))}
        </dl>
      </Section>
    </>
  );
}
