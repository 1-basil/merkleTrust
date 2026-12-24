import { useEffect, useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ChevronDown } from 'lucide-react';
import FileTree from '../components/FileTree.jsx';
import ScanSteps from '../components/ScanSteps.jsx';
import {
  Barcode, Button, Empty, ErrorBox, Filters, Hash, Notice, Panel, Section, Severity, Spinner, Tag, cx,
} from '../components/ui.jsx';
import { api } from '../lib/api.js';
import {
  FILE_TYPES, RISK_BANDS, SEVERITIES, TONES, bytes, dateTime, plural, riskLabel, riskTone, saveJson, shortHash, verdict,
} from '../lib/format.js';

function useScan(jobId) {
  const [state, setState] = useState({});
  useEffect(() => {
    let alive = true;
    setState({});
    (async () => {
      try {
        for (;;) {
          const scan = await api.get(`/scans/${jobId}`);
          if (!alive) return;
          setState({ scan });
          if (scan.status === 'done' || scan.status === 'failed') break;
          await new Promise((r) => setTimeout(r, 1000));
        }
        const report = await api.get(`/scans/${jobId}/report`);
        if (alive) setState((s) => ({ ...s, report }));
      } catch (error) {
        if (alive) setState((s) => ({ ...s, error }));
      }
    })();
    return () => { alive = false; };
  }, [jobId]);
  return state;
}

// ---------------------------------------------------------- the two answers --

function sameAnswer(status, cmp) {
  const c = cmp?.counts || {};
  const parts = [[c.modified, 'changed'], [c.added, 'added'], [c.deleted, 'removed']].filter(([n]) => n > 0).map(([n, w]) => `${n} ${w}`);
  const files = parts.length ? `Files: ${parts.join(', ')}` : 'Every file is the same';
  const version = cmp?.baseline_label ? ` compared with ${cmp.baseline_label}` : '';
  switch (status) {
    case 'CLEAN': return ['good', 'Yes', `All ${c.unchanged ?? ''} files match${version}`];
    case 'MODIFIED':
      return cmp?.signature_status === 'verified'
        ? ['warn', 'No, but the same developer signed it', `${files}${version}`]
        : ['bad', 'No', `${files}${version}. The developer’s signature is not valid.`];
    case 'CERTIFICATE_CHANGED': return ['bad', 'No, someone else signed it', `${files}${version}`];
    case 'BASELINE_INVALID': return ['bad', 'Cannot tell', 'The stored trusted version failed its own check and was not used'];
    case 'NO_BASELINE': return ['warn', 'Cannot tell yet', 'No approved version of this app exists to compare with'];
    default: return ['neutral', 'Cannot tell', 'The comparison did not run'];
  }
}

function Answer({ question, tone, answer, detail, children }) {
  return (
    <div className="p-6 sm:p-8">
      <h2 className="text-ink-2">{question}</h2>
      <p className={cx('mt-2 text-2xl leading-8 tracking-[-0.01em]', TONES[tone].text)}>{answer}</p>
      {detail && <p className="mt-1 leading-5 text-ink-2">{detail}</p>}
      {children}
    </div>
  );
}

function RiskScale({ score, tone }) {
  return (
    <div className="mt-6" aria-hidden="true">
      <div className="relative flex h-2 gap-0.5">
        {RISK_BANDS.map(([name, from, to]) => {
          const filled = Math.max(0, Math.min(1, (score - from) / (to - from)));
          return (
            <div key={name} className="h-full bg-sunk first:rounded-l-sm last:rounded-r-sm" style={{ width: `${to - from}%` }}>
              <div className={cx('h-full', TONES[tone].solid)} style={{ width: `${filled * 100}%` }} />
            </div>
          );
        })}
      </div>
      <div className="mt-1.5 flex text-[13px] text-ink-3">
        {RISK_BANDS.map(([name, from, to]) => <span key={name} style={{ width: `${to - from}%` }}>{name}</span>)}
      </div>
    </div>
  );
}

function Summary({ scan, report, comparison }) {
  const score = report.reports?.score || {};
  const risk = score.risk || {};
  const [tone, label] = verdict(score.verdict?.code, score.integrity?.status);
  const isApk = (report.file_category || 'apk') === 'apk';
  const [sTone, sAnswer, sDetail] = sameAnswer(score.integrity?.status, comparison);
  const rTone = riskTone(risk.level);
  const scored = typeof risk.score === 'number';
  // One critical finding lifts the level to at least High, whatever the points add up to.
  const raised = scored && riskLabel(risk.level) !== RISK_BANDS.findLast(([, from]) => risk.score >= from)[0];
  const meta = [FILE_TYPES[report.file_category || 'apk'], scan.package_name,
    report.reports?.static?.version_name && `version ${report.reports.static.version_name}`,
    bytes(report.reports?.integrity?.file_size), `checked ${dateTime(scan.completed_at || scan.created_at)} by ${scan.submitted_by}`].filter(Boolean);
  const notes = [...(score.notes || []), ...Object.entries(report.errors || {}).map(([k, v]) => `${k}: ${v}`)];
  return (
    <>
      <header className="mb-8">
        <Tag tone={tone}>{label}</Tag>
        <h1 className="mt-3 break-words text-[28px] leading-9 tracking-[-0.01em]">{scan.filename}</h1>
        <p className="mt-1 leading-5 text-ink-2">{meta.join(', ')}</p>
      </header>
      <Panel className={cx('grid divide-y divide-line', isApk && 'md:grid-cols-2 md:divide-x md:divide-y-0')}>
        {isApk && <Answer question="Is it the trusted version?" tone={sTone} answer={sAnswer} detail={sDetail} />}
        <Answer question={isApk ? 'Is it dangerous?' : 'Is anything wrong with it?'} tone={rTone}
          answer={scored ? `${riskLabel(risk.level)} risk, ${risk.score} of 100` : 'Not scored'} detail={score.verdict?.summary}>
          {scored && <RiskScale score={risk.score} tone={rTone} />}
          {raised && <p className="mt-3 text-[13px] leading-5 text-ink-3">The points alone fall in a lower band. A critical finding raises the level to {riskLabel(risk.level)}.</p>}
        </Answer>
      </Panel>
      {notes.length > 0 && <ul className="mt-4 space-y-1 text-[13px] leading-5 text-ink-3">{notes.map((n) => <li key={n}>{n}</li>)}</ul>}
    </>
  );
}

// ------------------------------------------------------------------ changes --

function Proof({ jobId, path }) {
  const [state, setState] = useState({});
  useEffect(() => {
    let alive = true;
    setState({});
    api.get(`/scans/${jobId}/files/proof`, { path }).then((proof) => alive && setState({ proof }), (error) => alive && setState({ error }));
    return () => { alive = false; };
  }, [jobId, path]);
  const { proof, error } = state;
  if (error) return <ErrorBox error={error} />;
  if (!proof) return <p className="text-ink-3">Checking {path}</p>;
  const line = (label, value, tone) => (
    <div className="grid items-center gap-x-6 gap-y-1 sm:grid-cols-[120px_176px_1fr]">
      <dt className="text-ink-2">{label}</dt>
      {value ? <><Barcode value={value} tone={tone} /><dd className="min-w-0"><Hash value={value} /></dd></> : <dd className="text-ink-3 sm:col-span-2">Not present</dd>}
    </div>
  );
  return (
    <div>
      <h3 className="break-all font-mono text-[13px] font-medium">{proof.path}</h3>
      <p className="mt-1 leading-5 text-ink-2">{proof.explanation}</p>
      <dl className="mt-4 space-y-3">
        {line('Trusted file', proof.baseline_sha256)}
        {line('This file', proof.current_sha256, proof.current_file_verified ? undefined : 'bad')}
        {line('Trusted root', proof.trusted_root)}
      </dl>
      {proof.proof.length > 0 && (
        <p className="mt-4 text-[13px] leading-5 text-ink-3">
          Checked by hashing the file’s fingerprint with {plural(proof.proof.length, 'neighbouring value')} up to the trusted root.
        </p>
      )}
    </div>
  );
}

function Declared({ diff, version, certificate }) {
  const lists = [
    ['Permissions added', diff.permissions_added], ['Permissions removed', diff.permissions_removed],
    ['Components added', diff.components_added], ['Components removed', diff.components_removed],
    ['Newly open to other apps', diff.newly_exported_components], ['Sensitive code added', diff.dangerous_apis_added],
    ['Web addresses added', diff.network_urls_added],
    ['Settings changed', (diff.flags_changed || []).map((f) => `${f.flag}: ${f.baseline ?? 'not set'} to ${f.current ?? 'not set'}`)],
  ].filter(([, v]) => v?.length);
  if (version?.changed) lists.unshift(['App version', [`${version.baseline.name} (${version.baseline.code}) to ${version.current.name} (${version.current.code})`]]);
  if (certificate?.changed) lists.unshift(['Signed by', [`Trusted: ${certificate.baseline_subject}`, `This app: ${certificate.current_subject || 'nobody'}`]]);
  if (!lists.length) return null;
  return (
    <dl className="divide-y divide-line border-t border-line">
      {lists.map(([label, values]) => (
        <div key={label} className="grid gap-x-6 gap-y-1 px-6 py-3 sm:grid-cols-[200px_1fr]">
          <dt className="text-ink-2">{label}</dt>
          <dd className="min-w-0 space-y-0.5 font-mono text-[13px] leading-5">{values.map((v) => <p key={v} className="break-words">{v}</p>)}</dd>
        </div>
      ))}
    </dl>
  );
}

function Changes({ jobId, comparison, files }) {
  const first = [...comparison.files.modified, ...comparison.files.added, ...comparison.files.deleted][0]?.path;
  const [selected, setSelected] = useState(first);
  return (
    <Section title={first ? 'What changed' : 'Files compared'}
      note={first
        ? 'Each file is a leaf of the app’s Merkle tree. Red lines run from the changed files to the root. Select a changed file to check it against the trusted version.'
        : comparison.merkle?.match
          ? 'Each file is a leaf of the app’s Merkle tree, and the root equals the trusted root.'
          : 'Each file is a leaf of the app’s Merkle tree. The app’s own files are the same; the root differs because its signature files do.'}>
      <Panel>
        <div className="overflow-hidden p-4 sm:p-6"><FileTree files={files} comparison={comparison.files} selected={selected} onSelect={setSelected} /></div>
        {selected && <div className="border-t border-line p-6"><Proof jobId={jobId} path={selected} /></div>}
        <Declared diff={comparison.manifest_diff || {}} version={comparison.version} certificate={comparison.certificate} />
      </Panel>
    </Section>
  );
}

// ----------------------------------------------------------------- findings --

function Finding({ f }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open}
        className="grid w-full gap-x-6 gap-y-1 px-6 py-4 text-left transition-colors hover:bg-page sm:grid-cols-[88px_1fr_auto]">
        <span className="self-start leading-5"><Severity level={f.severity} /></span>
        <span className="min-w-0">
          <span className="block text-[15px] font-medium leading-5">{f.title}</span>
          <span className="mt-1 block max-w-[76ch] leading-5 text-ink-2">{f.explanation}</span>
        </span>
        <span className="flex items-center gap-3 self-start text-ink-3">
          {f.points > 0 && <span className="font-mono text-[13px] tabular-nums">{f.points} pts</span>}
          <ChevronDown className={cx('size-4 transition-transform', open && 'rotate-180')} strokeWidth={1.5} aria-hidden="true" />
        </span>
      </button>
      {open && (
        <dl className="space-y-4 px-6 pb-6 sm:pl-[136px]">
          {f.evidence && <div><dt className="text-ink-3">Evidence</dt><dd className="mt-1 max-w-[84ch] break-words font-mono text-[13px] leading-5">{f.evidence}</dd></div>}
          {f.recommendation && <div><dt className="text-ink-3">What to do</dt><dd className="mt-1 max-w-[76ch] leading-5">{f.recommendation}</dd></div>}
          {f.technical && <div><dt className="text-ink-3">Rule</dt><dd className="mt-1 leading-5">{f.technical}</dd></div>}
        </dl>
      )}
    </li>
  );
}

function Findings({ findings }) {
  const counts = useMemo(() => Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length])), [findings]);
  const issues = findings.length - counts.info;
  const [filter, setFilter] = useState('issues');
  const shown = findings.filter((f) => filter === 'all' || (filter === 'issues' ? f.severity !== 'info' : f.severity === filter));
  const options = [['issues', 'Issues', issues], ...SEVERITIES.filter((s) => counts[s]).map((s) => [s, s === 'info' ? 'Notes' : s[0].toUpperCase() + s.slice(1), counts[s]]), ['all', 'All', findings.length]];
  return (
    <Section title="Findings" note="Related findings are counted once, so the points here can add up to more than the risk score."
      action={<Filters label="Filter findings" options={options} value={filter} onChange={setFilter} />}>
      <Panel className="overflow-hidden">
        {shown.length === 0
          ? <Empty title="No issues found">{counts.info > 0 && 'The analysis left only informational notes. Choose All to read them.'}</Empty>
          : <ul className="divide-y divide-line">{shown.map((f, i) => <Finding key={`${f.id}-${f.source}-${i}`} f={f} />)}</ul>}
      </Panel>
    </Section>
  );
}

// -------------------------------------------------- fingerprints and record --

function Row({ label, children }) {
  return (
    <div className="grid gap-x-6 gap-y-1 px-6 py-3 sm:grid-cols-[200px_1fr] sm:items-center">
      <dt className="text-ink-2">{label}</dt>
      <dd className="flex min-w-0 flex-wrap items-center gap-x-6 gap-y-1">{children}</dd>
    </div>
  );
}

const SIGNATURE = {
  verified: ['good', 'Valid'], invalid: ['bad', 'Broken'], unsigned: ['bad', 'Not signed'], unverifiable: ['warn', 'Cannot be checked'],
};

function Fingerprints({ report }) {
  const { integrity = {}, static: app } = report.reports || {};
  const isApk = (report.file_category || 'apk') === 'apk';
  const root = isApk ? integrity.merkle_root : integrity.chunk_merkle_root;
  const [tone, label] = SIGNATURE[app?.signature?.status] || ['neutral', 'Not checked'];
  const schemes = (app?.signature?.schemes_present || []).join(', ');
  return (
    <Section title="Fingerprints" note="Anyone holding the same file can recompute these values.">
      <Panel>
        <dl className="divide-y divide-line">
          <Row label={isApk ? `Merkle root of ${plural(integrity.file_count ?? 0, 'file')}` : `Merkle root of ${plural(integrity.chunk_count ?? 0, 'block')}`}>
            <Barcode value={root} /><Hash value={root} />
          </Row>
          <Row label="SHA-256 of the whole file"><Barcode value={integrity.sha256} /><Hash value={integrity.sha256} /></Row>
          {isApk && app && (
            <>
              <Row label="Developer signature"><span className={TONES[tone].text}>{label}{schemes && ` (${schemes})`}</span></Row>
              {app.certificate?.sha256 && (
                <>
                  <Row label="Signing certificate"><Barcode value={app.certificate.sha256} /><Hash value={app.certificate.sha256} /></Row>
                  <Row label="Certificate name"><span className="break-words font-mono text-[13px]">{app.certificate.subject}</span></Row>
                </>
              )}
            </>
          )}
        </dl>
      </Panel>
    </Section>
  );
}

function Record({ jobId, record }) {
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const [report, setReport] = useState(null);
  const [tree, setTree] = useState(null);

  const run = async (name, fn) => {
    setBusy(name);
    setError(null);
    try { await fn(); } catch (err) { setError(err); } finally { setBusy(null); }
  };
  const verify = () => run('verify', async () => {
    const [r, t] = await Promise.all([api.post(`/scans/${jobId}/verify`), api.get(`/scans/${jobId}/merkle-proof`)]);
    setReport(r);
    setTree(t);
  });
  const download = () => run('bundle', async () => saveJson(`merkletrust-${jobId.slice(0, 8)}.json`, await api.get(`/scans/${jobId}/bundle`)));

  if (!record) {
    return <Section title="Signed record"><Notice tone="bad">This result was not recorded in the audit log, so later changes to it cannot be detected.</Notice></Section>;
  }
  const ok = report?.valid && tree?.valid;
  return (
    <Section title="Signed record"
      note={<>This report was sealed as <Link to="/audit" className="text-accent hover:underline">audit entry {record.block_index}</Link> on {dateTime(record.timestamp)}, signed with key <span className="font-mono text-[13px]">{record.key_id}</span>.</>}
      action={(
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={download} loading={busy === 'bundle'}>Download proof</Button>
          <Button onClick={verify} loading={busy === 'verify'}>Verify report</Button>
        </div>
      )}>
      <Panel>
        <dl className="divide-y divide-line">
          <Row label="Sealed report"><Barcode value={record.report_sha256} /><Hash value={record.report_sha256} /></Row>
          <Row label="Audit entry"><Barcode value={record.block_hash} /><Hash value={record.block_hash} /></Row>
        </dl>
      </Panel>
      <ErrorBox error={error} className="mt-4" />
      {report && tree && (
        <Notice tone={ok ? 'good' : 'bad'} role="status" className="mt-4">
          {ok
            ? `Verified. The stored report is the one that was sealed, its signature is valid, and it is number ${tree.entry_index + 1} of ${plural(tree.tree_size, 'report')} under the current root ${shortHash(tree.root, 8)}.`
            : `Verification failed. ${(report.reasons || []).join(' ') || 'This report is not part of the current record.'}`}
        </Notice>
      )}
    </Section>
  );
}

// --------------------------------------------------------------------- page --

export default function Result() {
  const { jobId } = useParams();
  const { scan, report, error } = useScan(jobId);
  useEffect(() => { document.title = `${scan?.filename || 'Result'} · MerkleTrust`; }, [scan?.filename]);

  if (error && !scan) return <ErrorBox error={error} />;
  if (!scan) return <Spinner label="Loading result" />;
  if (!report) {
    return (
      <div className="max-w-xl">
        <h1 className="mb-6 break-words text-[28px] leading-9 tracking-[-0.01em]">{scan.filename}</h1>
        {error ? <ErrorBox error={scan.error ? new Error(scan.error) : error} /> : <Panel className="p-6 sm:p-8"><ScanSteps scan={scan} /></Panel>}
      </div>
    );
  }
  const { tamper, integrity, score, repository } = report.reports || {};
  const base = tamper?.baseline;
  const comparison = tamper?.integrity?.files ? { ...tamper.integrity, baseline_label: base && `trusted version ${base.app_version_name || base.baseline_version}` } : null;
  return (
    <>
      <Summary scan={scan} report={report} comparison={comparison} />
      {comparison && integrity?.files && <Changes key={jobId} jobId={jobId} comparison={comparison} files={integrity.files} />}
      <Findings key={`f-${jobId}`} findings={score?.all_findings || []} />
      <Fingerprints report={report} />
      <Record key={`r-${jobId}`} jobId={jobId} record={repository} />
    </>
  );
}
