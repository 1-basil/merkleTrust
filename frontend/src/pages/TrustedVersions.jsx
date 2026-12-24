import { useCallback, useEffect, useRef, useState } from 'react';
import { Barcode, Button, Empty, ErrorBox, FIELD, Filters, Hash, Notice, PageHeader, Panel, Spinner, Tag } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { useAuth } from '../lib/auth.jsx';
import { dateTime, plural } from '../lib/format.js';

const STATUS = {
  approved: ['good', 'Approved'], pending: ['warn', 'Awaiting approval'], rejected: ['neutral', 'Rejected'], revoked: ['bad', 'Revoked'],
};

// Every decision an administrator can take, and what it asks for.
const ACTIONS = {
  approve: { title: 'Approve', field: 'note', label: 'Note, optional', button: 'Approve and sign', help: 'Every later check of this app is compared with this build.' },
  reject: { title: 'Reject', field: 'reason', label: 'Reason', button: 'Reject', help: 'This build is kept on record but never used.' },
  revoke: { title: 'Revoke', field: 'reason', label: 'Reason', button: 'Revoke', help: 'This build stops being used. Checks of this app return “Not verified” until another build is approved.' },
};

function Decision({ item, name, onDone, onCancel }) {
  const a = ACTIONS[name];
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const required = a.field === 'reason';
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post(`/baselines/${item.id}/${name}`, { [a.field]: text.trim() || null });
      onDone();
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };
  return (
    <form onSubmit={submit} className="border-t border-line p-6">
      <p className="mb-4 leading-5 text-ink-2">{a.help}</p>
      <div className="flex flex-wrap items-end gap-2">
        <label className="min-w-0 flex-1 basis-64">
          <span className="mb-1.5 block font-medium">{a.label}</span>
          <input autoFocus className={FIELD} value={text} onChange={(e) => setText(e.target.value)} required={required} minLength={required ? 3 : undefined} maxLength={500} />
        </label>
        <Button type="submit" loading={busy}>{a.button}</Button>
        <Button variant="secondary" onClick={onCancel}>Cancel</Button>
      </div>
      <ErrorBox error={error} className="mt-4" />
    </form>
  );
}

function Version({ b, admin, reload }) {
  const [tone, label] = STATUS[b.status] || ['neutral', b.status];
  const [action, setAction] = useState(null);
  const [check, setCheck] = useState(null);
  const verify = async () => {
    try { setCheck(await api.get(`/baselines/${b.id}/verify`)); } catch (err) { setCheck({ valid: false, reasons: [err.message] }); }
  };
  const rows = [
    ['Merkle root', b.merkle_root], ['Signing certificate', b.certificate_sha256],
  ];
  return (
    <Panel>
      <div className="flex flex-wrap items-start justify-between gap-x-8 gap-y-4 p-6">
        <div className="min-w-0">
          <h2 className="truncate font-mono text-[15px]" title={b.package_name}>{b.package_name}</h2>
          <p className="mt-1 leading-5 text-ink-2">
            App version {b.app_version_name || 'unknown'}, {plural(b.file_count, 'file')}, record {b.baseline_version}
          </p>
          <p className="mt-1 text-[13px] leading-5 text-ink-3">
            Added {dateTime(b.created_at)} by {b.created_by}{b.approved_at && `, approved ${dateTime(b.approved_at)} by ${b.approved_by}`}
          </p>
          {(b.status_reason || b.approval_note) && <p className="mt-1 leading-5 text-ink-2">{b.status_reason || b.approval_note}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Tag tone={tone}>{label}</Tag>
          {b.status === 'approved' && <Button small variant="secondary" onClick={verify}>Verify</Button>}
          {admin && b.status === 'pending' && <><Button small onClick={() => setAction('approve')}>Approve</Button><Button small variant="secondary" onClick={() => setAction('reject')}>Reject</Button></>}
          {admin && b.status === 'approved' && <Button small variant="danger" onClick={() => setAction('revoke')}>Revoke</Button>}
        </div>
      </div>
      {action && <Decision key={action} item={b} name={action} onDone={reload} onCancel={() => setAction(null)} />}
      {check && (
        <div className="px-6 pb-6">
          <Notice tone={check.valid ? 'good' : 'bad'} role="status">
            {check.valid ? 'Verified. The stored files, root and approval signature are intact.' : `Verification failed. ${(check.reasons || []).join(' ')}`}
          </Notice>
        </div>
      )}
      <dl className="grid gap-x-12 gap-y-3 border-t border-line p-6 lg:grid-cols-2">
        {rows.map(([name, value]) => (
          <div key={name}>
            <dt className="mb-1.5 text-[13px] text-ink-3">{name}</dt>
            <dd className="flex flex-wrap items-center gap-x-6 gap-y-1"><Barcode value={value} /><Hash value={value} /></dd>
          </div>
        ))}
      </dl>
    </Panel>
  );
}

// What an administrator needs to know before approving the build just added.
function Review({ added }) {
  const { baseline, review_against_active: review } = added;
  const name = <span className="font-mono text-[13px]">{baseline.package_name}</span>;
  if (!review) return <Notice className="mb-6" role="status">{name} was added as its first version. Review it below, then approve or reject it.</Notice>;
  const { counts, certificate } = review;
  return (
    <Notice tone={certificate.changed ? 'bad' : 'neutral'} className="mb-6" role="status">
      {name} was added. {certificate.changed
        ? 'It is signed with a different certificate than the approved version. Approve it only if the developer confirmed the change.'
        : 'It is signed with the same certificate as the approved version.'}
      {` Files: ${counts.modified} changed, ${counts.added} added, ${counts.deleted} removed.`}
    </Notice>
  );
}

export default function TrustedVersions() {
  const { user } = useAuth();
  const admin = user.role === 'admin';
  const input = useRef(null);
  const [items, setItems] = useState(null);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState('all');
  const [progress, setProgress] = useState(null);
  const [added, setAdded] = useState(null);

  const load = useCallback(() => api.get('/baselines').then((d) => setItems(d.items), setError), []);
  useEffect(() => { load(); }, [load]);

  const enrol = async (file) => {
    if (!file) return;
    setError(null);
    setAdded(null);
    setProgress(0);
    try {
      setAdded(await api.upload('/baselines', file, setProgress));
      setFilter('all');
      await load();
    } catch (err) {
      setError(err);
    } finally {
      setProgress(null);
      input.current.value = '';
    }
  };

  const count = (key) => (items || []).filter((b) => key === 'all' || b.status === key).length;
  const options = [['all', 'All'], ...Object.entries(STATUS).map(([k, [, label]]) => [k, label])]
    .map(([k, label]) => [k, label, count(k)]).filter(([k, , n]) => k === 'all' || n > 0);
  const shown = (items || []).filter((b) => filter === 'all' || b.status === filter);

  return (
    <>
      <PageHeader title="Trusted versions"
        description="The official builds that uploads are compared with. Nothing is trusted automatically: an administrator adds a build, reviews it and signs the approval."
        action={admin && (
          <>
            <input ref={input} type="file" accept=".apk" className="hidden" aria-label="Official APK" onChange={(e) => enrol(e.target.files[0])} />
            <Button onClick={() => input.current.click()} loading={progress !== null}>
              {progress === null ? 'Add official APK' : progress < 1 ? `Uploading ${Math.round(progress * 100)}%` : 'Reading app'}
            </Button>
          </>
        )} />
      <ErrorBox error={error} className="mb-6" />
      {added && <Review added={added} />}
      {!items && !error && <Spinner label="Loading trusted versions" />}
      {items?.length === 0 && (
        <Panel><Empty title="No trusted versions yet">
          {admin ? 'Add the official APK of an app. Until one is approved, checks of that app return “Not verified”.' : 'Until an administrator approves the official APK of an app, checks of it return “Not verified”.'}
        </Empty></Panel>
      )}
      {items?.length > 0 && (
        <>
          <div className="mb-4"><Filters label="Filter by status" options={options} value={filter} onChange={setFilter} /></div>
          <div className="space-y-4">{shown.map((b) => <Version key={`${b.id}-${b.status}`} b={b} admin={admin} reload={() => { setAdded(null); return load(); }} />)}</div>
        </>
      )}
    </>
  );
}
