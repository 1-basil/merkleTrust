import { useEffect, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import FileTree from '../components/FileTree.jsx';
import Mark from '../components/Mark.jsx';
import { Barcode, Button, ErrorBox, FIELD, Notice } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { useAuth } from '../lib/auth.jsx';

// A real result: the demo app's approved build 1.2.0 against a patched copy (scripts/seed_demo.py).
const EXAMPLE = {
  trustedRoot: '29f615fa410ef1a66b290218584704af575c4926a52e06ee2d821f4fe51a8c70',
  uploadedRoot: '391ce1706e5e6b4fdd69cf9dfc76cdaa9e79bedf8a19501f7f706c7aa877db4e',
  files: [
    { path: 'AndroidManifest.xml', size: 2180 },
    { path: 'META-INF/MANIFEST.MF', size: 471 },
    { path: 'META-INF/RELEASE.EC', size: 681 },
    { path: 'META-INF/RELEASE.SF', size: 595 },
    { path: 'assets/config.json', size: 48 },
    { path: 'assets/payload.bin', size: 4 },
    { path: 'classes.dex', size: 1284 },
    { path: 'lib/arm64-v8a/libdemo.so', size: 64 },
    { path: 'resources.arsc', size: 636 },
  ],
  comparison: {
    modified: [{ path: 'classes.dex', baseline_size: 1276, current_size: 1284 }],
    added: [{ path: 'assets/payload.bin', current_size: 4 }],
  },
};

// The guest sign-in is public and comes from the server, so changing it there changes it here.
function GuestAccess({ guest, busy, disabled, onEnter }) {
  return (
    <section aria-label="Guest access" className="mt-8 border-t border-line-strong pt-6">
      <h2 className="text-base">Just looking? Use the guest account</h2>
      <dl className="mt-3 grid grid-cols-[88px_minmax(0,1fr)] gap-y-1">
        <dt className="text-ink-2">Username</dt><dd className="break-all font-mono text-[13px] leading-5">{guest.username}</dd>
        <dt className="text-ink-2">Password</dt><dd className="break-all font-mono text-[13px] leading-5">{guest.password}</dd>
      </dl>
      <Button variant="secondary" className="mt-4 w-full" loading={busy} disabled={disabled} onClick={onEnter}>Continue as guest</Button>
      <p className="mt-3 text-[13px] leading-5 text-ink-3">
        Everyone who signs in can see the name and result of what you check. Files up to {guest.max_upload_mb} MB, deleted after the check.
      </p>
    </section>
  );
}

function RootLine({ label, value, tone }) {
  return (
    <div className="flex items-center gap-4">
      <span className="w-28 shrink-0 text-ink-2">{label}</span>
      <Barcode value={value} tone={tone} className="min-w-0 flex-1" />
    </div>
  );
}

export default function Login() {
  const { user, expired, login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(null); // 'account' or 'guest'
  const [guest, setGuest] = useState(null);
  const target = location.state?.from || '/scan';

  useEffect(() => { document.title = 'Sign in · MerkleTrust'; }, []);
  useEffect(() => {
    let alive = true;
    api.get('/auth/guest').then((r) => alive && setGuest(r.guest), () => { /* no guest access to offer */ });
    return () => { alive = false; };
  }, []);
  if (user) return <Navigate to={target} replace />;

  const enter = async (kind, name, secret) => {
    setBusy(kind);
    setError(null);
    try {
      await login(name, secret);
      navigate(target, { replace: true });
    } catch (err) {
      setError(err);
      setBusy(null);
    }
  };
  const submit = (e) => {
    e.preventDefault();
    enter('account', username, password);
  };

  return (
    <main className="grid min-h-dvh lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
      <div className="flex flex-col px-6 py-8 sm:px-12 lg:px-16">
        <p className="flex items-center gap-2.5 text-base font-semibold"><Mark className="size-5" />MerkleTrust</p>
        <div className="my-auto w-full max-w-[400px] py-12">
          <h1 className="text-[34px] leading-[1.12] tracking-[-0.02em] sm:text-[40px]">Is this still the app you approved?</h1>
          <p className="mt-4 text-base leading-6 text-ink-2">
            MerkleTrust compares an Android app with its approved original, names every file that changed, and keeps a
            signed record of the result.
          </p>
          <form onSubmit={submit} className="mt-10 space-y-4">
            {expired && <Notice tone="warn">Your session expired. Sign in again to continue.</Notice>}
            <label className="block">
              <span className="mb-1.5 block font-medium">Username</span>
              <input className={FIELD} autoComplete="username" autoCapitalize="none" value={username} onChange={(e) => setUsername(e.target.value)} required />
            </label>
            <label className="block">
              <span className="mb-1.5 block font-medium">Password</span>
              <input className={FIELD} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            </label>
            <ErrorBox error={error} />
            <Button type="submit" className="w-full" loading={busy === 'account'} disabled={busy !== null}>Sign in</Button>
          </form>
          <p className="mt-4 text-[13px] text-ink-3">Accounts are created by an administrator</p>
          {guest && <GuestAccess guest={guest} busy={busy === 'guest'} disabled={busy !== null} onEnter={() => enter('guest', guest.username, guest.password)} />}
        </div>
      </div>

      <div className="hidden flex-col justify-center border-l border-line bg-surface px-12 py-12 lg:flex xl:px-20">
        <div className="w-full max-w-[600px]">
          <h2 className="text-lg">Two of nine files are not the original</h2>
          <p className="mt-1 text-ink-2">Example result: <span className="font-mono text-[13px]">com.merkletrust.demo</span> 1.2.0 and a patched copy</p>
          <div className="mt-8"><FileTree files={EXAMPLE.files} comparison={EXAMPLE.comparison} /></div>
          <div className="mt-8 space-y-3 border-t border-line pt-6">
            <RootLine label="Approved" value={EXAMPLE.trustedRoot} />
            <RootLine label="Patched copy" value={EXAMPLE.uploadedRoot} tone="bad" />
          </div>
          <p className="mt-4 max-w-[60ch] leading-5 text-ink-2">
            Each file is a leaf. Any change travels up to the root, so the two fingerprints cannot match.
          </p>
        </div>
      </div>
    </main>
  );
}
