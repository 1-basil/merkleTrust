import { useEffect, useState } from 'react';
import { NavLink } from 'react-router-dom';
import { Menu, X } from 'lucide-react';
import { api } from '../lib/api.js';
import { useAuth } from '../lib/auth.jsx';
import Mark from './Mark.jsx';
import { cx } from './ui.jsx';

const LINKS = [
  ['/scan', 'Check a file'],
  ['/history', 'History'],
  ['/trusted', 'Trusted versions'],
  ['/audit', 'Audit log'],
];

function useOffline() {
  const [offline, setOffline] = useState(false);
  useEffect(() => {
    let alive = true;
    const check = () => api.get('/health').then(() => alive && setOffline(false), () => alive && setOffline(true));
    check();
    const id = setInterval(check, 30000);
    return () => { alive = false; clearInterval(id); };
  }, []);
  return offline;
}

export default function TopBar() {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const offline = useOffline();
  const link = (block) => ({ isActive }) => cx('flex items-center rounded-lg px-3 transition-colors',
    block ? 'h-11 text-[15px]' : 'h-9', isActive ? 'bg-sunk text-ink' : 'text-ink-2 hover:text-ink');
  const account = (
    <>
      <span className="text-ink-2">{user.username}{user.role === 'admin' && <span className="text-ink-3">, administrator</span>}</span>
      <button type="button" onClick={logout} className="h-9 rounded-lg px-3 text-ink-2 transition-colors hover:bg-sunk hover:text-ink">Sign out</button>
    </>
  );
  return (
    <header className="border-b border-line bg-surface">
      <div className="mx-auto flex h-14 max-w-[1200px] items-center gap-8 px-4 sm:px-8">
        <NavLink to="/scan" className="flex items-center gap-2.5 text-base font-semibold"><Mark className="size-5" />MerkleTrust</NavLink>
        <nav className="hidden gap-1 md:flex" aria-label="Main">
          {LINKS.map(([to, label]) => <NavLink key={to} to={to} className={link(false)}>{label}</NavLink>)}
        </nav>
        <div className="ml-auto hidden items-center gap-2 md:flex">{account}</div>
        <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-label="Menu"
          className="-mr-2 ml-auto grid size-10 place-items-center rounded-lg md:hidden">
          {open ? <X className="size-5" strokeWidth={1.5} /> : <Menu className="size-5" strokeWidth={1.5} />}
        </button>
      </div>
      {open && (
        <nav className="border-t border-line px-2 py-2 md:hidden" aria-label="Main">
          {LINKS.map(([to, label]) => <NavLink key={to} to={to} onClick={() => setOpen(false)} className={link(true)}>{label}</NavLink>)}
          <div className="mt-2 flex items-center justify-between border-t border-line pl-3 pt-2">{account}</div>
        </nav>
      )}
      {offline && (
        <p role="status" className="bg-bad-wash px-4 py-2 text-center text-bad">The MerkleTrust server cannot be reached. Retrying every 30 seconds.</p>
      )}
    </header>
  );
}
