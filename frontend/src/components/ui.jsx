import { useEffect, useState } from 'react';
import { Check, Copy, Loader2 } from 'lucide-react';
import { SEVERITY_TONE, TONES, shortHash } from '../lib/format.js';

export function cx(...parts) {
  return parts.filter(Boolean).join(' ');
}

export function PageHeader({ title, description, action }) {
  useEffect(() => { document.title = `${title} · MerkleTrust`; }, [title]);
  return (
    <header className="mb-8 flex flex-wrap items-start justify-between gap-x-8 gap-y-4">
      <div>
        <h1 className="text-[28px] leading-9 tracking-[-0.01em]">{title}</h1>
        {description && <p className="mt-2 max-w-[64ch] text-[15px] leading-6 text-ink-2">{description}</p>}
      </div>
      {action}
    </header>
  );
}

export function Panel({ className, children, ...rest }) {
  return <div className={cx('rounded-xl border border-line bg-surface', className)} {...rest}>{children}</div>;
}

export function Section({ title, note, action, children, className }) {
  return (
    <section className={cx('mt-12', className)}>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-x-8 gap-y-3">
        <div>
          <h2 className="text-lg leading-6">{title}</h2>
          {note && <p className="mt-1 max-w-[72ch] leading-5 text-ink-2">{note}</p>}
        </div>
        {action}
      </div>
      {children}
    </section>
  );
}

const BUTTON = {
  primary: 'bg-ink text-white hover:bg-ink-2',
  secondary: 'border border-line-strong bg-surface text-ink hover:bg-sunk',
  danger: 'border border-line-strong bg-surface text-bad hover:bg-bad-wash',
};

export function Button({ variant = 'primary', small, className, children, loading, disabled, ...rest }) {
  return (
    <button
      type="button"
      disabled={loading || disabled}
      className={cx('inline-flex shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-lg font-medium',
        'transition-[background-color,opacity,transform] active:scale-[0.98] disabled:opacity-50',
        small ? 'h-8 px-3 text-[13px]' : 'h-10 px-4', BUTTON[variant], className)}
      {...rest}
    >
      {loading && <Loader2 className="size-4 animate-spin" strokeWidth={1.5} aria-hidden="true" />}
      {children}
    </button>
  );
}

export function Tag({ tone = 'neutral', children, className }) {
  const t = TONES[tone];
  return (
    <span className={cx('inline-flex h-6 items-center whitespace-nowrap rounded px-2 text-[13px] font-medium', t.wash, t.text, className)}>
      {children}
    </span>
  );
}

export function Severity({ level }) {
  const strong = level === 'critical' || level === 'medium';
  const t = TONES[SEVERITY_TONE[level]] || TONES.neutral;
  return (
    <span className={cx('inline-flex items-center gap-2 text-[13px] capitalize', t.text)}>
      <span className={cx('size-2 rounded-[2px]', strong ? t.solid : 'border-[1.5px] border-current')} aria-hidden="true" />
      {level}
    </span>
  );
}

// A SHA-256 value drawn as a barcode: each byte sets one bar's width and the gap after it.
// The same value always gives the same bars, so two fingerprints can be compared by eye.
export function Barcode({ value, tone, className }) {
  if (!/^[0-9a-f]{64}$/.test(value || '')) return null;
  let x = 0;
  const bars = value.match(/../g).map((hex) => {
    const b = parseInt(hex, 16);
    const bar = { x, w: 1 + (b >> 5) * 0.75 };
    x += bar.w + 1.25 + (b & 7) * 0.5;
    return bar;
  });
  return (
    <svg viewBox={`0 0 ${x.toFixed(2)} 20`} preserveAspectRatio="none" aria-hidden="true"
      className={cx('block h-5 w-44 shrink-0', TONES[tone]?.text || 'text-ink', className)}>
      {bars.map((b) => <rect key={b.x} x={b.x} width={b.w} height="20" fill="currentColor" />)}
    </svg>
  );
}

export function Hash({ value, full, className }) {
  const [copied, setCopied] = useState(false);
  if (!value) return <span className="text-ink-3">Not available</span>;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch { /* clipboard blocked: the full value is in the title */ }
  };
  const Icon = copied ? Check : Copy;
  return (
    <button type="button" onClick={copy} title={value} aria-label={copied ? 'Copied' : `Copy ${value}`}
      className={cx('group inline-flex max-w-full items-center gap-2 rounded text-left font-mono text-[13px] text-ink-2 transition-colors hover:text-ink', className)}>
      <span className={full ? 'break-all' : 'truncate'}>{full ? value : shortHash(value, 12)}</span>
      <Icon className="size-3.5 shrink-0 text-ink-3 group-hover:text-ink" strokeWidth={1.5} aria-hidden="true" />
    </button>
  );
}

export function Filters({ options, value, onChange, label }) {
  return (
    <div className="flex flex-wrap gap-1" role="group" aria-label={label}>
      {options.map(([key, text, count]) => (
        <button key={key} type="button" aria-pressed={value === key} onClick={() => onChange(key)}
          className={cx('h-8 rounded-lg px-3 text-[13px] transition-colors',
            value === key ? 'bg-ink text-white' : 'text-ink-2 hover:bg-sunk')}>
          {text} <span className="font-mono tabular-nums opacity-70">{count}</span>
        </button>
      ))}
    </div>
  );
}

export const FIELD = 'h-10 w-full rounded-lg border border-line-strong bg-surface px-3 text-ink placeholder:text-ink-3 '
  + 'transition-colors focus:border-accent focus:outline-2 focus:outline-offset-0 focus:outline-accent-wash';

export function Spinner({ label = 'Loading' }) {
  return (
    <div className="flex items-center gap-2 py-16 text-ink-3" role="status">
      <Loader2 className="size-4 animate-spin" strokeWidth={1.5} aria-hidden="true" /> {label}
    </div>
  );
}

export function Notice({ tone = 'neutral', children, className, ...rest }) {
  return (
    <div className={cx('rounded-lg px-4 py-3 leading-5', TONES[tone].wash, TONES[tone].text, className)} {...rest}>
      {children}
    </div>
  );
}

export function ErrorBox({ error, className }) {
  if (!error) return null;
  return <Notice tone="bad" role="alert" className={className}>{error.message || String(error)}</Notice>;
}

export function Empty({ title, children }) {
  return (
    <div className="px-6 py-14">
      <p className="text-[15px] font-medium">{title}</p>
      {children && <div className="mt-1 max-w-[56ch] leading-5 text-ink-2">{children}</div>}
    </div>
  );
}
