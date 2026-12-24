// Presentation helpers: file types, verdict wording, risk levels, formatting.

// ------------------------------------------------------------ file types --

export const FILE_TYPES = {
  apk: 'Android app', image: 'Image', video: 'Video', audio: 'Audio', web: 'Web page', doc: 'PDF', unknown: 'Unknown',
};

// Extensions the backend accepts for scans (mirrors api/uploads.py).
export const EXTENSIONS = {
  '.apk': 'apk',
  '.png': 'image', '.jpg': 'image', '.jpeg': 'image', '.gif': 'image', '.webp': 'image',
  '.mp4': 'video', '.mkv': 'video', '.webm': 'video',
  '.m4a': 'audio', '.mp3': 'audio', '.wav': 'audio',
  '.html': 'web', '.htm': 'web', '.js': 'web',
  '.pdf': 'doc',
};
export const ACCEPT = Object.keys(EXTENSIONS).join(',');

export function extOf(name = '') {
  const i = name.lastIndexOf('.');
  return i >= 0 ? name.slice(i).toLowerCase() : '';
}

export function categoryFromName(name) {
  return EXTENSIONS[extOf(name)] || 'unknown';
}

// Magic-byte sniffing (the same signatures the backend's core/detector.py trusts).
export function sniffBytes(b) {
  const at = (off, ...bytes) => bytes.every((x, i) => b[off + i] === x);
  const ascii = (off, s) => [...s].every((c, i) => b[off + i] === c.charCodeAt(0));
  if (at(0, 0x89, 0x50, 0x4e, 0x47)) return { category: 'image', format: 'PNG' };
  if (at(0, 0xff, 0xd8, 0xff)) return { category: 'image', format: 'JPEG' };
  if (ascii(0, 'GIF8')) return { category: 'image', format: 'GIF' };
  if (ascii(0, 'RIFF') && ascii(8, 'WEBP')) return { category: 'image', format: 'WebP' };
  if (ascii(0, 'RIFF') && ascii(8, 'WAVE')) return { category: 'audio', format: 'WAV' };
  if (ascii(4, 'ftyp')) return ascii(8, 'M4A ') ? { category: 'audio', format: 'M4A' } : { category: 'video', format: 'MP4' };
  if (at(0, 0x1a, 0x45, 0xdf, 0xa3)) return { category: 'video', format: 'Matroska' };
  if (ascii(0, 'ID3') || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0)) return { category: 'audio', format: 'MP3' };
  if (ascii(0, '%PDF-')) return { category: 'doc', format: 'PDF' };
  if (at(0, 0x50, 0x4b, 0x03, 0x04)) return { category: 'apk', format: 'ZIP / APK' };
  const head = new TextDecoder('utf-8', { fatal: false }).decode(b).trimStart().toLowerCase();
  if (head.startsWith('<!doctype html') || head.startsWith('<html')) return { category: 'web', format: 'HTML' };
  return null;
}

export async function detectFile(file) {
  const fromName = categoryFromName(file.name);
  let sniffed = null;
  try {
    sniffed = sniffBytes(new Uint8Array(await file.slice(0, 64).arrayBuffer()));
  } catch { /* unreadable: fall back to the extension */ }
  const supported = fromName !== 'unknown';
  // The server refuses files whose contents contradict their extension.
  const mismatch = Boolean(sniffed && supported && sniffed.category !== fromName
    && !(fromName === 'video' && sniffed.category === 'audio'));
  return {
    category: sniffed?.category || fromName,
    format: sniffed?.format || extOf(file.name).slice(1).toUpperCase() || 'Unknown',
    supported,
    mismatch,
  };
}

// --------------------------------------------------------------- verdicts --

export const TONES = {
  good: { text: 'text-good', wash: 'bg-good-wash', solid: 'bg-good' },
  warn: { text: 'text-warn', wash: 'bg-warn-wash', solid: 'bg-warn' },
  bad: { text: 'text-bad', wash: 'bg-bad-wash', solid: 'bg-bad' },
  neutral: { text: 'text-ink-2', wash: 'bg-sunk', solid: 'bg-ink-3' },
};

const VERDICTS = {
  CLEAN: ['good', 'No issues found'],
  CHANGES_DETECTED: ['warn', 'Changed'],
  HIGH_RISK: ['bad', 'High risk'],
  REVIEW: ['warn', 'Needs review'],
  NO_BASELINE: ['warn', 'Not verified'],
  ANALYSIS_FAILED: ['bad', 'Not analysed'],
};

// [tone, label] for a scan's overall verdict.
export function verdict(code, integrityStatus) {
  if (code === 'CLEAN' && integrityStatus === 'CLEAN') return ['good', 'Matches original'];
  return VERDICTS[code] || ['neutral', 'No result'];
}

// The backend's risk levels (core/scoring.py): low < 20, medium < 45, high < 70, critical.
export const RISK_BANDS = [['Low', 0, 20], ['Medium', 20, 45], ['High', 45, 70], ['Critical', 70, 100]];

export function riskTone(level) {
  return { LOW: 'good', MEDIUM: 'warn', HIGH: 'bad', CRITICAL: 'bad' }[level] || 'neutral';
}

export function riskLabel(level) {
  return level && level !== 'UNKNOWN' ? level[0] + level.slice(1).toLowerCase() : 'Not scored';
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const SEVERITY_TONE = { critical: 'bad', high: 'bad', medium: 'warn', low: 'neutral', info: 'neutral' };

// ------------------------------------------------------------- formatting --

export function bytes(n) {
  if (typeof n !== 'number') return '—';
  const units = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function dateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export function shortHash(h, n = 10) {
  if (!h) return '—';
  return h.length > n * 2 ? `${h.slice(0, n)}…${h.slice(-6)}` : h;
}

export function plural(n, one, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

export function saveJson(name, data) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
