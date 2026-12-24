// The product mark: two leaves joined to a root.
export default function Mark({ className }) {
  return (
    <svg viewBox="0 0 20 20" className={className} aria-hidden="true">
      <path d="M10 6v4M4 14v-4h12v4" fill="none" stroke="currentColor" strokeWidth="1.5" />
      <path d="M7.5 1.5h5v5h-5zM1.5 13.5h5v5h-5zM13.5 13.5h5v5h-5z" fill="currentColor" />
    </svg>
  );
}
