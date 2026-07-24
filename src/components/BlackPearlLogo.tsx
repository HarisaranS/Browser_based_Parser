export function BlackPearlLogo({ className = '' }: { className?: string }) {
  return (
    <svg viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg" className={className}>
      <path d="M20 2C10.06 2 2 10.06 2 20s8.06 18 18 18 18-8.06 18-18S29.94 2 20 2z" fill="#15171C" stroke="#2A2E38" strokeWidth="1"/>
      <path d="M12 14c0-2 1.5-4 4-4s4 2 4 4v6c0 2-1.5 4-4 4s-4-2-4-4v-6z" fill="#232730" stroke="#3B404D" strokeWidth="0.8"/>
      <path d="M20 14c0-2 1.5-4 4-4s4 2 4 4v6c0 2-1.5 4-4 4s-4-2-4-4v-6z" fill="#232730" stroke="#3B404D" strokeWidth="0.8"/>
      <circle cx="14" cy="16" r="2" fill="#00E676"/>
      <circle cx="26" cy="16" r="2" fill="#00E676"/>
      <path d="M15 24c2.5 3 7.5 3 10 0" stroke="#00E676" strokeWidth="1.2" strokeLinecap="round" fill="none"/>
      <path d="M8 28c4-2 10-3 12-3s8 1 12 3" stroke="#2A2E38" strokeWidth="0.8" fill="none"/>
      <path d="M20 6l2 4h-4l2-4z" fill="#00E676" opacity="0.6"/>
    </svg>
  );
}
