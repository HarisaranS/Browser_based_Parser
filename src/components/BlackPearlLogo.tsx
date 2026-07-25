export function BlackPearlLogo({ className = '' }: { className?: string }) {
  return (
    <img 
      src="/logo.png" 
      alt="BlackPerl Logo" 
      className={`object-contain aspect-square rounded-xl bg-white p-0.5 border border-border-subtle shadow-sm ${className}`} 
    />
  );
}
