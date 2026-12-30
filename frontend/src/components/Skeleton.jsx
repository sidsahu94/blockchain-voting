// frontend/src/components/Skeleton.jsx
// Architectural skeleton placeholders for asynchronous network states

export function SkeletonLine({ className = 'h-4 w-full' }) {
  return (
    <div
      className={`bg-stone rounded-xs opacity-80 ${className}`}
      aria-hidden="true"
    />
  );
}

export function SkeletonCardList({ count = 3 }) {
  return (
    <div className="space-y-3" aria-busy="true" aria-label="Loading records">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="ledger-subpanel p-5 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <SkeletonLine className="h-4 w-2/5" />
            <SkeletonLine className="h-4 w-16" />
          </div>
          <SkeletonLine className="h-3 w-3/4" />
        </div>
      ))}
    </div>
  );
}

export function SkeletonDossierGrid({ count = 4 }) {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-4" aria-busy="true" aria-label="Loading candidate dossiers">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="ledger-subpanel p-5 space-y-4">
          <div className="flex items-center gap-4">
            <div className="w-16 h-16 bg-ink/10 rounded-xs shrink-0" aria-hidden="true" />
            <div className="flex-1 space-y-2">
              <SkeletonLine className="h-4 w-3/5" />
              <SkeletonLine className="h-3 w-1/3" />
            </div>
          </div>
          <SkeletonLine className="h-3 w-full" />
          <SkeletonLine className="h-3 w-4/5" />
          <SkeletonLine className="h-9 w-full" />
        </div>
      ))}
    </div>
  );
}

export function AppBootSkeleton() {
  return (
    <div className="min-h-screen bg-paper text-ink p-4 md:p-8" aria-busy="true" aria-label="Initializing SecureChain interface">
      <div className="max-w-7xl mx-auto space-y-8">
        <div className="flex items-center justify-between border-b border-ink/15 pb-6">
          <div className="flex items-center gap-4">
            <div className="w-10 h-10 bg-stone rounded-sm" />
            <div className="space-y-2">
              <SkeletonLine className="h-5 w-40" />
              <SkeletonLine className="h-3 w-28" />
            </div>
          </div>
          <div className="hidden md:flex gap-3">
            <SkeletonLine className="h-9 w-24" />
            <SkeletonLine className="h-9 w-24" />
            <SkeletonLine className="h-9 w-24" />
          </div>
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
          <div className="lg:col-span-3 ledger-panel p-6 space-y-6">
            <SkeletonLine className="h-6 w-56" />
            <SkeletonLine className="h-4 w-80" />
            <SkeletonDossierGrid count={4} />
          </div>
          <div className="ledger-panel p-6 space-y-4">
            <SkeletonLine className="h-5 w-32" />
            <SkeletonLine className="h-12 w-20" />
            <SkeletonLine className="h-10 w-full" />
            <SkeletonLine className="h-10 w-full" />
            <SkeletonLine className="h-10 w-full" />
          </div>
        </div>
      </div>
    </div>
  );
}
