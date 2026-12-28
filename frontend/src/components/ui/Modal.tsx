import type { ReactNode } from 'react';
import { X } from 'lucide-react';

export function Modal({
  open,
  title,
  onClose,
  children,
  footer,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true">
      <div className="w-full max-w-lg rounded-[3px] border border-night-600 bg-night-800 p-4 shadow-2xl">
        <div className="mb-3 flex items-start justify-between border-b border-night-600/60 pb-2">
          <h3 className="text-[15px] font-semibold text-white">{title}</h3>
          <button onClick={onClose} aria-label="Fermer" className="rounded p-1 text-steel-400 hover:bg-night-700">
            <X size={18} />
          </button>
        </div>
        <div className="space-y-3 text-[12px]">{children}</div>
        {footer && <div className="mt-5 flex justify-end gap-2">{footer}</div>}
      </div>
    </div>
  );
}
