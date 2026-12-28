import React from 'react';
import type { IocType } from '../lib/types';

const TYPE_STYLES: Record<string, string> = {
  IPV4: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  IPV6: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  DOMAIN: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
  URL: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
  MD5: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  SHA1: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  SHA256: 'bg-teal-500/15 text-teal-300 border-teal-500/30',
  EMAIL: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30',
  UNKNOWN: 'bg-slate-600/20 text-slate-300 border-slate-500/30',
};

export const IocTypeBadge: React.FC<{ type?: IocType | string | null }> = ({ type }) => {
  const key = String(type || 'UNKNOWN').toUpperCase();
  const cls = TYPE_STYLES[key] || TYPE_STYLES.UNKNOWN;
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide whitespace-nowrap ${cls}`}
    >
      {key}
    </span>
  );
};
