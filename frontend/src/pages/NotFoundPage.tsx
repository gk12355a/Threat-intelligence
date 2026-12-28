import React from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, Compass } from 'lucide-react';

export const NotFoundPage: React.FC = () => {
  return (
    <div className="min-h-[65vh] flex items-center justify-center p-4">
      <div className="soc-card max-w-md w-full p-8 text-center space-y-4">
        <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-slate-800/80 border border-border text-cyan-400">
          <Compass className="h-7 w-7" />
        </div>
        <div>
          <div className="font-mono text-xs tracking-widest text-cyan-400 uppercase mb-1">404 — NOT FOUND</div>
          <h1 className="text-xl font-bold text-white">Không tìm thấy trang</h1>
        </div>
        <p className="text-sm text-slate-400">
          Đường dẫn bạn truy cập không tồn tại hoặc đã được di chuyển.
        </p>
        <Link to="/" className="soc-btn-primary">
          <ArrowLeft className="h-4 w-4" />
          Quay về Dashboard
        </Link>
      </div>
    </div>
  );
};
