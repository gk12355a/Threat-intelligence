import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, extractErrorMessage } from '../../lib/api';
import type { CaseItem, PageResponse } from '../../lib/types';
import { Modal } from '../Modal';

export interface IocAttachCaseModalProps {
  open: boolean;
  iocId: number;
  onClose: () => void;
  onSuccess: (message: string) => void;
  onError: (message: string) => void;
}

export const IocAttachCaseModal: React.FC<IocAttachCaseModalProps> = ({
  open,
  iocId,
  onClose,
  onSuccess,
  onError,
}) => {
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState('');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    api
      .get<PageResponse<CaseItem>>('/cases', { params: { page: 1, size: 50 } })
      .then(({ data }) => {
        if (cancelled) return;
        const items = data.items || [];
        setCases(items);
        if (items.length && !selectedCaseId) {
          setSelectedCaseId(String(items[0].id));
        }
      })
      .catch((err) => {
        if (!cancelled) onError(extractErrorMessage(err));
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  const handleAttach = async () => {
    if (!selectedCaseId) return;
    setSubmitting(true);
    try {
      await api.post(`/cases/${selectedCaseId}/iocs`, { iocId });
      onSuccess('Đã gắn IOC vào Case điều tra.');
      onClose();
    } catch (err) {
      onError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Thêm IOC vào Case điều tra"
      size="sm"
      footer={
        <>
          <button type="button" onClick={onClose} className="soc-btn-secondary">
            Hủy
          </button>
          <button
            type="button"
            onClick={() => void handleAttach()}
            disabled={submitting || !selectedCaseId}
            className="soc-btn-primary"
          >
            {submitting ? 'Đang thêm...' : 'Thêm vào Case'}
          </button>
        </>
      }
    >
      {cases.length === 0 ? (
        <div className="text-sm text-slate-400 space-y-2">
          <p>Chưa có Case điều tra nào.</p>
          <Link to="/cases" className="text-cyan-400 hover:underline">
            Tạo Case mới →
          </Link>
        </div>
      ) : (
        <div>
          <label className="soc-label">Chọn Case</label>
          <select
            value={selectedCaseId}
            onChange={(e) => setSelectedCaseId(e.target.value)}
            className="soc-select w-full"
          >
            {cases.map((item) => (
              <option key={item.id} value={item.id}>
                #{item.id} — {item.title} ({item.status})
              </option>
            ))}
          </select>
        </div>
      )}
    </Modal>
  );
};
