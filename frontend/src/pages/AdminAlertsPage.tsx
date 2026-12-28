import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Loader2,
  Save,
  Send,
  ShieldCheck,
  Webhook,
} from 'lucide-react';
import { api, extractErrorMessage } from '../lib/api';
import type { AlertConfig } from '../lib/types';
import { isPrivateOrReservedIp } from '../lib/iocUtils';
import { GlossaryTooltip } from '../components/GlossaryTooltip';
import { useToast } from '../components/Toast';

export const AdminAlertsPage: React.FC = () => {
  const toast = useToast();
  const [config, setConfig] = useState<AlertConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState<'webhook' | 'telegram' | null>(null);

  const [webhookEnabled, setWebhookEnabled] = useState(false);
  const [webhookUrl, setWebhookUrl] = useState('');
  const [webhookSecret, setWebhookSecret] = useState('');
  const [telegramEnabled, setTelegramEnabled] = useState(false);
  const [telegramBotToken, setTelegramBotToken] = useState('');
  const [telegramChatId, setTelegramChatId] = useState('');

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<AlertConfig>('/admin/alerts/config');
      setConfig(data);
      setWebhookEnabled(Boolean(data.webhookEnabled));
      setWebhookUrl(data.webhookUrl || '');
      setTelegramEnabled(Boolean(data.telegramEnabled));
      setTelegramChatId(data.telegramChatId || '');
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const webhookIsPrivate = Boolean(webhookUrl.trim()) && isPrivateOrReservedIp(webhookUrl.trim());

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const { data } = await api.put<AlertConfig>('/admin/alerts/config', {
        webhookEnabled,
        webhookUrl: webhookUrl.trim() || undefined,
        webhookSecret: webhookSecret.trim() || undefined,
        telegramEnabled,
        telegramBotToken: telegramBotToken.trim() || undefined,
        telegramChatId: telegramChatId.trim() || undefined,
      });
      setConfig(data);
      setWebhookSecret('');
      setTelegramBotToken('');
      toast.success('Đã lưu cấu hình cảnh báo ngoài.');
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async (channel: 'webhook' | 'telegram') => {
    setTesting(channel);
    try {
      const { data } = await api.post<{ ok: boolean; message: string }>('/admin/alerts/test', {
        channel,
      });
      if (data.ok) toast.success(data.message || `Kiểm thử ${channel} thành công!`);
      else toast.warning(data.message || `Kiểm thử ${channel} chưa thành công.`);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setTesting(null);
    }
  };

  if (loading) {
    return (
      <div className="soc-card py-14 text-center text-slate-400 text-sm">
        <Loader2 className="h-5 w-5 animate-spin inline mr-2 text-cyan-400" />
        Đang tải cấu hình cảnh báo...
      </div>
    );
  }

  return (
    <form onSubmit={handleSave} className="max-w-3xl mx-auto space-y-5 animate-fade-in">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white flex items-center">
          Kênh cảnh báo ngoài (Webhook & Telegram)
          <GlossaryTooltip termKey="SSRF" />
        </h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Mặc định tắt trong môi trường lab. Các secret luôn được ẩn (masked) sau khi lưu và kiểm tra PrivateIpGuard trước khi gọi ra ngoài.
        </p>
      </div>

      {/* Webhook */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Webhook className="h-5 w-5 text-cyan-400" />
            <div>
              <h2 className="text-sm font-semibold text-white">Webhook HTTPS</h2>
              <p className="text-[11px] text-slate-400">
                Trạng thái secret:{' '}
                {config?.hasWebhookSecret ? (
                  <span className="text-emerald-300">Đã cấu hình (masked)</span>
                ) : (
                  <span className="text-slate-500">Chưa thiết lập</span>
                )}
              </p>
            </div>
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={webhookEnabled}
              onChange={(e) => setWebhookEnabled(e.target.checked)}
              className="rounded border-border bg-surface text-cyan-500 h-4 w-4"
            />
            Bật
          </label>
        </div>

        <div>
          <label className="soc-label">Webhook URL</label>
          <input
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
            placeholder="https://hooks.slack.com/services/..."
            className={`soc-input font-mono text-xs ${webhookIsPrivate ? 'border-amber-500/70' : ''}`}
          />
          {webhookIsPrivate && (
            <div className="mt-2 flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-200">
              <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
              <span>
                Phát hiện địa chỉ nội bộ / loopback / metadata! <code className="font-mono">PrivateIpGuard</code> sẽ chặn URL này khi lưu hoặc Test để ngăn tấn công SSRF.
              </span>
            </div>
          )}
        </div>

        <div>
          <label className="soc-label">Webhook Secret mới (để trống nếu giữ nguyên)</label>
          <input
            type="password"
            value={webhookSecret}
            onChange={(e) => setWebhookSecret(e.target.value)}
            placeholder={config?.hasWebhookSecret ? '•••••••• (đã lưu)' : 'Tùy chọn HMAC secret'}
            className="soc-input font-mono text-xs"
          />
        </div>

        <div className="flex justify-end">
          <button
            type="button"
            disabled={testing !== null}
            onClick={() => void handleTest('webhook')}
            className="soc-btn-secondary text-xs"
          >
            {testing === 'webhook' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
            Test Webhook
          </button>
        </div>
      </div>

      {/* Telegram */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 text-indigo-400" />
            <div>
              <h2 className="text-sm font-semibold text-white">Telegram Bot</h2>
              <p className="text-[11px] text-slate-400">
                Trạng thái Bot Token:{' '}
                {config?.hasTelegramToken ? (
                  <span className="text-emerald-300">Đã cấu hình (masked)</span>
                ) : (
                  <span className="text-slate-500">Chưa thiết lập</span>
                )}
              </p>
            </div>
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={telegramEnabled}
              onChange={(e) => setTelegramEnabled(e.target.checked)}
              className="rounded border-border bg-surface text-cyan-500 h-4 w-4"
            />
            Bật
          </label>
        </div>

        <div>
          <label className="soc-label">Telegram Bot Token mới (để trống nếu giữ nguyên)</label>
          <input
            type="password"
            value={telegramBotToken}
            onChange={(e) => setTelegramBotToken(e.target.value)}
            placeholder={config?.hasTelegramToken ? '•••••••• (đã lưu)' : '123456:ABC-DEF...'}
            className="soc-input font-mono text-xs"
          />
        </div>

        <div>
          <label className="soc-label">Chat ID</label>
          <input
            value={telegramChatId}
            onChange={(e) => setTelegramChatId(e.target.value)}
            placeholder="-100123456789"
            className="soc-input font-mono text-xs"
          />
        </div>

        <div className="flex justify-end">
          <button
            type="button"
            disabled={testing !== null}
            onClick={() => void handleTest('telegram')}
            className="soc-btn-secondary text-xs"
          >
            {testing === 'telegram' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
            Test Telegram
          </button>
        </div>
      </div>

      <div className="flex justify-end">
        <button type="submit" disabled={saving} className="soc-btn-primary">
          {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
          Lưu toàn bộ cấu hình
        </button>
      </div>
    </form>
  );
};
