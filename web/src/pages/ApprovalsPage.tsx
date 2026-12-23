import React, { useEffect, useState } from 'react'
import { Check, X, Bell, Send, Clock } from 'lucide-react'
import { apiFetch, ApprovalRequest, formatTime, WebhookConfig } from '../api'

interface ApprovalsPageProps {
  onChanged?: () => void
  pendingCount?: number
}

const PAGE_SIZE = 50

const statusMeta: Record<string, { label: string; cls: string }> = {
  pending: { label: '待审批', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  approved: { label: '已批准待执行', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  executed: { label: '已执行', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  rejected: { label: '已拒绝', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
  expired: { label: '已过期', cls: 'bg-slate-100 text-slate-500 border-slate-200' },
}

export const ApprovalsPage: React.FC<ApprovalsPageProps> = ({ onChanged, pendingCount }) => {
  const [filter, setFilter] = useState<'pending' | 'all'>('pending')
  const [items, setItems] = useState<ApprovalRequest[]>([])
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)
  const [listErr, setListErr] = useState('')
  const [actionErr, setActionErr] = useState('')
  const [comments, setComments] = useState<Record<string, string>>({})
  const [showWebhook, setShowWebhook] = useState(false)

  // Webhook state
  const [wh, setWh] = useState<WebhookConfig>({
    enabled: false,
    provider: 'feishu',
    url: '',
    secret: '',
    chat_id: '',
    public_url: '',
  })
  const [hasWhSecret, setHasWhSecret] = useState(false)
  const [whMsg, setWhMsg] = useState('')

  const load = async (targetOffset = offset) => {
    setListErr('')
    try {
      const res = await apiFetch<{ items: ApprovalRequest[]; total?: number }>(`/approvals?status=${filter}&limit=${PAGE_SIZE}&offset=${targetOffset}`)
      const nextItems = res.items || []
      const nextTotal = typeof res.total === 'number' ? res.total : nextItems.length
      if (nextItems.length === 0 && targetOffset > 0 && nextTotal > 0) {
        const lastOffset = Math.floor((nextTotal - 1) / PAGE_SIZE) * PAGE_SIZE
        setTotal(nextTotal)
        setOffset(lastOffset)
        return
      }
      setItems(nextItems)
      setTotal(nextTotal)
    } catch (err: any) {
      setListErr(err?.message || '加载审批列表失败')
    }
  }

  const loadWebhook = async () => {
    try {
      const res = await apiFetch<{ config: WebhookConfig; has_secret: boolean }>('/settings/webhook')
      setWh({ ...res.config, secret: '' })
      setHasWhSecret(res.has_secret)
    } catch (err: any) {
      setWhMsg('加载通知配置失败: ' + (err?.message || '未知错误'))
    }
  }

  useEffect(() => {
    load(offset)
  }, [filter, offset, pendingCount])

  useEffect(() => {
    loadWebhook()
  }, [])

  const act = async (id: string, action: 'approve' | 'reject') => {
    setActionErr('')
    try {
      await apiFetch(`/approvals/${id}/${action}`, {
        method: 'POST',
        body: JSON.stringify({ comment: comments[id] || '' }),
      })
      await load(offset)
      onChanged?.()
    } catch (err: any) {
      setActionErr(err?.message || '审批操作失败')
      await load(offset)
    }
  }

  const saveWebhook = async () => {
    setWhMsg('')
    try {
      const res = await apiFetch<{ message: string; has_secret: boolean }>('/settings/webhook', {
        method: 'PUT',
        body: JSON.stringify(wh),
      })
      setHasWhSecret(res.has_secret)
      setWh((p) => ({ ...p, secret: '' }))
      setWhMsg('Webhook 配置已加密保存')
    } catch (err: any) {
      setWhMsg('保存失败: ' + err.message)
    }
  }

  const testWebhook = async () => {
    setWhMsg('')
    try {
      await apiFetch('/settings/webhook/test', {
        method: 'POST',
        body: JSON.stringify(wh),
      })
      setWhMsg('测试消息已发送，请检查通知群/设备')
    } catch (err: any) {
      setWhMsg('发送失败: ' + err.message)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">人工审批队列 (HITL)</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            每次批准均绑定请求规范化 SHA-256 指纹且仅限单次使用，防止 Agent 在获批后篡改参数。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 text-xs">
            <button
              onClick={() => { setFilter('pending'); setOffset(0) }}
              className={`px-3 py-1.5 rounded-md font-medium ${
                filter === 'pending' ? 'bg-indigo-600 text-white' : 'text-slate-600'
              }`}
            >
              待审批
            </button>
            <button
              onClick={() => { setFilter('all'); setOffset(0) }}
              className={`px-3 py-1.5 rounded-md font-medium ${
                filter === 'all' ? 'bg-indigo-600 text-white' : 'text-slate-600'
              }`}
            >
              全部记录
            </button>
          </div>
          <button
            onClick={() => setShowWebhook(!showWebhook)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <Bell className="h-3.5 w-3.5" />
            通知配置
          </button>
        </div>
      </div>

      {showWebhook && (
        <div className="rounded-xl bg-white border border-slate-200 p-4 shadow-sm space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-800">审批提醒 Webhook（飞书 / 钉钉 / Telegram / Bark / 通用）</h3>
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={wh.enabled}
                onChange={(e) => setWh({ ...wh, enabled: e.target.checked })}
              />
              启用推送
            </label>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block text-[11px] font-medium text-slate-600 mb-1">通知渠道</label>
              <select
                value={wh.provider}
                onChange={(e) => setWh({ ...wh, provider: e.target.value as any })}
                className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
              >
                <option value="feishu">飞书机器人 Webhook</option>
                <option value="dingtalk">钉钉机器人 Webhook</option>
                <option value="telegram">Telegram Bot</option>
                <option value="bark">Bark (iOS 推送)</option>
                <option value="generic">通用 JSON Webhook</option>
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="block text-[11px] font-medium text-slate-600 mb-1">
                Webhook URL{wh.provider === 'telegram' ? '（可选，留空自动使用 api.telegram.org）' : ''}
              </label>
              <input
                type="text"
                value={wh.url}
                onChange={(e) => setWh({ ...wh, url: e.target.value })}
                placeholder={wh.provider === 'telegram' ? '留空自动使用 https://api.telegram.org/bot<TOKEN>/sendMessage' : 'https://open.feishu.cn/open-apis/bot/v2/hook/...'}
                className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-600 mb-1">
                Token / Secret{wh.provider === 'telegram' ? '（Bot Token）' : '（可选）'}{hasWhSecret && <span className="text-emerald-600 ml-1">已配置</span>}
              </label>
              <input
                type="password"
                value={wh.secret || ''}
                onChange={(e) => setWh({ ...wh, secret: e.target.value })}
                placeholder="Telegram Bot Token 等"
                className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-600 mb-1">
                Chat ID{wh.provider === 'telegram' ? '（Telegram 必填）' : '（Telegram）'}
              </label>
              <input
                type="text"
                value={wh.chat_id || ''}
                onChange={(e) => setWh({ ...wh, chat_id: e.target.value })}
                placeholder={wh.provider === 'telegram' ? '必填，例如 -1001234567890' : '可选'}
                className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-600 mb-1">控制台访问地址（可选）</label>
              <input
                type="text"
                value={wh.public_url || ''}
                onChange={(e) => setWh({ ...wh, public_url: e.target.value })}
                placeholder="https://gw.example.com"
                className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </div>
          </div>
          {whMsg && <div className="text-xs text-indigo-700 bg-indigo-50 border border-indigo-200 rounded-lg px-3 py-1.5">{whMsg}</div>}
          <div className="flex justify-end gap-2">
            <button
              onClick={testWebhook}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <Send className="h-3.5 w-3.5" />
              发送测试
            </button>
            <button
              onClick={saveWebhook}
              className="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700"
            >
              保存通知配置
            </button>
          </div>
        </div>
      )}

      {actionErr && (
        <div className="rounded-lg bg-rose-50 border border-rose-200 px-3 py-2 text-xs text-rose-700">{actionErr}</div>
      )}
      {listErr && (
        <div className="rounded-lg bg-rose-50 border border-rose-200 px-3 py-2 text-xs text-rose-700">{listErr}</div>
      )}

      {items.length === 0 ? (
        <div className="rounded-xl bg-white p-12 text-center border border-dashed border-slate-300 text-sm text-slate-400">
          当前没有{filter === 'pending' ? '待审批' : ''}记录
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((req) => {
            const sm = statusMeta[req.status] || statusMeta.pending
            return (
              <div key={req.id} className="rounded-xl bg-white border border-slate-200 p-4 shadow-sm space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className={`text-[11px] px-2 py-0.5 rounded-full border font-medium ${sm.cls}`}>
                        {sm.label}
                      </span>
                      <span className="text-xs font-semibold text-slate-900">
                        {req.agent_name} → <span className="font-mono text-indigo-600">{req.target_name}</span>
                      </span>
                      <span className="text-[11px] text-slate-400 font-mono">{req.action_type}</span>
                    </div>
                    <p className="text-[11px] text-slate-400 flex items-center gap-1">
                      <Clock className="h-3 w-3" />
                      发起于 {formatTime(req.created_at)} · 过期于 {formatTime(req.expires_at)}
                    </p>
                  </div>
                  <span className="text-[10px] font-mono text-slate-400">ID: {req.id.slice(0, 8)}</span>
                </div>

                <pre className="rounded-lg bg-slate-900 text-amber-200 p-3 text-xs font-mono overflow-x-auto">
                  {req.normalized_payload}
                </pre>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs text-slate-600">
                  <div>
                    <span className="font-medium text-slate-700">Agent 说明：</span>
                    {req.reason || '未填写'}
                  </div>
                  <div>
                    <span className="font-medium text-slate-700">影响预估：</span>
                    {req.impact_preview || '-'}
                  </div>
                </div>

                {req.status === 'pending' ? (
                  <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-100">
                    <input
                      type="text"
                      value={comments[req.id] || ''}
                      onChange={(e) => setComments((p) => ({ ...p, [req.id]: e.target.value }))}
                      placeholder="审批备注（可选）"
                      className="flex-1 min-w-[180px] rounded-lg border border-slate-300 px-3 py-1.5 text-xs outline-none focus:border-indigo-500"
                    />
                    <button
                      onClick={() => act(req.id, 'reject')}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-200 px-3.5 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-50"
                    >
                      <X className="h-3.5 w-3.5" />
                      拒绝
                    </button>
                    <button
                      onClick={() => act(req.id, 'approve')}
                      className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700"
                    >
                      <Check className="h-3.5 w-3.5" />
                      批准（单次有效）
                    </button>
                  </div>
                ) : (
                  (req.approved_by || req.exec_outcome) && (
                    <div className="text-[11px] text-slate-500 pt-2 border-t border-slate-100 space-y-1">
                      {req.approved_by && (
                        <div>
                          处理人：{req.approved_by} {req.comment ? `· 审批备注：${req.comment}` : ''}
                        </div>
                      )}
                      {req.exec_outcome && (
                        <div className="text-rose-600 font-medium">
                          执行结果异常：{req.exec_outcome}
                        </div>
                      )}
                    </div>
                  )
                )}
              </div>
            )
          })}
        </div>
      )}

      {(total > PAGE_SIZE || offset > 0) && (
        <div className="flex items-center justify-between text-xs text-slate-600 pt-1">
          <span>
            共 {total} 条记录{items.length > 0 ? ` · 当前 ${offset + 1}-${Math.min(offset + items.length, total)}` : ''}
          </span>
          <div className="flex gap-2">
            <button
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              className="rounded-lg border border-slate-200 bg-white px-3 py-1 disabled:opacity-40"
            >
              上一页
            </button>
            <button
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => setOffset(offset + PAGE_SIZE)}
              className="rounded-lg border border-slate-200 bg-white px-3 py-1 disabled:opacity-40"
            >
              下一页
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
