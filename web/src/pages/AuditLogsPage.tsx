import React, { useEffect, useState } from 'react'
import { Search, RefreshCw, X } from 'lucide-react'
import { apiFetch, AuditLog, formatTime } from '../api'

const decBadge: Record<string, string> = {
  allow: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  require_approval: 'bg-amber-50 text-amber-700 border-amber-200',
  deny: 'bg-rose-50 text-rose-700 border-rose-200',
}

export const AuditLogsPage: React.FC = () => {
  const [items, setItems] = useState<AuditLog[]>([])
  const [decision, setDecision] = useState('all')
  const [keyword, setKeyword] = useState('')
  const [active, setActive] = useState<AuditLog | null>(null)

  const load = async () => {
    const params = new URLSearchParams()
    params.set('limit', '150')
    if (decision !== 'all') params.set('decision', decision)
    if (keyword.trim()) params.set('keyword', keyword.trim())
    const res = await apiFetch<{ items: AuditLog[] }>(`/audit-logs?${params.toString()}`)
    setItems(res.items || [])
  }

  useEffect(() => {
    load()
  }, [decision])

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">全链路操作日志</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            记录所有 AI Agent 请求（含实例/模板/审批查询、SQL/SSH 执行）、AST 改写结果、命中规则与脱敏摘要；SSH 非零退出标记为 nonzero。
          </p>
        </div>

        <div className="flex items-center gap-2">
          <select
            value={decision}
            onChange={(e) => setDecision(e.target.value)}
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
          >
            <option value="all">全部判定</option>
            <option value="allow">仅放行</option>
            <option value="require_approval">仅需审批</option>
            <option value="deny">仅拦截</option>
          </select>
          <div className="relative">
            <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-2" />
            <input
              type="text"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && load()}
              placeholder="搜索 SQL/命令/规则..."
              className="rounded-lg border border-slate-200 bg-white pl-8 pr-3 py-1.5 text-xs outline-none focus:border-indigo-500"
            />
          </div>
          <button
            onClick={load}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs hover:bg-slate-50"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            刷新
          </button>
        </div>
      </div>

      <div className="rounded-xl bg-white border border-slate-200 overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-600 border-b border-slate-200">
              <tr>
                <th className="px-4 py-2.5 font-medium">时间</th>
                <th className="px-4 py-2.5 font-medium">Agent → 实例</th>
                <th className="px-4 py-2.5 font-medium">操作指令</th>
                <th className="px-4 py-2.5 font-medium">判定</th>
                <th className="px-4 py-2.5 font-medium">执行状态</th>
                <th className="px-4 py-2.5 font-medium">耗时</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                    暂无审计日志
                  </td>
                </tr>
              ) : (
                items.map((log) => (
                  <tr
                    key={log.id}
                    onClick={() => setActive(log)}
                    className="hover:bg-slate-50 cursor-pointer"
                  >
                    <td className="px-4 py-2.5 whitespace-nowrap text-slate-500">{formatTime(log.created_at)}</td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <span className="font-medium text-slate-800">{log.agent_name || '-'}</span>
                      <span className="text-slate-400 mx-1">→</span>
                      <span className="font-mono text-indigo-600">{log.target_name || '-'}</span>
                    </td>
                    <td className="px-4 py-2.5 max-w-xs truncate font-mono text-slate-700">{log.raw_input || log.action_type}</td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded-full border text-[11px] font-medium ${decBadge[log.decision] || 'bg-slate-100'}`}>
                        {log.decision}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap text-slate-600 font-mono">
                      {log.exec_status} {log.affected_or_exit ? `(${log.affected_or_exit})` : ''}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap text-slate-500">{log.duration_ms}ms</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Detail Slide-over */}
      {active && (
        <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/40" onClick={() => setActive(null)}>
          <div
            className="w-full max-w-xl bg-white h-full shadow-2xl overflow-y-auto p-6 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <div>
                <h3 className="text-base font-semibold text-slate-900">日志详情</h3>
                <p className="text-[11px] font-mono text-slate-400 mt-0.5">TraceID: {active.trace_id}</p>
              </div>
              <button onClick={() => setActive(null)} className="text-slate-400 hover:text-slate-700">
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs bg-slate-50 rounded-lg p-3 border border-slate-200">
              <div><span className="text-slate-400">Agent：</span>{active.agent_name}</div>
              <div><span className="text-slate-400">目标：</span><span className="font-mono">{active.target_name}</span></div>
              <div><span className="text-slate-400">动作：</span><span className="font-mono">{active.action_type}</span></div>
              <div><span className="text-slate-400">命中规则：</span><span className="font-mono">{active.rule_hit}</span></div>
              <div><span className="text-slate-400">判定：</span>{active.decision}</div>
              <div><span className="text-slate-400">耗时：</span>{active.duration_ms}ms</div>
            </div>

            <div>
              <div className="text-xs font-semibold text-slate-700 mb-1">原始请求</div>
              <pre className="rounded-lg bg-slate-900 text-slate-100 p-3 text-xs font-mono overflow-x-auto whitespace-pre-wrap">
                {active.raw_input || '-'}
              </pre>
            </div>

            {active.rewritten_input && (
              <div>
                <div className="text-xs font-semibold text-slate-700 mb-1">AST 改写后指令</div>
                <pre className="rounded-lg bg-indigo-950 text-indigo-100 p-3 text-xs font-mono overflow-x-auto whitespace-pre-wrap">
                  {active.rewritten_input}
                </pre>
              </div>
            )}

            <div>
              <div className="text-xs font-semibold text-slate-700 mb-1">执行结果摘要（已脱敏截断）</div>
              <pre className="rounded-lg bg-slate-50 border border-slate-200 text-slate-700 p-3 text-xs font-mono overflow-x-auto whitespace-pre-wrap max-h-80">
                {active.result_summary || '-'}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
