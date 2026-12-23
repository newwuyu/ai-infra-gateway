import React, { useEffect, useState } from 'react'
import {
  Database,
  Plus,
  Pencil,
  Trash2,
  ShieldCheck,
  ShieldAlert,
  PlugZap,
  X,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react'
import { apiDeleteWithForceConfirm, apiFetch, formatTime, MySQLAdminSecretMeta, MySQLInstance, parseJSON, PendingMySQLCleanup } from '../api'

interface MySQLInstancesPageProps {
  onChanged?: () => void
}

const envBadge: Record<string, string> = {
  dev: 'bg-sky-50 text-sky-700 border-sky-200',
  staging: 'bg-amber-50 text-amber-700 border-amber-200',
  prod: 'bg-rose-50 text-rose-700 border-rose-200',
}

export const MySQLInstancesPage: React.FC<MySQLInstancesPageProps> = ({ onChanged }) => {
  const [items, setItems] = useState<MySQLInstance[]>([])
  const [cleanups, setCleanups] = useState<PendingMySQLCleanup[]>([])
  const [cleanupLoadErr, setCleanupLoadErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<MySQLInstance | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [feedback, setFeedback] = useState<Record<string, any>>({})

  const [name, setName] = useState('')
  const [env, setEnv] = useState<'dev' | 'staging' | 'prod'>('dev')
  const [host, setHost] = useState('')
  const [port, setPort] = useState(3306)
  const [adminUser, setAdminUser] = useState('root')
  const [defaultDB, setDefaultDB] = useState('')
  const [adminPassword, setAdminPassword] = useState('')
  const [description, setDescription] = useState('')
  const [formErr, setFormErr] = useState('')
  const [saving, setSaving] = useState(false)

  const load = async () => {
    setLoading(true)
    setCleanupLoadErr('')
    try {
      const res = await apiFetch<{ items: MySQLInstance[] }>('/mysql-instances')
      setItems(res.items || [])
      try {
        const cl = await apiFetch<{ items: PendingMySQLCleanup[] }>('/mysql-cleanups')
        setCleanups(cl.items || [])
      } catch (clErr: any) {
        setCleanupLoadErr(clErr?.message || '读取待清理 MySQL 账号队列失败')
      }
    } finally {
      setLoading(false)
    }
  }

  const handleRetryCleanup = async (c: PendingMySQLCleanup) => {
    setBusyId(c.id)
    try {
      const res = await apiFetch<{ message: string }>(`/mysql-cleanups/${c.id}/retry`, { method: 'POST' })
      alert(res.message || '清理成功')
      await load()
    } catch (err: any) {
      alert(err?.message || '重试清理失败')
      await load()
    } finally {
      setBusyId(null)
    }
  }

  const handleDismissCleanup = async (c: PendingMySQLCleanup) => {
    if (!confirm(`确认已在目标 MySQL 人工清理了账号 ${c.ro_user} / ${c.rw_user} 吗？`)) return
    try {
      await apiFetch(`/mysql-cleanups/${c.id}`, { method: 'DELETE' })
      await load()
    } catch (err: any) {
      alert(err?.message || '操作失败')
    }
  }

  useEffect(() => {
    load()
  }, [])

  const openCreate = () => {
    setEditing(null)
    setName('')
    setEnv('dev')
    setHost('')
    setPort(3306)
    setAdminUser('root')
    setDefaultDB('')
    setAdminPassword('')
    setDescription('')
    setFormErr('')
    setModalOpen(true)
  }

  const openEdit = (m: MySQLInstance) => {
    setEditing(m)
    setName(m.name)
    setEnv(m.env)
    setHost(m.host)
    setPort(m.port)
    setAdminUser(m.admin_user)
    setDefaultDB(m.default_db)
    setAdminPassword('')
    setDescription(m.description || '')
    setFormErr('')
    setModalOpen(true)
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setFormErr('')
    setSaving(true)
    try {
      const payload = {
        name,
        env,
        host,
        port: Number(port),
        admin_user: adminUser,
        default_db: defaultDB.replace(/，/g, ',').trim(),
        description,
        secret: { admin_password: adminPassword },
      }
      if (editing) {
        const res = await apiFetch<{ cleanup_warnings?: string[]; orphan_users?: string[]; cleanup_persist_failed?: boolean }>(`/mysql-instances/${editing.id}`, { method: 'PUT', body: JSON.stringify(payload) })
        if (res?.cleanup_warnings?.length) {
          const orphanHint = res.orphan_users?.length ? `（可能遗留账号：${res.orphan_users.join(', ')}）` : ''
          const persistHint = res.cleanup_persist_failed ? '【警告：写入待清理队列失败，请立即手工回收上述账号】' : '（已加入待清理队列，可稍后重试）'
          setFeedback((p) => ({
            ...p,
            [editing.id]: {
              ready: false,
              message: `实例已保存，旧授权已禁用，但远端旧账号清理失败：${res.cleanup_warnings!.join('；')}${orphanHint}${persistHint}`,
            },
          }))
        } else {
          setFeedback((p) => {
            const next = { ...p }
            delete next[editing.id]
            return next
          })
        }
      } else {
        await apiFetch('/mysql-instances', { method: 'POST', body: JSON.stringify(payload) })
      }
      setModalOpen(false)
      await load()
      onChanged?.()
    } catch (err: any) {
      setFormErr(err.message || '保存失败')
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (m: MySQLInstance) => {
    if (!confirm(`确认删除 MySQL 实例「${m.name}」吗？网关将尝试清理所有自动创建的 agw_* 账号。`)) return
    const res = await apiDeleteWithForceConfirm(`/mysql-instances/${m.id}`)
    if (!res.ok) return
    await load()
    onChanged?.()
  }

  const handleProvision = async (m: MySQLInstance) => {
    setBusyId(m.id)
    try {
      const res = await apiFetch(`/mysql-instances/${m.id}/provision`, { method: 'POST' })
      setFeedback((p) => ({ ...p, [m.id]: res }))
      await load()
      onChanged?.()
    } catch (err: any) {
      setFeedback((p) => ({ ...p, [m.id]: { ready: false, message: err?.message || '检测失败' } }))
      await load()
    } finally {
      setBusyId(null)
    }
  }

  const editingMeta = editing ? parseJSON<MySQLAdminSecretMeta>(editing.secret_meta) : {}

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">MySQL 实例管理（原生 GRANT 最小权限隔离）</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            录入具备建号/授权权限的管理账号，可限定数据库范围，留空允许从所有库中授权；每次为 Agent 绑定策略时，网关自动在目标 MySQL 创建专属 <code>agw_ro_*</code> / <code>agw_rw_*</code> 账号并精确 <code>GRANT</code>，解绑自动 <code>DROP USER</code>。
          </p>
        </div>
        <button
          onClick={openCreate}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-700"
        >
          <Plus className="h-4 w-4" />
          新增 MySQL 实例
        </button>
      </div>

      {cleanupLoadErr && (
        <div className="rounded-xl bg-rose-50 border border-rose-200 px-4 py-3 text-xs text-rose-800 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 text-rose-600 shrink-0" />
          <span>待清理 MySQL 账号队列不可读：{cleanupLoadErr}（无法确认是否存在遗留账号，请刷新重试）</span>
        </div>
      )}

      {cleanups.length > 0 && (
        <div className="rounded-xl bg-amber-50 border border-amber-200 p-4 space-y-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-amber-900">
            <AlertTriangle className="h-4 w-4 text-amber-600 shrink-0" />
            存在 {cleanups.length} 条待清理的远端 MySQL 遗留账号任务（换库/回滚/强制删除时清理失败）
          </div>
          <div className="space-y-2">
            {cleanups.map((cl) => (
              <div key={cl.id} className="rounded-lg bg-white border border-amber-200 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="space-y-0.5 min-w-0">
                  <div className="font-mono text-slate-800">
                    {cl.instance_name || cl.host} ({cl.host}:{cl.port}/{cl.default_db}) → <span className="text-rose-700">{cl.ro_user}, {cl.rw_user}</span>
                  </div>
                  <div className="text-[11px] text-amber-800 break-all">最近错误：{cl.last_error}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    disabled={busyId === cl.id}
                    onClick={() => handleRetryCleanup(cl)}
                    className="rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700 disabled:opacity-50"
                  >
                    {busyId === cl.id ? '重试中...' : '重试清理'}
                  </button>
                  <button
                    onClick={() => handleDismissCleanup(cl)}
                    className="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-[11px] text-slate-600 hover:bg-slate-50"
                  >
                    标记已清理
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {loading ? (
        <div className="rounded-xl bg-white p-10 text-center text-sm text-slate-400 border border-slate-200">加载中...</div>
      ) : items.length === 0 ? (
        <div className="rounded-xl bg-white p-12 text-center border border-dashed border-slate-300">
          <p className="text-sm font-medium text-slate-700">尚未添加 MySQL 实例</p>
          <p className="text-xs text-slate-400 mt-1">纳管时将自动探测 <code>CREATE USER</code> / <code>GRANT</code> / <code>DROP USER</code> 权限。</p>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {items.map((m) => {
            const meta = parseJSON<MySQLAdminSecretMeta>(m.secret_meta)
            const fb = feedback[m.id]
            return (
              <div key={m.id} className="rounded-xl bg-white border border-slate-200 p-4 shadow-sm space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div className="h-9 w-9 rounded-lg flex items-center justify-center bg-indigo-50 text-indigo-600">
                      <Database className="h-5 w-5" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold text-sm text-slate-900 font-mono">{m.name}</span>
                        <span className={`text-[11px] px-1.5 py-0.5 rounded border font-medium ${envBadge[m.env]}`}>{m.env}</span>
                        <span
                          className={`inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded-full font-medium ${
                            m.ready ? 'bg-emerald-50 text-emerald-700 border border-emerald-200' : 'bg-amber-50 text-amber-700 border border-amber-200'
                          }`}
                        >
                          {m.ready ? <ShieldCheck className="h-3 w-3" /> : <ShieldAlert className="h-3 w-3" />}
                          {m.ready ? `已就绪 · ${m.server_version || 'MySQL'}` : '未通过纳管检测'}
                        </span>
                      </div>
                      <p className="text-xs text-slate-500 font-mono mt-0.5">
                        管理: {m.admin_user}@{m.host}:{m.port} / <span className="text-indigo-600">{m.default_db || '所有库'}</span>
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      onClick={() => handleProvision(m)}
                      disabled={busyId === m.id}
                      className="inline-flex items-center gap-1 rounded-md bg-indigo-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
                    >
                      <PlugZap className="h-3.5 w-3.5" />
                      {busyId === m.id ? '检测中...' : '检测并纳管'}
                    </button>
                    <button onClick={() => openEdit(m)} className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100">
                      <Pencil className="h-4 w-4" />
                    </button>
                    <button onClick={() => handleDelete(m)} className="rounded-md p-1.5 text-slate-400 hover:bg-rose-50 hover:text-rose-600">
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-600">
                  <span className="rounded bg-slate-100 px-2 py-0.5">
                    管理密码: {meta.has_admin_password ? 'AES-256-GCM 已加密' : '未配置'}
                  </span>
                  {m.last_check_at && <span className="text-slate-400 ml-auto">{formatTime(m.last_check_at)}</span>}
                </div>

                {(fb || m.last_check_msg) && (
                  <div
                    className={`rounded-lg px-3 py-2 text-xs border flex items-center gap-1.5 font-medium ${
                      (fb ? fb.ready : m.ready)
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                        : 'bg-rose-50 border-rose-200 text-rose-800'
                    }`}
                  >
                    {(fb ? fb.ready : m.ready) ? <CheckCircle2 className="h-3.5 w-3.5 shrink-0" /> : <AlertTriangle className="h-3.5 w-3.5 shrink-0" />}
                    <span>{fb?.message || m.last_check_msg}</span>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
          <div className="w-full max-w-lg rounded-2xl bg-white shadow-2xl border border-slate-200">
            <div className="flex items-center justify-between px-5 py-4 border-b border-slate-100">
              <h3 className="text-base font-semibold text-slate-900">{editing ? `编辑 MySQL 实例 · ${editing.name}` : '新增 MySQL 实例'}</h3>
              <button onClick={() => setModalOpen(false)} className="text-slate-400 hover:text-slate-700">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleSave} className="p-5 space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">逻辑别名 *</label>
                  <input value={name} onChange={(e) => setName(e.target.value)} placeholder="prod-order-db" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" required />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">环境</label>
                  <select value={env} onChange={(e) => setEnv(e.target.value as any)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
                    <option value="dev">dev</option>
                    <option value="staging">staging</option>
                    <option value="prod">prod</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <label className="block text-xs font-medium text-slate-700 mb-1">主机地址 / IP *</label>
                  <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="10.0.1.30" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" required />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">端口</label>
                  <input type="number" value={port} onChange={(e) => setPort(Number(e.target.value))} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" required />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">管理账号（需建号与授权权限）*</label>
                  <input value={adminUser} onChange={(e) => setAdminUser(e.target.value)} placeholder="root 或授权管理员" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" required />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">数据库范围（逗号分隔，留空可选所有库）</label>
                  <input value={defaultDB} onChange={(e) => setDefaultDB(e.target.value)} placeholder="app_db, orders_db" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
                </div>
              </div>
              <div className="rounded-xl bg-slate-50 border border-slate-200 p-3.5 space-y-2">
                <div className="text-xs font-medium text-slate-700">管理账号密码（只写不可读，仅用于自动创建/清理 agw_* 账号）</div>
                <input type="password" value={adminPassword} onChange={(e) => setAdminPassword(e.target.value)} placeholder={editingMeta.has_admin_password ? '已配置（留空保持不变）' : '输入管理账号密码'} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm" />
              </div>
              <input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="备注说明（可选）" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />

              {formErr && <div className="rounded-lg bg-rose-50 border border-rose-200 px-3 py-2 text-xs text-rose-700">{formErr}</div>}

              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setModalOpen(false)} className="rounded-lg border border-slate-200 px-4 py-2 text-xs text-slate-700">取消</button>
                <button type="submit" disabled={saving} className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-60">
                  {saving ? '保存中...' : '保存实例'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
