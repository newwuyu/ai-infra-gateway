import React, { useEffect, useState } from 'react'
import {
  Terminal,
  Plus,
  Pencil,
  Trash2,
  ShieldCheck,
  ShieldAlert,
  PlugZap,
  Rocket,
  RefreshCw,
  ArrowUpCircle,
  X,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react'
import { apiFetch, formatTime, parseJSON, SSHHost, SSHHostSecretMeta } from '../api'

interface SSHHostsPageProps {
  onChanged?: () => void
}

const envBadge: Record<string, string> = {
  dev: 'bg-sky-50 text-sky-700 border-sky-200',
  staging: 'bg-amber-50 text-amber-700 border-amber-200',
  prod: 'bg-rose-50 text-rose-700 border-rose-200',
}

function compareSemver(a: string, b: string): number {
  const parse = (s: string): number[] | null => {
    const m = s.trim().match(/^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/i)
    if (!m) return null
    return [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10)]
  }
  const pa = parse(a)
  const pb = parse(b)
  if (!pa || !pb) return NaN
  for (let i = 0; i < 3; i++) {
    if (pa[i] < pb[i]) return -1
    if (pa[i] > pb[i]) return 1
  }
  return 0
}

export const SSHHostsPage: React.FC<SSHHostsPageProps> = ({ onChanged }) => {
  const [items, setItems] = useState<SSHHost[]>([])
  const [expectedVersion, setExpectedVersion] = useState('')
  const [upgradingAll, setUpgradingAll] = useState(false)
  const [batchMsg, setBatchMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [loading, setLoading] = useState(true)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<SSHHost | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [feedback, setFeedback] = useState<Record<string, any>>({})

  const [name, setName] = useState('')
  const [env, setEnv] = useState<'dev' | 'staging' | 'prod'>('dev')
  const [host, setHost] = useState('')
  const [port, setPort] = useState(22)
  const [adminUser, setAdminUser] = useState('root')
  const [authType, setAuthType] = useState<'private_key' | 'password'>('private_key')
  const [execUser, setExecUser] = useState('agw_exec')
  const [runnerPath, setRunnerPath] = useState('/usr/local/bin/gw-runner')
  const [description, setDescription] = useState('')
  const [adminPassword, setAdminPassword] = useState('')
  const [adminPrivateKey, setAdminPrivateKey] = useState('')
  const [adminPassphrase, setAdminPassphrase] = useState('')
  const [clearAdminPassphrase, setClearAdminPassphrase] = useState(false)
  const [resetFingerprint, setResetFingerprint] = useState(false)
  const [formErr, setFormErr] = useState('')
  const [saving, setSaving] = useState(false)

  const load = async () => {
    setLoading(true)
    try {
      const res = await apiFetch<{ items: SSHHost[]; expected_runner_version?: string }>('/ssh-hosts')
      setItems(res.items || [])
      if (res.expected_runner_version) setExpectedVersion(res.expected_runner_version)
    } finally {
      setLoading(false)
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
    setPort(22)
    setAdminUser('root')
    setAuthType('private_key')
    setExecUser('agw_exec')
    setRunnerPath('/usr/local/bin/gw-runner')
    setDescription('')
    setAdminPassword('')
    setAdminPrivateKey('')
    setAdminPassphrase('')
    setClearAdminPassphrase(false)
    setResetFingerprint(false)
    setFormErr('')
    setModalOpen(true)
  }

  const openEdit = (h: SSHHost) => {
    setEditing(h)
    setName(h.name)
    setEnv(h.env)
    setHost(h.host)
    setPort(h.port)
    setAdminUser(h.admin_user)
    setAuthType(h.auth_type)
    setExecUser(h.exec_user || 'agw_exec')
    setRunnerPath(h.runner_path || '/usr/local/bin/gw-runner')
    setDescription(h.description || '')
    setAdminPassword('')
    setAdminPrivateKey('')
    setAdminPassphrase('')
    setClearAdminPassphrase(false)
    setResetFingerprint(false)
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
        auth_type: authType,
        exec_user: execUser,
        runner_path: runnerPath,
        reset_fingerprint: resetFingerprint,
        description,
        secret: {
          admin_password: adminPassword,
          admin_private_key: adminPrivateKey,
          admin_passphrase: adminPassphrase,
          clear_admin_passphrase: clearAdminPassphrase,
        },
      }
      if (editing) {
        await apiFetch(`/ssh-hosts/${editing.id}`, { method: 'PUT', body: JSON.stringify(payload) })
        setFeedback((p) => {
          const next = { ...p }
          delete next[editing.id]
          return next
        })
      } else {
        await apiFetch('/ssh-hosts', { method: 'POST', body: JSON.stringify(payload) })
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

  const refreshFailedHost = async (id: string, message: string) => {
    try {
      await load()
      onChanged?.()
    } catch {
      setItems((items) => items.map((item) => item.id === id ? { ...item, ready: false } : item))
      message += '。无法刷新主机状态，请重新加载页面核对。'
    }
    setFeedback((p) => ({ ...p, [id]: { ok: false, ready: false, connected: false, message } }))
  }

  const handleDelete = async (h: SSHHost) => {
    if (!confirm(`确认删除 SSH 主机「${h.name}」吗？关联的策略将被解绑。`)) return
    try {
      const res = await apiFetch<{ message?: string; cleanup_warning?: string }>(`/ssh-hosts/${h.id}`, { method: 'DELETE' })
      if (res?.cleanup_warning) alert(res.cleanup_warning)
      await load()
      onChanged?.()
    } catch (err: any) {
      await refreshFailedHost(h.id, err.message || '删除失败')
    }
  }

  const handleProbe = async (h: SSHHost) => {
    setBusyId(h.id)
    try {
      const res = await apiFetch(`/ssh-hosts/${h.id}/probe`, { method: 'POST' })
      setFeedback((p) => ({ ...p, [h.id]: res }))
      await load()
    } catch (err: any) {
      setFeedback((p) => ({ ...p, [h.id]: { ok: false, ready: false, connected: false, message: err?.message || '操作失败' } }))
    } finally {
      setBusyId(null)
    }
  }

  const handleTrustAndProvision = async (h: SSHHost, fp: string) => {
    setBusyId(h.id)
    try {
      const expectedConfigVersion = feedback[h.id]?.config_version ?? h.config_version
      if (!expectedConfigVersion) {
        setFeedback((p) => ({ ...p, [h.id]: { ok: false, ready: false, connected: false, message: '缺少探测配置版本号，请先点击「探测指纹」后再绑定' } }))
        return
      }
      const res = await apiFetch(`/ssh-hosts/${h.id}/trust-fingerprint`, {
        method: 'POST',
        body: JSON.stringify({
          fingerprint: fp,
          expected_config_version: expectedConfigVersion,
          expected_updated_at: feedback[h.id]?.host_updated_at || h.updated_at,
        }),
      })
      setFeedback((p) => ({ ...p, [h.id]: { ...res, ok: res.ready } }))
      await load()
      onChanged?.()
    } catch (err: any) {
      await refreshFailedHost(h.id, err?.message || '操作失败')
    } finally {
      setBusyId(null)
    }
  }

  const handleProvision = async (h: SSHHost) => {
    setBusyId(h.id)
    try {
      const res = await apiFetch(`/ssh-hosts/${h.id}/provision`, { method: 'POST' })
      setFeedback((p) => ({ ...p, [h.id]: { ...res, ok: res.ready } }))
      await load()
      onChanged?.()
    } catch (err: any) {
      await refreshFailedHost(h.id, err?.message || '操作失败')
    } finally {
      setBusyId(null)
    }
  }

  const handleCheckRunner = async (h: SSHHost) => {
    setBusyId(h.id)
    try {
      const res = await apiFetch(`/ssh-hosts/${h.id}/check-runner`, { method: 'POST' })
      setFeedback((p) => ({ ...p, [h.id]: { ...res, connected: res.ok } }))
      await load()
      onChanged?.()
    } catch (err: any) {
      await refreshFailedHost(h.id, err?.message || '操作失败')
    } finally {
      setBusyId(null)
    }
  }

  const handleUpgradeAll = async () => {
    setUpgradingAll(true)
    setBatchMsg(null)
    try {
      const res = await apiFetch<{
        upgraded: number
        failed: number
        expected_runner_version: string
        skipped: number
        results?: { id: string; name: string; ok: boolean; skipped?: boolean; message: string }[]
      }>('/ssh-hosts/upgrade-outdated', { method: 'POST' })
      const details = (res.results || []).map((r) => `${r.name}: ${r.skipped ? '已跳过' : r.ok ? '成功' : r.message}`).join(' | ')
      setBatchMsg({
        ok: res.failed === 0,
        text: `批量升级至 v${res.expected_runner_version} 完成：成功 ${res.upgraded} 台，跳过 ${res.skipped || 0} 台，失败 ${res.failed} 台${details ? `（${details}）` : ''}`,
      })
      if (res.results?.length) {
        setFeedback((prev) => {
          const next = { ...prev }
          for (const r of res.results!) {
            if (r.skipped) delete next[r.id]
            else next[r.id] = { ok: r.ok, ready: r.ok, message: r.message }
          }
          return next
        })
      }
      await load()
      onChanged?.()
    } catch (err: any) {
      setBatchMsg({ ok: false, text: err.message || '批量升级失败' })
    } finally {
      setUpgradingAll(false)
    }
  }

  const isOutdated = (h: SSHHost) =>
    Boolean(expectedVersion && h.ready && h.host_key_fp && h.runner_version && compareSemver(h.runner_version, expectedVersion) < 0)
  const isNewer = (h: SSHHost) =>
    Boolean(expectedVersion && h.runner_version && compareSemver(h.runner_version, expectedVersion) > 0)
  const outdatedCount = items.filter((h) => isOutdated(h)).length

  const editingMeta = editing ? parseJSON<SSHHostSecretMeta>(editing.secret_meta) : {}

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">SSH 主机管理（强制 Linux Landlock ABI v3+ 准入）</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            要求 Linux 6.2+（Landlock ABI v3+ 以拦截文件截断），自动部署内置 <code>gw-runner</code>
            {expectedVersion ? <>（当前内置版本 <code className="font-semibold text-slate-700">v{expectedVersion}</code>）</> : null}
            并无损配置低权限执行账号。
          </p>
        </div>
        <div className="flex items-center gap-2">
          {outdatedCount > 0 && (
            <button
              onClick={handleUpgradeAll}
              disabled={upgradingAll}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-amber-700 disabled:opacity-60"
            >
              <ArrowUpCircle className="h-4 w-4" />
              {upgradingAll ? '批量升级中...' : `一键升级过期节点 (${outdatedCount})`}
            </button>
          )}
          <button
            onClick={openCreate}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800"
          >
            <Plus className="h-4 w-4" />
            新增 SSH 主机
          </button>
        </div>
      </div>

      {batchMsg && (
        <div
          className={`rounded-xl px-4 py-2.5 text-xs border flex items-center gap-2 ${
            batchMsg.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-amber-50 border-amber-200 text-amber-800'
          }`}
        >
          {batchMsg.ok ? <CheckCircle2 className="h-4 w-4 shrink-0" /> : <AlertTriangle className="h-4 w-4 shrink-0" />}
          <span>{batchMsg.text}</span>
        </div>
      )}

      {loading ? (
        <div className="rounded-xl bg-white p-10 text-center text-sm text-slate-400 border border-slate-200">加载中...</div>
      ) : items.length === 0 ? (
        <div className="rounded-xl bg-white p-12 text-center border border-dashed border-slate-300">
          <p className="text-sm font-medium text-slate-700">尚未添加 SSH 主机</p>
          <p className="text-xs text-slate-400 mt-1">要求目标机为 Linux 6.2+（支持 Landlock ABI v3+），架构为 amd64 或 arm64。</p>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {items.map((h) => {
            const meta = parseJSON<SSHHostSecretMeta>(h.secret_meta)
            const fb = feedback[h.id]
            const outdated = isOutdated(h)
            return (
              <div key={h.id} className="rounded-xl bg-white border border-slate-200 p-4 shadow-sm space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div className="h-9 w-9 rounded-lg flex items-center justify-center bg-emerald-50 text-emerald-600">
                      <Terminal className="h-5 w-5" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold text-sm text-slate-900 font-mono">{h.name}</span>
                        <span className={`text-[11px] px-1.5 py-0.5 rounded border font-medium ${envBadge[h.env]}`}>{h.env}</span>
                        <span
                          className={`inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded-full font-medium ${
                            h.ready ? 'bg-emerald-50 text-emerald-700 border border-emerald-200' : 'bg-amber-50 text-amber-700 border border-amber-200'
                          }`}
                        >
                          {h.ready ? <ShieldCheck className="h-3 w-3" /> : <ShieldAlert className="h-3 w-3" />}
                          {h.ready ? `已就绪 · Landlock v${h.landlock_abi} (${h.arch})` : '未通过纳管检测'}
                        </span>
                      </div>
                      <p className="text-xs text-slate-500 font-mono mt-0.5">
                        管理: {h.admin_user}@{h.host}:{h.port} · 执行用户: {h.exec_user}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    {!h.host_key_fp ? (
                      <button
                        onClick={() => handleProbe(h)}
                        disabled={busyId === h.id}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 text-xs text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                      >
                        <PlugZap className="h-3.5 w-3.5" />
                        {busyId === h.id ? '探测中' : '探测指纹'}
                      </button>
                    ) : (
                      <>
                        {meta.has_exec_key && (
                          <button
                            onClick={() => handleCheckRunner(h)}
                            disabled={busyId === h.id}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-xs text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                            title="检测远端 gw-runner 实时版本与 Landlock ABI"
                          >
                            <RefreshCw className={`h-3.5 w-3.5 ${busyId === h.id ? 'animate-spin' : ''}`} />
                            检测版本
                          </button>
                        )}
                        <button
                          onClick={() => handleProvision(h)}
                          disabled={busyId === h.id}
                          className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium text-white disabled:opacity-50 ${
                            outdated ? 'bg-amber-600 hover:bg-amber-700' : 'bg-emerald-600 hover:bg-emerald-700'
                          }`}
                        >
                          {outdated ? <ArrowUpCircle className="h-3.5 w-3.5" /> : <Rocket className="h-3.5 w-3.5" />}
                          {busyId === h.id ? '部署中...' : outdated ? '升级 gw-runner' : h.ready ? '重新纳管' : '检测并部署'}
                        </button>
                      </>
                    )}
                    <button onClick={() => openEdit(h)} className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100">
                      <Pencil className="h-4 w-4" />
                    </button>
                    <button onClick={() => handleDelete(h)} className="rounded-md p-1.5 text-slate-400 hover:bg-rose-50 hover:text-rose-600">
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-600">
                  <span className="rounded bg-slate-100 px-2 py-0.5">
                    管理凭据: {h.auth_type === 'private_key' ? (meta.has_admin_private_key ? '私钥已加密' : '未配置') : meta.has_admin_password ? '密码已加密' : '未配置'}
                  </span>
                  <span className="rounded bg-slate-100 px-2 py-0.5">
                    执行密钥: {meta.has_exec_key ? '已自动签发 (Ed25519)' : '待初始化'}
                  </span>
                  {h.host_key_fp && (
                    <span
                      className={`rounded px-2 py-0.5 font-mono font-medium ${
                        outdated
                          ? 'bg-amber-50 text-amber-700 border border-amber-200'
                          : !h.runner_version
                          ? 'bg-slate-100 text-slate-600 border border-slate-200'
                          : isNewer(h)
                          ? 'bg-sky-50 text-sky-700 border border-sky-200'
                          : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                      }`}
                    >
                      {outdated
                        ? `需升级: v${h.runner_version} → v${expectedVersion}`
                        : !h.runner_version
                        ? 'gw-runner 版本未知'
                        : isNewer(h)
                        ? `gw-runner v${h.runner_version}（高于内置，不降级）`
                        : `gw-runner v${h.runner_version}`}
                    </span>
                  )}
                  {h.host_key_fp && (
                    <span className="rounded bg-emerald-50 text-emerald-700 px-2 py-0.5 font-mono">
                      指纹已绑定: {h.host_key_fp.slice(0, 18)}...
                    </span>
                  )}
                  {h.last_check_at && <span className="text-slate-400 ml-auto">{formatTime(h.last_check_at)}</span>}
                </div>

                {(fb || h.last_check_msg) && (
                  <div
                    className={`rounded-lg px-3 py-2 text-xs border space-y-1.5 ${
                      (fb ? (fb.outdated ? false : fb.ready || fb.connected) : h.ready && !outdated)
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                        : fb?.outdated || (outdated && h.ready) || (fb?.fingerprint && !fb.matched_saved)
                        ? 'bg-amber-50 border-amber-200 text-amber-800'
                        : 'bg-rose-50 border-rose-200 text-rose-800'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-medium">
                      {(fb ? (fb.outdated ? false : fb.ready || fb.connected) : h.ready && !outdated) ? <CheckCircle2 className="h-3.5 w-3.5" /> : <AlertTriangle className="h-3.5 w-3.5" />}
                      <span>{fb?.message || h.last_check_msg}</span>
                    </div>
                    {fb?.fingerprint && !fb.matched_saved && (
                      <div className="flex items-center justify-between gap-2 pt-1 border-t border-amber-200/70">
                        <code className="text-[11px] font-mono break-all">{fb.fingerprint}</code>
                        <button
                          onClick={() => handleTrustAndProvision(h, fb.fingerprint)}
                          disabled={busyId === h.id}
                          className="shrink-0 rounded bg-amber-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-amber-700 disabled:opacity-50"
                        >
                          信任并自动纳管
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
          <div className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-2xl bg-white shadow-2xl border border-slate-200">
            <div className="flex items-center justify-between px-5 py-4 border-b border-slate-100">
              <h3 className="text-base font-semibold text-slate-900">{editing ? `编辑 SSH 主机 · ${editing.name}` : '新增 SSH 主机'}</h3>
              <button onClick={() => setModalOpen(false)} className="text-slate-400 hover:text-slate-700">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleSave} className="p-5 space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">逻辑别名 *</label>
                  <input value={name} onChange={(e) => setName(e.target.value)} placeholder="prod-web-1" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" required />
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
                  <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="10.0.1.20" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" required />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">端口</label>
                  <input type="number" value={port} onChange={(e) => setPort(Number(e.target.value))} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" required />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">管理账号（用于安装与建号）*</label>
                  <input value={adminUser} onChange={(e) => setAdminUser(e.target.value)} placeholder="root 或免密 sudo 用户" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" required />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">认证方式</label>
                  <select value={authType} onChange={(e) => setAuthType(e.target.value as any)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
                    <option value="private_key">SSH 私钥</option>
                    <option value="password">SSH 密码</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">自动创建的低权执行用户</label>
                  <input value={execUser} onChange={(e) => setExecUser(e.target.value)} placeholder="agw_exec" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">gw-runner 安装路径</label>
                  <input value={runnerPath} onChange={(e) => setRunnerPath(e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
                </div>
              </div>

              <div className="rounded-xl bg-slate-50 border border-slate-200 p-3.5 space-y-2.5">
                <div className="text-xs font-medium text-slate-700">管理账号加密凭证（只写不可读，仅用于纳管部署）</div>
                {authType === 'private_key' ? (
                  <>
                    <textarea rows={4} value={adminPrivateKey} onChange={(e) => setAdminPrivateKey(e.target.value)} placeholder={editingMeta.has_admin_private_key ? '留空保持原私钥不变' : '-----BEGIN OPENSSH PRIVATE KEY-----'} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-mono" />
                    <input type="password" value={adminPassphrase} disabled={clearAdminPassphrase} onChange={(e) => setAdminPassphrase(e.target.value)} placeholder={editingMeta.has_admin_passphrase ? '口令已配置（留空保持不变）' : '私钥口令 Passphrase（可选）'} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm disabled:opacity-50" />
                    {editingMeta.has_admin_passphrase && (
                      <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer">
                        <input type="checkbox" checked={clearAdminPassphrase} onChange={(e) => { setClearAdminPassphrase(e.target.checked); if (e.target.checked) setAdminPassphrase('') }} className="rounded border-slate-300" />
                        明确清除已保存的私钥口令（更换无口令私钥时勾选）
                      </label>
                    )}
                  </>
                ) : (
                  <input type="password" value={adminPassword} onChange={(e) => setAdminPassword(e.target.value)} placeholder={editingMeta.has_admin_password ? '密码已配置（留空保持不变）' : '输入管理账号密码'} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm" />
                )}
              </div>

              {editing && editing.host_key_fp && (
                <label className="flex items-center gap-2 rounded-lg bg-amber-50 border border-amber-200 px-3 py-2 text-xs text-amber-800 cursor-pointer">
                  <input type="checkbox" checked={resetFingerprint} onChange={(e) => setResetFingerprint(e.target.checked)} className="rounded border-amber-300" />
                  重置已绑定 SSH 指纹（保存后将禁用关联策略并作废待审批票，需重新探测并绑定）
                </label>
              )}

              <input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="备注说明（可选）" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />

              {formErr && <div className="rounded-lg bg-rose-50 border border-rose-200 px-3 py-2 text-xs text-rose-700">{formErr}</div>}

              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setModalOpen(false)} className="rounded-lg border border-slate-200 px-4 py-2 text-xs text-slate-700">取消</button>
                <button type="submit" disabled={saving} className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60">
                  {saving ? '保存中...' : '保存主机'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
