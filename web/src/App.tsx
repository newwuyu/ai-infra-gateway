import React, { useEffect, useState } from 'react'
import {
  ShieldCheck,
  Terminal,
  Database,
  Bot,
  ClipboardCheck,
  ScrollText,
  LogOut,
  KeyRound,
  X,
} from 'lucide-react'
import { AdminUser, apiFetch, DashboardStats, getToken, setToken } from './api'
import { LoginPage } from './pages/LoginPage'
import { SSHHostsPage } from './pages/SSHHostsPage'
import { MySQLInstancesPage } from './pages/MySQLInstancesPage'
import { AgentsPoliciesPage } from './pages/AgentsPoliciesPage'
import { ApprovalsPage } from './pages/ApprovalsPage'
import { AuditLogsPage } from './pages/AuditLogsPage'

type TabKey = 'ssh' | 'mysql' | 'policies' | 'approvals' | 'audit'

const tabPaths: Record<TabKey, string> = {
  ssh: '/ssh',
  mysql: '/mysql',
  policies: '/policies',
  approvals: '/approvals',
  audit: '/audit',
}

function tabFromPath(pathname: string): TabKey {
  const clean = pathname.replace(/\/+$/, '') || '/'
  if (clean.startsWith('/approvals')) return 'approvals'
  if (clean.startsWith('/mysql')) return 'mysql'
  if (clean.startsWith('/policies')) return 'policies'
  if (clean.startsWith('/audit')) return 'audit'
  return 'ssh'
}

export default function App() {
  const [user, setUser] = useState<AdminUser | null>(null)
  const [checking, setChecking] = useState(true)
  const [tab, setTab] = useState<TabKey>(() => tabFromPath(window.location.pathname))
  const [stats, setStats] = useState<DashboardStats | null>(null)

  const navigateTab = (next: TabKey) => {
    setTab(next)
    const targetPath = tabPaths[next]
    if (window.location.pathname !== targetPath) {
      window.history.pushState(null, '', targetPath)
    }
  }

  useEffect(() => {
    const onPopState = () => setTab(tabFromPath(window.location.pathname))
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])

  const [showPwd, setShowPwd] = useState(false)
  const [oldPwd, setOldPwd] = useState('')
  const [newPwd, setNewPwd] = useState('')
  const [pwdMsg, setPwdMsg] = useState('')

  const loadStats = async () => {
    try {
      const s = await apiFetch<DashboardStats>('/dashboard')
      setStats(s)
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    const onExpired = () => setUser(null)
    window.addEventListener('auth-expired', onExpired)
    if (!getToken()) {
      setChecking(false)
      return () => window.removeEventListener('auth-expired', onExpired)
    }
    apiFetch<AdminUser>('/auth/me')
      .then((u) => {
        setUser(u)
        loadStats()
      })
      .catch(() => setToken(null))
      .finally(() => setChecking(false))
    return () => window.removeEventListener('auth-expired', onExpired)
  }, [])

  useEffect(() => {
    if (!user) return
    const timer = setInterval(loadStats, 15000)
    return () => clearInterval(timer)
  }, [user])

  const handleLogout = () => {
    setToken(null)
    setUser(null)
  }

  const handleChangePwd = async (e: React.FormEvent) => {
    e.preventDefault()
    setPwdMsg('')
    try {
      const res = await apiFetch<{ message: string; token?: string }>('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ old_password: oldPwd, new_password: newPwd }),
      })
      if (res.token) setToken(res.token)
      setPwdMsg(res.message || '密码修改成功')
      setOldPwd('')
      setNewPwd('')
    } catch (err: any) {
      setPwdMsg(err.message)
    }
  }

  if (checking) {
    return <div className="min-h-screen flex items-center justify-center text-sm text-slate-500">正在加载控制台...</div>
  }
  if (!user) {
    return <LoginPage onSuccess={(u) => { setUser(u); loadStats() }} />
  }

  const navItems: { key: TabKey; label: string; icon: React.ReactNode; badge?: number }[] = [
    { key: 'ssh', label: 'SSH 主机', icon: <Terminal className="h-4 w-4" /> },
    { key: 'mysql', label: 'MySQL 实例', icon: <Database className="h-4 w-4" /> },
    { key: 'policies', label: 'Agent 与权限', icon: <Bot className="h-4 w-4" /> },
    { key: 'approvals', label: '待审批队列', icon: <ClipboardCheck className="h-4 w-4" />, badge: stats?.pending_approvals || 0 },
    { key: 'audit', label: '操作日志', icon: <ScrollText className="h-4 w-4" /> },
  ]

  return (
    <div className="h-screen overflow-hidden flex bg-slate-50">
      <aside className="w-60 shrink-0 h-full bg-slate-900 text-slate-200 flex flex-col overflow-hidden">
        <div className="p-5 flex items-center gap-3 border-b border-slate-800">
          <div className="h-9 w-9 rounded-xl bg-indigo-600 flex items-center justify-center text-white shadow">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="font-bold text-sm text-white leading-tight">AI Infra Gateway</div>
            <div className="text-[11px] text-slate-400">Landlock · Native GRANT</div>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto p-3 space-y-1">
          {navItems.map((item) => (
            <button
              key={item.key}
              onClick={() => navigateTab(item.key)}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                tab === item.key ? 'bg-indigo-600 text-white shadow-sm' : 'text-slate-300 hover:bg-slate-800 hover:text-white'
              }`}
            >
              <span className="flex items-center gap-2.5">
                {item.icon}
                {item.label}
              </span>
              {item.badge ? (
                <span className="rounded-full bg-amber-500 text-white px-2 py-0.5 text-[10px] font-bold">{item.badge}</span>
              ) : null}
            </button>
          ))}
        </nav>

        <div className="p-4 border-t border-slate-800 space-y-2">
          <div className="text-xs text-slate-400">管理员：{user.username}</div>
          <div className="flex gap-2">
            <button
              onClick={() => { setPwdMsg(''); setShowPwd(true) }}
              className="flex-1 inline-flex items-center justify-center gap-1 rounded-md bg-slate-800 px-2 py-1.5 text-[11px] text-slate-200 hover:bg-slate-700"
            >
              <KeyRound className="h-3 w-3" /> 改密码
            </button>
            <button
              onClick={handleLogout}
              className="flex-1 inline-flex items-center justify-center gap-1 rounded-md bg-slate-800 px-2 py-1.5 text-[11px] text-slate-200 hover:bg-rose-700"
            >
              <LogOut className="h-3 w-3" /> 退出
            </button>
          </div>
        </div>
      </aside>

      <main className="flex-1 min-w-0 h-full overflow-y-auto overflow-x-hidden p-6 space-y-5">
        {stats && (
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div onClick={() => navigateTab('ssh')} className="rounded-xl bg-white border border-slate-200 px-4 py-3 shadow-sm cursor-pointer hover:border-emerald-300">
              <div className="text-[11px] text-slate-500">SSH 主机（就绪 / 总数）</div>
              <div className="text-xl font-bold text-slate-900 mt-0.5 flex items-baseline gap-2 flex-wrap">
                <span>
                  {stats.ssh_ready_count} <span className="text-sm font-normal text-slate-400">/ {stats.ssh_host_count}</span>
                </span>
                {(stats.ssh_outdated_runners || 0) > 0 && (
                  <span className="text-[11px] font-medium text-amber-600">
                    {stats.ssh_outdated_runners} 台 gw-runner 待升级
                  </span>
                )}
              </div>
            </div>
            <div onClick={() => navigateTab('mysql')} className="rounded-xl bg-white border border-slate-200 px-4 py-3 shadow-sm cursor-pointer hover:border-indigo-300">
              <div className="text-[11px] text-slate-500">MySQL 实例（就绪 / 总数）</div>
              <div className="text-xl font-bold text-slate-900 mt-0.5">
                {stats.mysql_ready_count} <span className="text-sm font-normal text-slate-400">/ {stats.mysql_instance_count}</span>
              </div>
            </div>
            <div onClick={() => navigateTab('approvals')} className="rounded-xl bg-white border border-slate-200 px-4 py-3 shadow-sm cursor-pointer hover:border-amber-300">
              <div className="text-[11px] text-slate-500">待审批请求</div>
              <div className={`text-xl font-bold mt-0.5 ${stats.pending_approvals > 0 ? 'text-amber-600' : 'text-slate-900'}`}>
                {stats.pending_approvals}
              </div>
            </div>
            <div onClick={() => navigateTab('audit')} className="rounded-xl bg-white border border-slate-200 px-4 py-3 shadow-sm cursor-pointer hover:border-rose-300">
              <div className="text-[11px] text-slate-500">今日拦截 / 总调用</div>
              <div className="text-xl font-bold text-slate-900 mt-0.5">
                <span className={stats.today_denied > 0 ? 'text-rose-600' : ''}>{stats.today_denied}</span>
                <span className="text-sm font-normal text-slate-400"> / {stats.today_total}</span>
              </div>
            </div>
          </div>
        )}

        {tab === 'ssh' && <SSHHostsPage onChanged={loadStats} />}
        {tab === 'mysql' && <MySQLInstancesPage onChanged={loadStats} />}
        {tab === 'policies' && <AgentsPoliciesPage />}
        {tab === 'approvals' && <ApprovalsPage onChanged={loadStats} pendingCount={stats?.pending_approvals} />}
        {tab === 'audit' && <AuditLogsPage />}
      </main>

      {showPwd && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
          <div className="w-full max-w-sm rounded-2xl bg-white p-5 shadow-2xl border border-slate-200 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">修改管理员密码</h3>
              <button onClick={() => setShowPwd(false)} className="text-slate-400 hover:text-slate-700">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleChangePwd} className="space-y-3">
              <input type="password" value={oldPwd} onChange={(e) => setOldPwd(e.target.value)} placeholder="原密码" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" required />
              <input type="password" value={newPwd} onChange={(e) => setNewPwd(e.target.value)} placeholder="新密码（至少 8 位）" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" required />
              {pwdMsg && <p className="text-xs text-indigo-700">{pwdMsg}</p>}
              <div className="flex justify-end gap-2">
                <button type="button" onClick={() => setShowPwd(false)} className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs">关闭</button>
                <button type="submit" className="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white">确认修改</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
