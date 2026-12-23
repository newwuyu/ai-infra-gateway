import React, { useEffect, useRef, useState } from 'react'
import {
  Bot,
  Plus,
  KeyRound,
  Copy,
  Check,
  Power,
  Trash2,
  Database,
  Terminal,
  Play,
  Save,
  ShieldAlert,
  FolderLock,
  Table2,
  X,
  Lock,
} from 'lucide-react'
import {
  Agent,
  apiDeleteWithForceConfirm,
  apiFetch,
  EvalResult,
  MaskRule,
  MySQLInstance,
  MySQLProvisionedMeta,
  MySQLRules,
  parseJSON,
  Policy,
  SSHHost,
  SSHRules,
  SSHTemplate,
} from '../api'
import { TagInput } from '../components/TagInput'

const MYSQL_CRUD_ROWS = [
  { key: 'SELECT', label: '查询数据 (SELECT)', desc: '对应专属只读账号 agw_ro_*（GRANT SELECT + 只读事务）' },
  { key: 'INSERT', label: '新增数据 (INSERT)', desc: '授予专属写账号 agw_rw_* 精确 INSERT 权限' },
  { key: 'UPDATE', label: '修改数据 (UPDATE)', desc: '授予专属写账号 agw_rw_* 精确 UPDATE 权限（强制 WHERE 校验）' },
  { key: 'DELETE', label: '删除数据 (DELETE)', desc: '授予专属写账号 agw_rw_* 精确 DELETE 权限（禁无条件与恒真）' },
  { key: 'SHOW', label: '查看元数据 (SHOW)', desc: '受表白/黑名单与系统库屏蔽控制' },
  { key: 'DESCRIBE', label: '查看表结构 (DESCRIBE)', desc: '查看字段类型与键信息' },
  { key: 'EXPLAIN', label: '执行计划 (EXPLAIN)', desc: '仅允许用于 SELECT 查询分析' },
]

function getStmtState(rules: MySQLRules, key: string): 'allow' | 'approval' | 'deny' {
  const uk = key.toUpperCase()
  if ((rules.allowed_statements || []).some((s) => s.toUpperCase() === uk)) return 'allow'
  if ((rules.approval_statements || []).some((s) => s.toUpperCase() === uk)) return 'approval'
  return 'deny'
}

function setStmtState(rules: MySQLRules, key: string, state: 'allow' | 'approval' | 'deny'): MySQLRules {
  const uk = key.toUpperCase()
  const allowed = (rules.allowed_statements || []).map((s) => s.toUpperCase()).filter((s) => s !== uk)
  const approval = (rules.approval_statements || []).map((s) => s.toUpperCase()).filter((s) => s !== uk)
  if (state === 'allow') allowed.push(uk)
  if (state === 'approval') approval.push(uk)
  return { ...rules, allowed_statements: allowed, approval_statements: approval }
}

function assertStringArray(val: any, field: string) {
  if (val !== undefined && (!Array.isArray(val) || val.some((x) => typeof x !== 'string'))) {
    throw new Error(`字段 ${field} 必须是字符串数组`)
  }
}

const systemSchemas = new Set(['mysql', 'sys', 'information_schema', 'performance_schema'])
const databaseModes = [
  ['selected', '指定数据库'],
  ['current', '全选当前数据库'],
  ['dynamic', '所有数据库（动态）'],
] as const

function validateMySQLRulesShape(obj: any) {
  assertStringArray(obj.allowed_statements, 'allowed_statements')
  assertStringArray(obj.approval_statements, 'approval_statements')
  assertStringArray(obj.allowed_databases, 'allowed_databases')
  assertStringArray(obj.allowed_tables, 'allowed_tables')
  assertStringArray(obj.blocked_tables, 'blocked_tables')
  for (const bf of ['require_where_on_dml', 'block_system_schemas']) {
    if (obj[bf] !== undefined && typeof obj[bf] !== 'boolean') {
      throw new Error(`字段 ${bf} 必须是布尔值`)
    }
  }
  for (const nf of ['max_limit', 'timeout_seconds', 'max_result_bytes']) {
    if (obj[nf] !== undefined && (typeof obj[nf] !== 'number' || !Number.isFinite(obj[nf]))) {
      throw new Error(`字段 ${nf} 必须是数字`)
    }
  }
  if (obj.mask_columns !== undefined) {
    if (!Array.isArray(obj.mask_columns)) throw new Error('字段 mask_columns 必须是数组')
    for (const m of obj.mask_columns) {
      if (!m || typeof m !== 'object' || typeof m.pattern !== 'string' || (m.strategy !== undefined && typeof m.strategy !== 'string')) {
        throw new Error('字段 mask_columns 条目格式无效')
      }
    }
  }
}

function validateSSHRulesShape(obj: any) {
  if (obj.mode !== undefined && typeof obj.mode !== 'string') throw new Error('字段 mode 必须是字符串')
  if (obj.working_dir !== undefined && typeof obj.working_dir !== 'string') throw new Error('字段 working_dir 必须是字符串')
  for (const nf of ['timeout_seconds', 'max_output_bytes']) {
    if (obj[nf] !== undefined && (typeof obj[nf] !== 'number' || !Number.isFinite(obj[nf]))) {
      throw new Error(`字段 ${nf} 必须是数字`)
    }
  }
  assertStringArray(obj.allowed_commands, 'allowed_commands')
  assertStringArray(obj.approval_commands, 'approval_commands')
  assertStringArray(obj.denied_commands, 'denied_commands')
  assertStringArray(obj.blocked_paths, 'blocked_paths')
  if (obj.path_rules !== undefined) {
    if (!Array.isArray(obj.path_rules)) throw new Error('字段 path_rules 必须是数组')
    for (const r of obj.path_rules) {
      if (!r || typeof r !== 'object' || typeof r.path !== 'string') {
        throw new Error('字段 path_rules 条目格式无效')
      }
      for (const bf of ['read', 'write', 'delete']) {
        if (r[bf] !== undefined && typeof r[bf] !== 'boolean') {
          throw new Error(`目录规则 ${r.path} 的 ${bf} 必须是布尔值`)
        }
      }
    }
  }
  if (obj.templates !== undefined) {
    if (!Array.isArray(obj.templates)) throw new Error('字段 templates 必须是数组')
    for (const t of obj.templates) {
      if (
        !t ||
        typeof t !== 'object' ||
        typeof t.id !== 'string' ||
        typeof t.command !== 'string' ||
        (t.name !== undefined && typeof t.name !== 'string') ||
        (t.description !== undefined && typeof t.description !== 'string') ||
        (t.require_approval !== undefined && typeof t.require_approval !== 'boolean')
      ) {
        throw new Error('字段 templates 条目格式无效')
      }
      if (t.params !== undefined && (t.params === null || typeof t.params !== 'object' || Array.isArray(t.params))) {
        throw new Error(`模板 ${t.id} 的 params 必须是对象`)
      }
      if (t.params) {
        for (const v of Object.values(t.params)) {
          if (typeof v !== 'string') throw new Error(`模板 ${t.id} 的参数正则必须是字符串`)
        }
      }
    }
  }
}

const decisionStyle: Record<string, { label: string; cls: string }> = {
  allow: { label: '放行 (ALLOW)', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  require_approval: { label: '需人工审批 (APPROVAL)', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  deny: { label: '已拦截 (DENY)', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
}

interface TargetOption {
  type: 'ssh' | 'mysql'
  id: string
  name: string
  ready: boolean
  detail: string
}

export const AgentsPoliciesPage: React.FC = () => {
  const [agents, setAgents] = useState<Agent[]>([])
  const [sshHosts, setSSHHosts] = useState<SSHHost[]>([])
  const [mysqlInsts, setMySQLInsts] = useState<MySQLInstance[]>([])
  const [policies, setPolicies] = useState<Policy[]>([])
  const [ruleErrors, setRuleErrors] = useState<Record<string, string>>({})
  const [presets, setPresets] = useState<Record<string, any>>({})

  const [selectedAgentId, setSelectedAgentId] = useState('')
  const [selectedKey, setSelectedKey] = useState('') // "ssh:<id>" | "mysql:<id>"

  const [showCreateAgent, setShowCreateAgent] = useState(false)
  const [newAgentName, setNewAgentName] = useState('')
  const [newAgentDesc, setNewAgentDesc] = useState('')
  const [newAgentRPM, setNewAgentRPM] = useState(60)
  const [newAgentMaxDenies, setNewAgentMaxDenies] = useState(10)

  const [revealedToken, setRevealedToken] = useState<{ agentName: string; token: string } | null>(null)
  const [copied, setCopied] = useState(false)

  const [draftEnabled, setDraftEnabled] = useState(true)
  const [draftPreset, setDraftPreset] = useState('')
  const [mysqlDraft, setMysqlDraft] = useState<MySQLRules | null>(null)
  const [sshDraft, setSshDraft] = useState<SSHRules | null>(null)
  const [ruleParseErr, setRuleParseErr] = useState('')
  const [savingPolicy, setSavingPolicy] = useState(false)
  const [policyMsg, setPolicyMsg] = useState('')
  const [policyErr, setPolicyErr] = useState('')

  const [dryInput, setDryInput] = useState('')
  const [dryTplId, setDryTplId] = useState('')
  const [dryTplParams, setDryTplParams] = useState<Record<string, string>>({})
  const [dryResult, setDryResult] = useState<EvalResult | null>(null)
  const [dryErr, setDryErr] = useState('')
  const [pendingDrafts, setPendingDrafts] = useState<Record<string, string>>({})
  const dryRunSeq = useRef(0)

  const setTagDraft = (field: string, draft: string) => {
    setPendingDrafts((prev) => {
      if (!draft.trim()) {
        if (!(field in prev)) return prev
        const next = { ...prev }
        delete next[field]
        return next
      }
      return { ...prev, [field]: draft }
    })
  }
  const hasPendingDrafts = Object.keys(pendingDrafts).length > 0

  const targets: TargetOption[] = [
    ...sshHosts.map((h) => ({
      type: 'ssh' as const,
      id: h.id,
      name: h.name,
      ready: h.ready,
      detail: h.ready ? `Landlock v${h.landlock_abi}` : '未纳管',
    })),
    ...mysqlInsts.map((m) => ({
      type: 'mysql' as const,
      id: m.id,
      name: m.name,
      ready: m.ready,
      detail: m.ready ? m.default_db || '所有库' : '未纳管',
    })),
  ]

  const loadAll = async () => {
    const [aRes, sRes, mRes, pRes, prRes] = await Promise.all([
      apiFetch<{ items: Agent[] }>('/agents'),
      apiFetch<{ items: SSHHost[] }>('/ssh-hosts'),
      apiFetch<{ items: MySQLInstance[] }>('/mysql-instances'),
      apiFetch<{ items: Policy[]; rule_errors?: Record<string, string> }>('/policies'),
      apiFetch<Record<string, any>>('/policies/presets'),
    ])
    setAgents(aRes.items || [])
    setSSHHosts(sRes.items || [])
    setMySQLInsts(mRes.items || [])
    setPolicies(pRes.items || [])
    setRuleErrors(pRes.rule_errors || {})
    setPresets(prRes || {})
    if (!selectedAgentId && aRes.items?.length) setSelectedAgentId(aRes.items[0].id)
    if (!selectedKey) {
      if (sRes.items?.length) setSelectedKey(`ssh:${sRes.items[0].id}`)
      else if (mRes.items?.length) setSelectedKey(`mysql:${mRes.items[0].id}`)
    }
  }

  useEffect(() => {
    loadAll()
  }, [])

  const selectedAgent = agents.find((a) => a.id === selectedAgentId)
  const selectedTarget = targets.find((t) => `${t.type}:${t.id}` === selectedKey)
  const instance = selectedTarget?.type === 'mysql' ? mysqlInsts.find((m) => m.id === selectedTarget.id) : undefined
  const [discovery, setDiscovery] = useState<{ id: string; names: string[] }>()
  const discoverId = instance?.ready && !instance.default_db ? instance.id : ''
  useEffect(() => {
    let active = true
    setDiscovery(undefined)
    if (discoverId) {
      apiFetch<{ items: string[] }>(`/mysql-instances/${discoverId}/databases`)
        .then(({ items }) => { if (active) setDiscovery({ id: discoverId, names: items }) })
        .catch(() => { if (active) setDiscovery({ id: discoverId, names: [] }) })
    }
    return () => { active = false }
  }, [discoverId])
  const rawDBs = instance?.default_db ? instance.default_db.split(',') : discovery?.id === discoverId ? discovery.names : []
  const mode = mysqlDraft?.database_mode || 'selected'
  const dbOptions = rawDBs.filter((name) => !mysqlDraft?.block_system_schemas || !systemSchemas.has(name.toLowerCase()))
  const chosenDBs = mysqlDraft?.allowed_databases || []
  const previewDBs = mode === 'selected' || chosenDBs.length ? chosenDBs : dbOptions
  const draftSignature = selectedTarget?.type === 'mysql' ? JSON.stringify(mysqlDraft) : JSON.stringify(sshDraft)
  useEffect(() => {
    dryRunSeq.current += 1
    setDryResult(null)
    setDryErr('')
  }, [dryInput, dryTplId, JSON.stringify(dryTplParams), draftPreset, draftSignature])
  const activePolicy = selectedTarget
    ? policies.find(
        (p) =>
          p.agent_id === selectedAgentId &&
          p.target_type === selectedTarget.type &&
          p.target_id === selectedTarget.id,
      )
    : undefined

  useEffect(() => {
    setPolicyMsg('')
    setPolicyErr('')
  }, [selectedAgentId, selectedKey])

  useEffect(() => {
    setDryResult(null)
    setDryErr('')
    setPendingDrafts({})
    setDryTplId('')
    setDryTplParams({})
    setMysqlDraft(null)
    setSshDraft(null)
    setRuleParseErr('')
    if (!selectedTarget) {
      return
    }
    if (activePolicy) {
      setDraftEnabled(activePolicy.enabled)
      setDraftPreset(activePolicy.preset)
      if (ruleErrors[activePolicy.id]) {
        setRuleParseErr(ruleErrors[activePolicy.id])
        return
      }
      try {
        const parsed = JSON.parse(activePolicy.rules_json)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('规则 JSON 必须是对象格式')
        }
        if (selectedTarget.type === 'mysql') {
          validateMySQLRulesShape(parsed)
          if (!parsed.database_mode && !parsed.allowed_databases && instance?.default_db && dbOptions.length === 1 && activePolicy.enabled) {
            const db = dbOptions[0]
            parsed.allowed_databases = [db]
            // Preserve the scope of qualified legacy entries when saving the upgraded policy.
            for (const field of ['allowed_tables', 'blocked_tables']) {
              parsed[field] = (parsed[field] || []).map((entry: string) => {
                const [name, table] = entry.split('.')
                return table && name.toLowerCase() === db.toLowerCase() ? db + '.' + table : entry
              })
            }
          }
          setMysqlDraft(parsed)
          setDryInput('SELECT * FROM orders LIMIT 500')
        } else {
          validateSSHRulesShape(parsed)
          setSshDraft(parsed)
          setDryInput('tail -n 50 /var/log/nginx/error.log')
        }
      } catch (err: any) {
        setRuleParseErr(err?.message || '策略规则 JSON 无法解析，已阻止加载其他目标的草稿')
      }
    } else {
      setDraftEnabled(true)
      if (selectedTarget.type === 'mysql' && presets.mysql_ro) {
        setDraftPreset('mysql_ro')
        setMysqlDraft(JSON.parse(JSON.stringify(presets.mysql_ro)))
        setDryInput('SELECT * FROM orders')
      } else if (selectedTarget.type === 'ssh' && presets.ssh_restricted) {
        setDraftPreset('ssh_restricted')
        setSshDraft(JSON.parse(JSON.stringify(presets.ssh_restricted)))
        setDryInput('ls /data/logs')
      }
    }
  }, [selectedAgentId, selectedKey, activePolicy?.id, activePolicy?.enabled, activePolicy?.updated_at, activePolicy?.rules_json, targets.length])

  const handleCreateAgent = async (e: React.FormEvent) => {
    e.preventDefault()
    const res = await apiFetch<{ item: Agent; token: string }>('/agents', {
      method: 'POST',
      body: JSON.stringify({
        name: newAgentName,
        description: newAgentDesc,
        rate_limit_rpm: Number(newAgentRPM),
        max_consecutive_denies: Number(newAgentMaxDenies),
      }),
    })
    setShowCreateAgent(false)
    setNewAgentName('')
    setNewAgentDesc('')
    // Always display one-time secret BEFORE refreshing lists so refresh errors never hide it.
    setSelectedAgentId(res.item.id)
    setRevealedToken({ agentName: res.item.name, token: res.token })
    setCopied(false)
    try {
      await loadAll()
    } catch {
      setPolicyErr('Agent 已创建并显示 Token，但列表刷新失败，请手动刷新页面')
    }
  }

  const handleRotateToken = async (agent: Agent) => {
    if (!confirm(`确认轮换「${agent.name}」的 Token 吗？旧 Token 会立刻失效。`)) return
    const res = await apiFetch<{ item: Agent; token: string }>(`/agents/${agent.id}/rotate-token`, { method: 'POST' })
    setRevealedToken({ agentName: res.item.name, token: res.token })
    setCopied(false)
    try {
      await loadAll()
    } catch {
      setPolicyErr('Token 已轮换并显示新值，但列表刷新失败，请手动刷新页面')
    }
  }

  const handleToggleAgent = async (agent: Agent) => {
    await apiFetch(`/agents/${agent.id}/toggle`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled: !agent.enabled }),
    })
    await loadAll()
  }

  const handleDeleteAgent = async (agent: Agent) => {
    if (!confirm(`确认删除 Agent「${agent.name}」？`)) return
    const res = await apiDeleteWithForceConfirm(`/agents/${agent.id}`)
    if (!res.ok) return
    if (selectedAgentId === agent.id) setSelectedAgentId('')
    await loadAll()
    if (res.message) setPolicyMsg(res.message)
  }

  const applyPreset = (presetKey: string) => {
    if (!presets[presetKey] || !selectedTarget) return
    setDraftPreset(presetKey)
    const clone = JSON.parse(JSON.stringify(presets[presetKey]))
    if (selectedTarget.type === 'mysql') {
      setMysqlDraft({ ...clone, database_mode: mode, allowed_databases: chosenDBs.filter((d) => !clone.block_system_schemas || !systemSchemas.has(d.toLowerCase())) })
      setSshDraft(null)
    } else {
      setSshDraft(clone)
      setMysqlDraft(null)
    }
    setRuleParseErr('')
    setPolicyMsg('已载入预设模板，点击「保存并同步权限」生效')
    setPolicyErr('')
  }

  const handleSavePolicy = async () => {
    if (!selectedAgent || !selectedTarget) return
    const rulesObj = selectedTarget.type === 'mysql' ? mysqlDraft : sshDraft
    if (ruleParseErr || !rulesObj) {
      setPolicyErr('当前规则无法解析或尚未加载，请先点击「重置为默认模板」后再保存')
      return
    }
    if (hasPendingDrafts) {
      setPolicyErr('存在未提交的标签草稿（请先按回车或点击「添加」确认），已阻止保存')
      return
    }
    if (selectedTarget.type === 'mysql' && draftEnabled && mode === 'selected' && !chosenDBs.length) {
      setPolicyErr('请至少选择一个授权数据库')
      return
    }
    setSavingPolicy(true)
    setPolicyMsg('')
    setPolicyErr('')
    try {
      await apiFetch('/policies', {
        method: 'POST',
        body: JSON.stringify({
          agent_id: selectedAgent.id,
          target_type: selectedTarget.type,
          target_id: selectedTarget.id,
          enabled: draftEnabled,
          preset: draftPreset || (selectedTarget.type === 'mysql' ? 'mysql_custom' : 'ssh_restricted'),
          rules_json: JSON.stringify(rulesObj),
        }),
      })
      await loadAll()
      if (selectedTarget.type === 'mysql') {
        setPolicyMsg(
          draftEnabled
            ? '策略已保存并启用，已同步目标 MySQL 专属最小权限账号（agw_*）'
            : '策略已保存为禁用状态（未授予活跃 MySQL 数据库账号）',
        )
      } else {
        setPolicyMsg(draftEnabled ? '策略已保存（执行期由 Linux Landlock 内核强隔离）' : 'SSH 策略已保存为禁用状态')
      }
    } catch (err: any) {
      const message = err.message || '保存失败'
      if (err.status >= 500 || !err.status) {
        try {
          await loadAll()
        } catch {
          setPolicyErr(message + '。授权状态刷新失败，请重新加载页面核对。')
          return
        }
      }
      setPolicyErr(message)
    } finally {
      setSavingPolicy(false)
    }
  }

  const handleUnbind = async () => {
    if (!activePolicy) return
    if (!confirm('确认解除授权吗？（MySQL 专属 agw_* 账号将被自动删除）')) return
    const res = await apiDeleteWithForceConfirm(`/policies/${activePolicy.id}`)
    if (!res.ok) return
    await loadAll()
    setPolicyMsg(res.message || '已解除授权')
  }

  const handleDryRun = async () => {
    if (!selectedTarget) return
    const rulesObj = selectedTarget.type === 'mysql' ? mysqlDraft : sshDraft
    if (ruleParseErr || !rulesObj) {
      setDryErr('当前规则无法解析或尚未加载，无法执行试跑')
      return
    }
    if (hasPendingDrafts) {
      setDryErr('存在未提交的标签草稿（请先按回车或点击「添加」确认），请确认后再试跑')
      return
    }
    const seq = ++dryRunSeq.current
    setDryResult(null)
    setDryErr('')
    try {
      const isTplMode = selectedTarget.type === 'ssh' && sshDraft?.mode === 'template'
      let filteredTplParams: Record<string, string> | undefined
      if (isTplMode) {
        const activeTpl = (sshDraft?.templates || []).find((t) => t.id === dryTplId)
        if (!activeTpl) {
          setDryErr('所选模板不存在或 ID 已变更，请重新选择要试跑的模板')
          return
        }
        filteredTplParams = {}
        if (activeTpl.params) {
          for (const k of Object.keys(activeTpl.params)) {
            if (k in dryTplParams) filteredTplParams[k] = dryTplParams[k]
          }
        }
      }
      const res = await apiFetch<{ result: EvalResult }>('/policies/dry-run', {
        method: 'POST',
        body: JSON.stringify({
          target_id: selectedTarget.id,
          agent_id: selectedAgentId,
          target_type: selectedTarget.type,
          rules_json: JSON.stringify(rulesObj),
          input: isTplMode ? '' : dryInput,
          template_id: isTplMode ? dryTplId : undefined,
          params: filteredTplParams,
        }),
      })
      if (seq === dryRunSeq.current) {
        setDryResult(res.result)
      }
    } catch (err: any) {
      if (seq === dryRunSeq.current) {
        setDryErr(err.message)
      }
    }
  }

  const provMeta = activePolicy?.target_type === 'mysql' ? parseJSON<MySQLProvisionedMeta>(activePolicy.provisioned_meta) : {}

  const mcpSnippet = revealedToken
    ? JSON.stringify(
        {
          mcpServers: {
            'ai-infra-gateway': {
              url: `${window.location.origin}/mcp`,
              headers: { Authorization: `Bearer ${revealedToken.token}` },
            },
          },
        },
        null,
        2,
      )
    : ''

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Agent 身份与内核级权限策略</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            仅已通过准入检测的 SSH 主机（Landlock）和 MySQL 实例（自动 GRANT 建号）可授权绑定。
          </p>
        </div>
        <button
          onClick={() => setShowCreateAgent(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-700"
        >
          <Plus className="h-4 w-4" />
          新建 Agent
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* Left: Agent list */}
        <div className="lg:col-span-3 rounded-xl bg-white border border-slate-200 overflow-hidden shadow-sm">
          <div className="px-4 py-3 border-b border-slate-100 bg-slate-50/70 text-xs font-semibold text-slate-600">
            1. 选择 Agent ({agents.length})
          </div>
          {agents.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-400">点击右上角创建第一个 AI Agent</div>
          ) : (
            <div className="divide-y divide-slate-100">
              {agents.map((a) => {
                const active = a.id === selectedAgentId
                const boundCount = policies.filter((p) => p.agent_id === a.id && p.enabled && !p.dispatch_held).length
                return (
                  <div
                    key={a.id}
                    onClick={() => setSelectedAgentId(a.id)}
                    className={`p-3.5 cursor-pointer transition ${active ? 'bg-indigo-50/70 border-l-4 border-l-indigo-600' : 'hover:bg-slate-50'}`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <Bot className="h-4 w-4 text-indigo-600 shrink-0" />
                          <span className="font-semibold text-sm text-slate-900 truncate">{a.name}</span>
                        </div>
                        <p className="text-[11px] font-mono text-slate-400 mt-1">
                          {a.token_prefix}... · 已授权 {boundCount} 目标
                        </p>
                      </div>
                      <span className={`text-[10px] px-1.5 py-0.5 rounded font-medium shrink-0 ${a.enabled ? 'bg-emerald-100 text-emerald-700' : 'bg-rose-100 text-rose-700'}`}>
                        {a.enabled ? '启用' : '已熔断'}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 mt-2.5">
                      <button onClick={(e) => { e.stopPropagation(); handleToggleAgent(a) }} className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 text-[11px] text-slate-600 hover:bg-slate-50">
                        <Power className="h-3 w-3" /> {a.enabled ? '禁用' : '启用'}
                      </button>
                      <button onClick={(e) => { e.stopPropagation(); handleRotateToken(a) }} className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 text-[11px] text-slate-600 hover:bg-slate-50">
                        <KeyRound className="h-3 w-3" /> 轮换
                      </button>
                      <button onClick={(e) => { e.stopPropagation(); handleDeleteAgent(a) }} className="ml-auto rounded p-1 text-slate-400 hover:text-rose-600 hover:bg-rose-50">
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>

        {/* Right: Target selector + Policy editor */}
        <div className="lg:col-span-9 space-y-4">
          <div className="rounded-xl bg-white border border-slate-200 p-4 shadow-sm">
            <div className="text-xs font-semibold text-slate-600 mb-2.5">
              2. 选择授权目标（<span className="text-indigo-600 font-mono">{selectedAgent?.name || '...'}</span>）
            </div>
            {targets.length === 0 ? (
              <p className="text-xs text-slate-400">请先在「SSH 主机」或「MySQL 实例」中添加并完成纳管检测。</p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {targets.map((t) => {
                  const key = `${t.type}:${t.id}`
                  const isSel = key === selectedKey
                  const pol = policies.find((p) => p.agent_id === selectedAgentId && p.target_type === t.type && p.target_id === t.id)
                  return (
                    <button
                      key={key}
                      onClick={() => setSelectedKey(key)}
                      className={`inline-flex items-center gap-2 rounded-lg border px-3 py-2 text-xs transition ${
                        isSel
                          ? 'border-indigo-500 bg-indigo-50 text-indigo-800 ring-2 ring-indigo-100'
                          : t.ready
                          ? 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                          : 'border-dashed border-amber-300 bg-amber-50/40 text-amber-700'
                      }`}
                    >
                      {t.type === 'mysql' ? <Database className="h-3.5 w-3.5 text-indigo-500" /> : <Terminal className="h-3.5 w-3.5 text-emerald-500" />}
                      <span className="font-mono font-medium">{t.name}</span>
                      <span className="text-[10px] opacity-70">{t.detail}</span>
                      <span className={`h-2 w-2 rounded-full ${pol?.enabled && !pol.dispatch_held ? 'bg-emerald-500' : 'bg-slate-300'}`} />
                    </button>
                  )
                })}
              </div>
            )}
          </div>

          {selectedAgent && selectedTarget && (
            <div className="rounded-xl bg-white border border-slate-200 p-5 shadow-sm space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-100">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <span className="text-sm font-semibold text-slate-900">
                    3. {selectedAgent.name} → <span className="font-mono text-indigo-600">{selectedTarget.name}</span>
                  </span>
                  {!selectedTarget.ready && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-rose-50 border border-rose-200 px-2 py-0.5 text-[11px] font-medium text-rose-700">
                      <Lock className="h-3 w-3" /> 目标尚未通过纳管检测，禁止绑定保存
                    </span>
                  )}
                  {selectedTarget.type === 'mysql' && (provMeta.ro_user || provMeta.rw_user) && (
                    <span className="rounded-full bg-indigo-50 border border-indigo-200 px-2 py-0.5 text-[11px] font-mono text-indigo-700">
                      {provMeta.ro_user ? `RO: ${provMeta.ro_user}` : 'RO: 无'}
                      {provMeta.rw_user ? ` | RW: ${provMeta.rw_user}` : ''}
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer mr-2">
                    <input type="checkbox" checked={draftEnabled} onChange={(e) => setDraftEnabled(e.target.checked)} className="rounded border-slate-300 text-indigo-600" />
                    启用授权
                  </label>
                  {activePolicy && (
                    <button onClick={handleUnbind} className="rounded-lg border border-rose-200 px-3 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-50">
                      解除授权
                    </button>
                  )}
                  <button
                    onClick={handleSavePolicy}
                    disabled={savingPolicy || !selectedTarget.ready || !!ruleParseErr || !(selectedTarget.type === 'mysql' ? mysqlDraft : sshDraft)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
                  >
                    <Save className="h-3.5 w-3.5" />
                    {savingPolicy ? '同步中...' : '保存并同步权限'}
                  </button>
                </div>
              </div>

              {activePolicy?.dispatch_held && (
                <div className="rounded-lg bg-amber-50 border border-amber-200 px-3 py-2 text-xs text-amber-900">
                  调度已暂停。启用选框显示保存的授权设置。请等待变更完成，若仍暂停，请核对后重新同步。
                </div>
              )}
              {ruleParseErr && (
                <div className="rounded-lg bg-rose-50 border border-rose-200 px-3 py-2.5 text-xs text-rose-800 flex flex-wrap items-center justify-between gap-2">
                  <span>当前已存策略规则 JSON 损坏，已禁用普通保存与试跑（防止误提交其他目标草稿）：{ruleParseErr}</span>
                  <button
                    type="button"
                    onClick={() => applyPreset(selectedTarget.type === 'mysql' ? 'mysql_ro' : 'ssh_restricted')}
                    className="rounded-md bg-rose-600 px-3 py-1 text-[11px] font-medium text-white hover:bg-rose-700 shrink-0"
                  >
                    重置为默认模板
                  </button>
                </div>
              )}
              {!ruleParseErr && activePolicy && ruleErrors[activePolicy.id] && (
                <div className="rounded-lg bg-amber-50 border border-amber-200 px-3 py-2 text-xs text-amber-800">
                  当前已存策略存在格式异常（执行期会被拒绝）：{ruleErrors[activePolicy.id]}，请修正并重新保存。
                </div>
              )}
              {hasPendingDrafts && (
                <div className="rounded-lg bg-amber-50 border border-amber-200 px-3 py-2 text-xs text-amber-800">
                  检测到输入框内有尚未确认的标签内容：{Object.values(pendingDrafts).join('、')}（请按回车或点击「添加」后再保存/试跑）
                </div>
              )}
              {policyMsg && <div className="rounded-lg bg-emerald-50 border border-emerald-200 px-3 py-2 text-xs text-emerald-800">{policyMsg}</div>}
              {policyErr && <div className="rounded-lg bg-rose-50 border border-rose-200 px-3 py-2 text-xs text-rose-700">{policyErr}</div>}

              {/* MySQL Editor */}
              {selectedTarget.type === 'mysql' && mysqlDraft && (
                <div className="space-y-5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs text-slate-500">快捷预设：</span>
                    <button onClick={() => applyPreset('mysql_ro')} className="rounded-md border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50">纯只读（推荐排障）</button>
                    <button onClick={() => applyPreset('mysql_rw_approval')} className="rounded-md border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50">只读 + 增删改需审批</button>
                  </div>
                  <fieldset className="space-y-2 text-xs text-slate-700">
                    <legend className="font-semibold">授权数据库</legend>
                    <div className="flex flex-wrap gap-4">
                      {databaseModes.map(([key, label]) => (
                        <label key={key} className="inline-flex items-center gap-1.5 cursor-pointer">
                          <input type="radio" name="database_mode" checked={mode === key}
                            onChange={() => {
                              setTagDraft('allowed_databases', '')
                              setMysqlDraft({ ...mysqlDraft, database_mode: key, allowed_databases: [] })
                            }} />
                          {label}
                        </label>
                      ))}
                    </div>
                    {mode !== 'selected' ? (
                      <div className="rounded-lg bg-slate-50 p-3 space-y-2">
                        {mode === 'dynamic' ? (
                          <p>每分钟检查实例范围内的数据库，自动同步新增和移除的库。表权限仍然生效。</p>
                        ) : (
                          <p>保存时固定数据库清单，以后新增的库不会自动授权。
                            {chosenDBs.length > 0 && <button type="button" className="ml-2 text-indigo-600"
                              onClick={() => setMysqlDraft({ ...mysqlDraft, allowed_databases: [] })}>保存时重新全选</button>}
                          </p>
                        )}
                        <p className="break-all text-slate-600">
                          {chosenDBs.length ? '已保存的清单' : '可选范围预览（以服务端同步为准）'} · {previewDBs.join('、') || '暂无数据库'}
                        </p>
                      </div>
                    ) : discoverId && discovery?.id !== discoverId ? <p>正在读取数据库列表…</p> : dbOptions.length ? (
                      <div className="flex max-h-48 overflow-auto flex-wrap gap-3">
                        {Array.from(new Set([...dbOptions, ...chosenDBs])).map((name) => (
                          <label key={name} className="flex items-center gap-1">
                            <input type="checkbox" checked={chosenDBs.includes(name)}
                              onChange={(e) => setMysqlDraft({ ...mysqlDraft, allowed_databases: e.target.checked
                                ? [...chosenDBs, name] : chosenDBs.filter((d) => d !== name) })} />
                            {name}{!dbOptions.includes(name) && <span className="text-rose-600">已超出范围，请取消</span>}
                          </label>
                        ))}
                      </div>
                    ) : rawDBs.length ? (
                      <p className="text-slate-500">排除系统库后暂无可选数据库。</p>
                    ) : (
                      <TagInput values={chosenDBs} color="indigo" placeholder="暂无可选列表，请输入数据库名并按回车添加"
                        resetKey={`${selectedAgentId}:${selectedKey}`}
                        onDraftChange={(d) => setTagDraft('allowed_databases', d)}
                        onChange={(v) => setMysqlDraft({ ...mysqlDraft, allowed_databases: v })} />
                    )}
                    <p className="text-slate-500">首个授权库为默认库{chosenDBs.length ? `（${chosenDBs[0]}）` : ''}。表名适用于所有已选库，可用 库名.表名 限定单库。</p>
                  </fieldset>

                  <div className="rounded-xl border border-slate-200 overflow-hidden">
                    <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-700">
                      增删改查（CRUD）权限矩阵（自动同步为 MySQL 原生 GRANT；启用 UPDATE/DELETE 时写账号将附带同表 SELECT 以支持 WHERE）
                    </div>
                    <div className="divide-y divide-slate-100">
                      {MYSQL_CRUD_ROWS.map((row) => {
                        const state = getStmtState(mysqlDraft, row.key)
                        return (
                          <div key={row.key} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                            <div>
                              <div className="text-xs font-semibold text-slate-800">{row.label}</div>
                              <div className="text-[11px] text-slate-400">{row.desc}</div>
                            </div>
                            <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-[11px]">
                              <button type="button" onClick={() => setMysqlDraft(setStmtState(mysqlDraft, row.key, 'allow'))} className={`px-2.5 py-1 rounded-md font-medium ${state === 'allow' ? 'bg-emerald-600 text-white' : 'text-slate-600'}`}>放行</button>
                              <button type="button" onClick={() => setMysqlDraft(setStmtState(mysqlDraft, row.key, 'approval'))} className={`px-2.5 py-1 rounded-md font-medium ${state === 'approval' ? 'bg-amber-500 text-white' : 'text-slate-600'}`}>需审批</button>
                              <button type="button" onClick={() => setMysqlDraft(setStmtState(mysqlDraft, row.key, 'deny'))} className={`px-2.5 py-1 rounded-md font-medium ${state === 'deny' ? 'bg-rose-600 text-white' : 'text-slate-600'}`}>禁止</button>
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  </div>

                  <div className="space-y-2">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 mb-1.5">
                          <Table2 className="h-3.5 w-3.5 text-emerald-600" />
                          允许操作的表（白名单，精确 GRANT）
                        </label>
                        <TagInput
                          values={mysqlDraft.allowed_tables || []}
                          onChange={(v) => setMysqlDraft({ ...mysqlDraft, allowed_tables: v })}
                          resetKey={`${selectedAgentId}:${selectedKey}`}
                          onDraftChange={(d) => setTagDraft('allowed_tables', d)}
                          color="emerald"
                          placeholder="如 orders, order_items（留空=库内全部）"
                        />
                      </div>
                      <div>
                        <label className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 mb-1.5">
                          <ShieldAlert className="h-3.5 w-3.5 text-rose-600" />
                          禁止操作的表（黑名单，不予授权）
                        </label>
                        <TagInput
                          values={mysqlDraft.blocked_tables || []}
                          onChange={(v) => setMysqlDraft({ ...mysqlDraft, blocked_tables: v })}
                          resetKey={`${selectedAgentId}:${selectedKey}`}
                          onDraftChange={(d) => setTagDraft('blocked_tables', d)}
                          color="rose"
                          placeholder="如 admin_users, api_secrets"
                        />
                      </div>
                    </div>
                    {(mysqlDraft.allowed_tables || []).length === 0 && (mysqlDraft.blocked_tables || []).length === 0 && (
                      <div className="rounded-lg bg-amber-50 border border-amber-200 px-3 py-1.5 text-[11px] text-amber-800">
                        当前白名单与黑名单均为空：保存后将对所有已选数据库内的<strong>全部表</strong>生效（<code>db.*</code>）。如需限制单表，请在上方添加并确认表名标签。
                      </div>
                    )}
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 rounded-xl bg-slate-50 border border-slate-200 p-3.5">
                    <div>
                      <label className="block text-[11px] font-medium text-slate-600 mb-1">自动强制最大 LIMIT</label>
                      <input type="number" value={mysqlDraft.max_limit} onChange={(e) => setMysqlDraft({ ...mysqlDraft, max_limit: Number(e.target.value) })} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono" />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-slate-600 mb-1">查询超时（秒）</label>
                      <input type="number" value={mysqlDraft.timeout_seconds} onChange={(e) => setMysqlDraft({ ...mysqlDraft, timeout_seconds: Number(e.target.value) })} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono" />
                    </div>
                    <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer pt-4">
                      <input type="checkbox" checked={mysqlDraft.require_where_on_dml} onChange={(e) => setMysqlDraft({ ...mysqlDraft, require_where_on_dml: e.target.checked })} className="rounded border-slate-300 text-indigo-600" />
                      改删强制 WHERE
                    </label>
                    <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer pt-4">
                      <input type="checkbox" checked={Boolean(mysqlDraft.block_system_schemas)} onChange={(e) => setMysqlDraft({
                        ...mysqlDraft, block_system_schemas: e.target.checked,
                        allowed_databases: e.target.checked ? chosenDBs.filter((d) => !systemSchemas.has(d.toLowerCase())) : chosenDBs,
                      })} className="rounded border-slate-300 text-indigo-600" />
                      排除系统库
                    </label>
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <label className="text-xs font-semibold text-slate-700">敏感字段自动脱敏规则</label>
                      <button type="button" onClick={() => setMysqlDraft({ ...mysqlDraft, mask_columns: [...mysqlDraft.mask_columns, { pattern: '', strategy: 'redact' }] })} className="text-xs text-indigo-600 font-medium">+ 添加规则</button>
                    </div>
                    {(mysqlDraft.mask_columns || []).map((m: MaskRule, idx: number) => (
                      <div key={idx} className="flex items-center gap-2">
                        <input value={m.pattern} onChange={(e) => setMysqlDraft({ ...mysqlDraft, mask_columns: mysqlDraft.mask_columns.map((x, i) => (i === idx ? { ...x, pattern: e.target.value } : x)) })} placeholder="(?i)(phone|mobile)" className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-mono" />
                        <select value={m.strategy} onChange={(e) => setMysqlDraft({ ...mysqlDraft, mask_columns: mysqlDraft.mask_columns.map((x, i) => (i === idx ? { ...x, strategy: e.target.value as any } : x)) })} className="rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs">
                          <option value="redact">完全隐藏</option>
                          <option value="phone_mask">手机号掩码</option>
                          <option value="email_mask">邮箱掩码</option>
                          <option value="id_card_mask">身份证掩码</option>
                          <option value="hash">SHA256 摘要</option>
                        </select>
                        <button type="button" onClick={() => setMysqlDraft({ ...mysqlDraft, mask_columns: mysqlDraft.mask_columns.filter((_, i) => i !== idx) })} className="p-1 text-slate-400 hover:text-rose-600"><X className="h-4 w-4" /></button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* SSH Editor (Mandatory Landlock) */}
              {selectedTarget.type === 'ssh' && sshDraft && (
                <div className="space-y-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex gap-2">
                      <span className="text-xs text-slate-500 self-center">运行模式：</span>
                      <button onClick={() => setSshDraft({ ...sshDraft, mode: 'restricted' })} className={`rounded-lg border px-3 py-1.5 text-xs font-medium ${sshDraft.mode === 'restricted' ? 'border-emerald-500 bg-emerald-50 text-emerald-700' : 'border-slate-200 text-slate-600'}`}>受限自由命令（AST + Landlock）</button>
                      <button onClick={() => setSshDraft({ ...sshDraft, mode: 'template' })} className={`rounded-lg border px-3 py-1.5 text-xs font-medium ${sshDraft.mode === 'template' ? 'border-indigo-500 bg-indigo-50 text-indigo-700' : 'border-slate-200 text-slate-600'}`}>仅安全命令模板（最严格）</button>
                    </div>
                    <div className="flex gap-2 text-xs">
                      <button onClick={() => applyPreset('ssh_restricted')} className="text-slate-500 hover:text-slate-800 underline">载入受限默认</button>
                      <button onClick={() => applyPreset('ssh_template')} className="text-slate-500 hover:text-slate-800 underline">载入模板默认</button>
                    </div>
                  </div>

                  <div className="rounded-xl bg-slate-50 border border-slate-200 p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800">
                        <FolderLock className="h-4 w-4 text-emerald-600" />
                        Landlock 内核级分目录读 / 写 / 删权限表（强制生效）
                      </div>
                      <button
                        type="button"
                        onClick={() => setSshDraft({ ...sshDraft, path_rules: [...(sshDraft.path_rules || []), { path: '/data/logs', read: true, write: false, delete: false }] })}
                        className="text-xs font-medium text-indigo-600 hover:text-indigo-800"
                      >
                        + 添加目录规则
                      </button>
                    </div>
                    <p className="text-[11px] text-slate-500">
                      注意：Linux Landlock 采用父子权限叠加语义——子目录无法收窄父目录已授予的权限（如需不同权限请配置平级目录）。
                    </p>

                    <div>
                      <label className="block text-[11px] font-medium text-slate-600 mb-1">默认工作目录（working_dir）</label>
                      <input value={sshDraft.working_dir || ''} onChange={(e) => setSshDraft({ ...sshDraft, working_dir: e.target.value })} placeholder="如 /data/workspace" className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-mono" />
                    </div>

                    <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
                      {(sshDraft.path_rules || []).length === 0 ? (
                        <div className="px-4 py-3 text-[11px] text-slate-400">未配置目录权限行（在 Landlock 内核下，除系统最小运行时外的所有业务目录均默认拒绝访问）。</div>
                      ) : (
                        <table className="w-full text-xs">
                          <thead className="bg-slate-50 border-b border-slate-200 text-[11px] text-slate-600">
                            <tr>
                              <th className="px-3 py-1.5 text-left font-medium">目录路径（绝对路径）</th>
                              <th className="px-2 py-1.5 text-center font-medium w-16">读取</th>
                              <th className="px-2 py-1.5 text-center font-medium w-16">写入</th>
                              <th className="px-2 py-1.5 text-center font-medium w-16">删除</th>
                              <th className="px-2 py-1.5 w-10"></th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100">
                            {(sshDraft.path_rules || []).map((pr, idx) => (
                              <tr key={idx}>
                                <td className="px-3 py-1.5">
                                  <input value={pr.path} onChange={(e) => setSshDraft({ ...sshDraft, path_rules: sshDraft.path_rules.map((r, i) => (i === idx ? { ...r, path: e.target.value } : r)) })} placeholder="/data/logs" className="w-full rounded border border-slate-200 px-2 py-1 font-mono text-xs" />
                                </td>
                                <td className="px-2 py-1.5 text-center"><input type="checkbox" checked={pr.read} onChange={(e) => setSshDraft({ ...sshDraft, path_rules: sshDraft.path_rules.map((r, i) => (i === idx ? { ...r, read: e.target.checked } : r)) })} /></td>
                                <td className="px-2 py-1.5 text-center"><input type="checkbox" checked={pr.write} onChange={(e) => setSshDraft({ ...sshDraft, path_rules: sshDraft.path_rules.map((r, i) => (i === idx ? { ...r, write: e.target.checked } : r)) })} /></td>
                                <td className="px-2 py-1.5 text-center"><input type="checkbox" checked={pr.delete} onChange={(e) => setSshDraft({ ...sshDraft, path_rules: sshDraft.path_rules.map((r, i) => (i === idx ? { ...r, delete: e.target.checked } : r)) })} /></td>
                                <td className="px-2 py-1.5 text-center"><button type="button" onClick={() => setSshDraft({ ...sshDraft, path_rules: sshDraft.path_rules.filter((_, i) => i !== idx) })} className="text-slate-400 hover:text-rose-600"><X className="h-3.5 w-3.5 inline" /></button></td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>

                    <div>
                      <label className="block text-[11px] font-medium text-rose-700 mb-1">禁止访问的敏感路径黑名单（AST 层优先拦截）</label>
                      <TagInput
                        values={sshDraft.blocked_paths || []}
                        onChange={(v) => setSshDraft({ ...sshDraft, blocked_paths: v })}
                        splitOnSpace={false}
                        resetKey={`${selectedAgentId}:${selectedKey}`}
                        onDraftChange={(d) => setTagDraft('blocked_paths', d)}
                        color="rose"
                        placeholder="/etc/shadow, *.pem, .env（逗号分隔）"
                      />
                    </div>
                  </div>

                  {sshDraft.mode === 'restricted' && (
                    <div className="space-y-3">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div>
                          <label className="block text-xs font-semibold text-slate-700 mb-1">允许的基础命令白名单（单个命令名）</label>
                          <TagInput
                            values={sshDraft.allowed_commands || []}
                            onChange={(v) => setSshDraft({ ...sshDraft, allowed_commands: v })}
                            splitOnSpace={true}
                            resetKey={`${selectedAgentId}:${selectedKey}`}
                            onDraftChange={(d) => setTagDraft('allowed_commands', d)}
                            color="emerald"
                            placeholder="ls, cat, tail, grep, ps（空格或逗号分隔）"
                          />
                        </div>
                        <div>
                          <label className="block text-xs font-semibold text-amber-700 mb-1">需人工审批的命令（支持多词子命令）</label>
                          <TagInput
                            values={sshDraft.approval_commands || []}
                            onChange={(v) => setSshDraft({ ...sshDraft, approval_commands: v })}
                            splitOnSpace={false}
                            resetKey={`${selectedAgentId}:${selectedKey}`}
                            onDraftChange={(d) => setTagDraft('approval_commands', d)}
                            color="amber"
                            placeholder="systemctl restart, docker restart（回车/逗号分隔）"
                          />
                        </div>
                      </div>
                      <div>
                        <label className="block text-xs font-semibold text-rose-700 mb-1">高危禁用命令黑名单（单个命令名）</label>
                        <TagInput
                          values={sshDraft.denied_commands || []}
                          onChange={(v) => setSshDraft({ ...sshDraft, denied_commands: v })}
                          splitOnSpace={true}
                          resetKey={`${selectedAgentId}:${selectedKey}`}
                          onDraftChange={(d) => setTagDraft('denied_commands', d)}
                          color="rose"
                          placeholder="rm, sudo, bash, sh（空格或逗号分隔）"
                        />
                      </div>
                    </div>
                  )}

                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between">
                      <label className="text-xs font-semibold text-slate-700">安全命令模板（统一经过 AST 与目录权限校验）</label>
                      <button
                        type="button"
                        onClick={() => setSshDraft({ ...sshDraft, templates: [...sshDraft.templates, { id: `tpl_${Date.now().toString().slice(-4)}`, name: '新模板', command: 'tail -n {{lines}} /var/log/nginx/error.log', params: { lines: '^[1-9][0-9]{0,2}$' }, require_approval: false }] })}
                        className="text-xs text-indigo-600 font-medium"
                      >
                        + 添加命令模板
                      </button>
                    </div>
                    {(sshDraft.templates || []).map((tpl: SSHTemplate, idx: number) => (
                      <div key={idx} className="rounded-lg border border-slate-200 p-3 space-y-2 bg-slate-50/50">
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                          <input
                            value={tpl.id}
                            onChange={(e) => {
                              const nextId = e.target.value
                              const oldId = tpl.id
                              setSshDraft({ ...sshDraft, templates: sshDraft.templates.map((t, i) => (i === idx ? { ...t, id: nextId } : t)) })
                              if (dryTplId === oldId) setDryTplId(nextId)
                            }}
                            className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-mono"
                          />
                          <input value={tpl.name} onChange={(e) => setSshDraft({ ...sshDraft, templates: sshDraft.templates.map((t, i) => (i === idx ? { ...t, name: e.target.value } : t)) })} className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs" />
                          <div className="flex items-center justify-between">
                            <label className="inline-flex items-center gap-1.5 text-xs"><input type="checkbox" checked={tpl.require_approval} onChange={(e) => setSshDraft({ ...sshDraft, templates: sshDraft.templates.map((t, i) => (i === idx ? { ...t, require_approval: e.target.checked } : t)) })} /> 需审批</label>
                            <button
                              type="button"
                              onClick={() => {
                                if (dryTplId === tpl.id) {
                                  setDryTplId('')
                                  setDryTplParams({})
                                }
                                setSshDraft({ ...sshDraft, templates: sshDraft.templates.filter((_, i) => i !== idx) })
                              }}
                              className="text-xs text-rose-500"
                            >
                              删除
                            </button>
                          </div>
                        </div>
                        <input value={tpl.command} onChange={(e) => setSshDraft({ ...sshDraft, templates: sshDraft.templates.map((t, i) => (i === idx ? { ...t, command: e.target.value } : t)) })} className="w-full rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-mono" placeholder="tail -n {{lines}} /var/log/nginx/error.log" />
                        <div className="space-y-1.5 pt-1">
                          <div className="flex items-center justify-between text-[11px] text-slate-600">
                            <span>参数正则约束（对应命令中的 {'{{参数名}}'}）</span>
                            <button
                              type="button"
                              onClick={() => {
                                const params = { ...(tpl.params || {}) }
                                let k = 'param1'
                                let n = 1
                                while (k in params) {
                                  n++
                                  k = `param${n}`
                                }
                                params[k] = '^[a-zA-Z0-9._-]+$'
                                setSshDraft({ ...sshDraft, templates: sshDraft.templates.map((t, i) => (i === idx ? { ...t, params } : t)) })
                              }}
                              className="text-indigo-600 hover:underline"
                            >
                              + 添加参数
                            </button>
                          </div>
                          {Object.entries(tpl.params || {}).map(([pk, pv], pIdx) => (
                            <div key={`${idx}-${pIdx}-${pk}`} className="flex items-center gap-2">
                              <input
                                defaultValue={pk}
                                onBlur={(e) => {
                                  const nextKey = e.target.value.trim()
                                  if (!nextKey || nextKey === pk || nextKey in (tpl.params || {})) {
                                    e.target.value = pk
                                    return
                                  }
                                  const nextParams: Record<string, string> = {}
                                  for (const [ok, ov] of Object.entries(tpl.params || {})) {
                                    nextParams[ok === pk ? nextKey : ok] = ov
                                  }
                                  setSshDraft({ ...sshDraft, templates: sshDraft.templates.map((t, i) => (i === idx ? { ...t, params: nextParams } : t)) })
                                  if (dryTplId === tpl.id) {
                                    setDryTplParams((prev) => {
                                      const next = { ...prev }
                                      if (pk in next) {
                                        next[nextKey] = next[pk]
                                        delete next[pk]
                                      }
                                      return next
                                    })
                                  }
                                }}
                                placeholder="参数名"
                                className="w-28 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-mono"
                              />
                              <input
                                value={pv}
                                onChange={(e) => {
                                  const nextParams = { ...(tpl.params || {}), [pk]: e.target.value }
                                  setSshDraft({ ...sshDraft, templates: sshDraft.templates.map((t, i) => (i === idx ? { ...t, params: nextParams } : t)) })
                                }}
                                placeholder="正则，例如 ^[1-9][0-9]{0,2}$"
                                className="flex-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-mono"
                              />
                              <button
                                type="button"
                                onClick={() => {
                                  const nextParams = { ...(tpl.params || {}) }
                                  delete nextParams[pk]
                                  setSshDraft({ ...sshDraft, templates: sshDraft.templates.map((t, i) => (i === idx ? { ...t, params: nextParams } : t)) })
                                  if (dryTplId === tpl.id) {
                                    setDryTplParams((prev) => {
                                      const next = { ...prev }
                                      delete next[pk]
                                      return next
                                    })
                                  }
                                }}
                                className="text-[11px] text-rose-500 px-1"
                              >
                                移除
                              </button>
                            </div>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Dry-run simulator */}
              <div className="pt-4 border-t border-slate-200 space-y-2.5">
                <span className="text-xs font-semibold text-slate-800">规则沙箱试跑台（Dry-Run）</span>
                {selectedTarget.type === 'ssh' && sshDraft?.mode === 'template' ? (
                  <div className="space-y-2">
                    <div className="flex flex-wrap gap-2">
                      <select
                        value={dryTplId}
                        onChange={(e) => {
                          const id = e.target.value
                          setDryTplId(id)
                          setDryTplParams({})
                        }}
                        className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono"
                      >
                        <option value="">选择要试跑的模板...</option>
                        {(sshDraft.templates || []).map((t) => (
                          <option key={t.id} value={t.id}>
                            {t.id}（{t.name}）
                          </option>
                        ))}
                      </select>
                      <button type="button" disabled={!!ruleParseErr || !sshDraft} onClick={handleDryRun} className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 shrink-0 disabled:opacity-50">
                        <Play className="h-3.5 w-3.5" /> 模拟检测
                      </button>
                    </div>
                    {dryTplId && (() => {
                      const tpl = (sshDraft.templates || []).find((t) => t.id === dryTplId)
                      const keys = tpl ? Object.keys(tpl.params || {}) : []
                      if (keys.length === 0) return null
                      return (
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                          {keys.map((k) => (
                            <input
                              key={k}
                              value={dryTplParams[k] || ''}
                              onChange={(e) => setDryTplParams((prev) => ({ ...prev, [k]: e.target.value }))}
                              placeholder={`参数 ${k}（正则: ${tpl!.params[k]}）`}
                              className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-mono"
                            />
                          ))}
                        </div>
                      )
                    })()}
                  </div>
                ) : (
                  <div className="flex gap-2">
                    <input
                      value={dryInput}
                      onChange={(e) => setDryInput(e.target.value)}
                      onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleDryRun() } }}
                      placeholder={selectedTarget.type === 'mysql' ? '输入测试 SQL...' : '输入测试 Shell 命令...'}
                      className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono outline-none focus:border-indigo-500"
                    />
                    <button type="button" disabled={!!ruleParseErr || !(selectedTarget.type === 'mysql' ? mysqlDraft : sshDraft)} onClick={handleDryRun} className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 shrink-0 disabled:opacity-50">
                      <Play className="h-3.5 w-3.5" /> 模拟检测
                    </button>
                  </div>
                )}
                {dryErr && <p className="text-xs text-rose-600">{dryErr}</p>}
                {dryResult && (
                  <div className={`rounded-lg border p-3 text-xs space-y-1.5 ${decisionStyle[dryResult.decision]?.cls}`}>
                    <div className="flex flex-wrap items-center gap-2 font-semibold">
                      <span>{decisionStyle[dryResult.decision]?.label}</span>
                      <span className="font-mono text-[11px] opacity-80">规则: {dryResult.rule_hit}</span>
                    </div>
                    <div>说明：{dryResult.reason}</div>
                    {dryResult.rewritten && (
                      <code className="block rounded bg-white/70 px-2 py-1 font-mono text-[11px] break-all">{dryResult.rewritten}</code>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {showCreateAgent && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
          <div className="w-full max-w-md rounded-2xl bg-white shadow-2xl border border-slate-200">
            <div className="flex items-center justify-between px-5 py-4 border-b border-slate-100">
              <h3 className="text-base font-semibold text-slate-900">新建 AI Agent</h3>
              <button onClick={() => setShowCreateAgent(false)} className="text-slate-400 hover:text-slate-700"><X className="h-5 w-5" /></button>
            </div>
            <form onSubmit={handleCreateAgent} className="p-5 space-y-4">
              <input value={newAgentName} onChange={(e) => setNewAgentName(e.target.value)} placeholder="Agent 名称（如 ops-assistant）*" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" required />
              <input value={newAgentDesc} onChange={(e) => setNewAgentDesc(e.target.value)} placeholder="用途描述" className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">限流 (次/分钟)</label>
                  <input type="number" value={newAgentRPM} onChange={(e) => setNewAgentRPM(Number(e.target.value))} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">连续拦截自动熔断</label>
                  <input type="number" value={newAgentMaxDenies} onChange={(e) => setNewAgentMaxDenies(Number(e.target.value))} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <button type="button" onClick={() => setShowCreateAgent(false)} className="rounded-lg border border-slate-200 px-4 py-2 text-xs">取消</button>
                <button type="submit" className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white">创建并生成 Token</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {revealedToken && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4">
          <div className="w-full max-w-lg rounded-2xl bg-white shadow-2xl border border-slate-200 p-6 space-y-4">
            <div className="flex items-start justify-between">
              <div>
                <h3 className="text-base font-semibold text-slate-900">已为「{revealedToken.agentName}」生成专属 Token</h3>
                <p className="text-xs text-amber-700 mt-1">此 Token 仅展示这一次（数据库只存 SHA-256 哈希）。</p>
              </div>
              <button onClick={() => setRevealedToken(null)} className="text-slate-400 hover:text-slate-700"><X className="h-5 w-5" /></button>
            </div>
            <div className="flex items-center gap-2 rounded-lg bg-slate-900 text-emerald-300 p-3 font-mono text-xs break-all">
              <span className="flex-1">{revealedToken.token}</span>
              <button
                onClick={() => { navigator.clipboard.writeText(revealedToken.token); setCopied(true); setTimeout(() => setCopied(false), 1500) }}
                className="shrink-0 rounded bg-slate-700 px-2.5 py-1 text-white inline-flex items-center gap-1"
              >
                {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? '已复制' : '复制'}
              </button>
            </div>
            <pre className="rounded-lg bg-slate-50 border border-slate-200 p-3 text-[11px] font-mono overflow-x-auto text-slate-700">{mcpSnippet}</pre>
            <div className="flex justify-end">
              <button onClick={() => setRevealedToken(null)} className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white">我已妥善保存</button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
