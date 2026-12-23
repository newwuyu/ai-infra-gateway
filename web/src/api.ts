export interface AdminUser {
  id: string
  username: string
  role: string
}

export interface DashboardStats {
  ssh_host_count: number
  ssh_ready_count: number
  ssh_outdated_runners?: number
  expected_runner_version?: string
  mysql_instance_count: number
  mysql_ready_count: number
  agent_count: number
  enabled_agent_count: number
  pending_approvals: number
  today_total: number
  today_denied: number
}

export interface SSHHostSecretMeta {
  has_admin_password?: boolean
  has_admin_private_key?: boolean
  has_admin_passphrase?: boolean
  has_exec_key?: boolean
  updated_at?: string
}

export interface SSHHost {
  id: string
  name: string
  env: 'dev' | 'staging' | 'prod'
  host: string
  port: number
  admin_user: string
  auth_type: 'password' | 'private_key'
  secret_meta: string
  host_key_fp: string
  exec_user: string
  runner_path: string
  runner_version: string
  arch: string
  landlock_abi: number
  ready: boolean
  config_version?: number
  description: string
  last_check_status: string
  last_check_msg: string
  last_check_at?: string
  created_at: string
  updated_at: string
}

export interface MySQLAdminSecretMeta {
  has_admin_password?: boolean
  updated_at?: string
}

export interface MySQLInstance {
  id: string
  name: string
  env: 'dev' | 'staging' | 'prod'
  host: string
  port: number
  admin_user: string
  default_db: string
  secret_meta: string
  server_version: string
  ready: boolean
  config_version?: number
  description: string
  last_check_status: string
  last_check_msg: string
  last_check_at?: string
  created_at: string
  updated_at: string
}

export interface MySQLProvisionedMeta {
  ro_user?: string
  rw_user?: string
  synced_at?: string
}

export interface PendingMySQLCleanup {
  id: string
  instance_id: string
  instance_name: string
  host: string
  port: number
  admin_user: string
  default_db: string
  policy_id: string
  ro_user: string
  rw_user: string
  last_error: string
  created_at: string
  updated_at: string
}

export interface Agent {
  id: string
  name: string
  description: string
  token_prefix: string
  enabled: boolean
  rate_limit_rpm: number
  max_consecutive_denies: number
  consecutive_denies: number
  created_at: string
  updated_at: string
}

export interface MaskRule {
  pattern: string
  strategy: 'redact' | 'phone_mask' | 'email_mask' | 'id_card_mask' | 'hash'
}

export interface MySQLRules {
  database_mode?: 'selected' | 'current' | 'dynamic'
  allowed_databases?: string[]
  allowed_statements: string[]
  approval_statements: string[]
  require_where_on_dml: boolean
  max_limit: number
  block_system_schemas: boolean
  timeout_seconds: number
  max_result_bytes: number
  allowed_tables: string[]
  blocked_tables: string[]
  mask_columns: MaskRule[]
}

export interface PathRule {
  path: string
  read: boolean
  write: boolean
  delete: boolean
}

export interface SSHTemplate {
  id: string
  name: string
  description?: string
  command: string
  params: Record<string, string>
  require_approval: boolean
}

export interface SSHRules {
  mode: 'template' | 'restricted'
  timeout_seconds: number
  max_output_bytes: number
  allowed_commands: string[]
  approval_commands: string[]
  denied_commands: string[]
  working_dir: string
  path_rules: PathRule[]
  blocked_paths: string[]
  templates: SSHTemplate[]
}

export interface Policy {
  dispatch_held?: boolean
  id: string
  agent_id: string
  target_type: 'ssh' | 'mysql'
  target_id: string
  enabled: boolean
  preset: string
  rules_json: string
  provisioned_meta: string
  updated_at: string
}

export interface EvalResult {
  decision: 'allow' | 'require_approval' | 'deny'
  rule_hit: string
  reason: string
  statement_type?: string
  rewritten?: string
  use_rw?: boolean
  tables?: string[]
  commands?: string[]
}

export interface ApprovalRequest {
  id: string
  trace_id: string
  agent_id: string
  agent_name: string
  target_type: string
  target_id: string
  target_name: string
  action_type: string
  raw_payload: string
  normalized_payload: string
  request_hash: string
  reason: string
  impact_preview: string
  status: 'pending' | 'approved' | 'rejected' | 'expired' | 'executed'
  approved_by: string
  comment: string
  exec_outcome?: string
  expires_at: string
  created_at: string
}

export interface AuditLog {
  id: string
  trace_id: string
  agent_id: string
  agent_name: string
  target_type: string
  target_id: string
  target_name: string
  action_type: string
  raw_input: string
  rewritten_input: string
  decision: string
  rule_hit: string
  approval_id: string
  exec_status: string
  duration_ms: number
  affected_or_exit: string
  result_summary: string
  created_at: string
}

export interface WebhookConfig {
  enabled: boolean
  provider: 'feishu' | 'dingtalk' | 'telegram' | 'bark' | 'generic'
  url: string
  secret?: string
  chat_id?: string
  public_url?: string
}

const TOKEN_KEY = 'ai_gw_admin_token'

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

export function setToken(tok: string | null) {
  if (tok) localStorage.setItem(TOKEN_KEY, tok)
  else localStorage.removeItem(TOKEN_KEY)
}

export class ApiError extends Error {
  status: number
  data: any
  constructor(status: number, message: string, data?: any) {
    super(message)
    this.status = status
    this.data = data
  }
}

export async function apiFetch<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) || {}),
  }
  if (token) headers['Authorization'] = `Bearer ${token}`
  const resp = await fetch(`/api/v1/admin${path}`, { ...options, headers })
  const data = await resp.json().catch(() => ({}))
  if (!resp.ok) {
    if (resp.status === 401 && path !== '/auth/login') {
      setToken(null)
      window.dispatchEvent(new Event('auth-expired'))
    }
    throw new ApiError(resp.status, data?.error || `请求失败 (${resp.status})`, data)
  }
  return data as T
}

export async function apiDeleteWithForceConfirm(path: string): Promise<{ ok: boolean; message?: string }> {
  try {
    const res = await apiFetch<{ message?: string }>(path, { method: 'DELETE' })
    return { ok: true, message: res?.message }
  } catch (err: any) {
    if (err instanceof ApiError && err.status === 409 && err.data?.force_required) {
      const orphans: string[] = Array.isArray(err.data?.orphan_users) ? err.data.orphan_users : []
      const orphanHint = orphans.length > 0 ? `\n可能遗留的 MySQL 账号：${orphans.join(', ')}` : ''
      if (!confirm(`${err.message}${orphanHint}\n\n是否强制删除本地记录？（请稍后人工清理上述远端账号）`)) {
        return { ok: false }
      }
      const sep = path.includes('?') ? '&' : '?'
      try {
        const res = await apiFetch<{ message?: string; cleanup_persist_failed?: boolean }>(`${path}${sep}force=true`, { method: 'DELETE' })
        if (res.cleanup_persist_failed) alert(res.message || '远端账号清理失败且未完整入队，请人工核对')
        return { ok: true, message: res?.message }
      } catch (forceErr: any) {
        alert(forceErr?.message || '强制删除失败')
        return { ok: false }
      }
    }
    alert(err?.message || '删除失败')
    return { ok: false }
  }
}

export function parseJSON<T = any>(raw?: string): T {
  try {
    return JSON.parse(raw || '{}') as T
  } catch {
    return {} as T
  }
}

export function formatTime(iso?: string): string {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('zh-CN', { hour12: false })
}
