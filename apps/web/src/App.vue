<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, ref, watch } from 'vue';
import type { EChartsCoreOption } from 'echarts/core';
import { apiFetch, ApiError, formatAgo, formatCountdown, formatTokens, num } from './api';
import { secretDisplayMs } from './ephemeral';

type TabId = 'overview' | 'members' | 'analytics' | 'audit' | 'pricing' | 'settings' | 'guide';

// The chart library is only needed for the analytics tab; keep it out of the entry chunk.
const EChartBox = defineAsyncComponent(() => import('./components/EChartBox.vue'));

const THEME_KEY = 'agyfd_theme';
const LANG_KEY = 'agyfd_lang';

function storedPreference(key: string, allowed: readonly string[]): string | null {
  try {
    const value = localStorage.getItem(key);
    return value && allowed.includes(value) ? value : null;
  } catch {
    return null;
  }
}

function persistPreference(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Private browsing / storage disabled: the in-memory preference still works.
  }
}

const lang = ref<'zh' | 'en'>(
  (storedPreference(LANG_KEY, ['zh', 'en']) ?? 'zh') as 'zh' | 'en',
);
const hasStoredTheme = storedPreference(THEME_KEY, ['light', 'dark']) !== null;
const theme = ref<'light' | 'dark'>(
  (storedPreference(THEME_KEY, ['light', 'dark']) ??
    (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')) as
    'light' | 'dark',
);
const activeTab = ref<TabId>('overview');
const overviewWindow = ref<'5h' | '7d' | '30d'>('7d');
const analyticsDays = ref<number>(7);
const adminKeyInput = ref<string>('');
const authError = ref<string>('');
const authenticated = ref<boolean>(false);
const viewerRole = ref<'admin' | 'member' | null>(null);
const showPublicGuide = ref<boolean>(false);

const overview = ref<any>(null);
const membersData = ref<any>(null);
const analyticsData = ref<any>(null);
const auditData = ref<any>(null);
const pricingData = ref<any>(null);
const settingsData = ref<any>(null);

// Admin / member interactive form states
const inviteName = ref('');
const inviteEmail = ref('');
const inviteShare = ref(16.67);
const createdInvite = ref<any>(null);
const selfInvite = ref<any>(null);

// One-time codes/commands must not sit in the DOM for their whole 15-minute lifetime.
// A single timer owns both, so a new invite always cancels the previous one's timer.
let inviteClearTimer: ReturnType<typeof setTimeout> | null = null;
function clearOneTimeSecrets() {
  if (inviteClearTimer !== null) {
    clearTimeout(inviteClearTimer);
    inviteClearTimer = null;
  }
  createdInvite.value = null;
  selfInvite.value = null;
}
function showOneTimeSecret(slot: 'created' | 'self', value: any) {
  clearOneTimeSecrets();
  if (slot === 'created') createdInvite.value = value;
  else selfInvite.value = value;
  inviteClearTimer = setTimeout(clearOneTimeSecrets, secretDisplayMs(value?.expires_in));
}

type PriceRateField =
  | 'input_per_m_usd'
  | 'cache_write_per_m_usd'
  | 'cache_read_per_m_usd'
  | 'output_per_m_usd'
  | 'input_gt200k_per_m_usd'
  | 'cache_write_gt200k_per_m_usd'
  | 'cache_read_gt200k_per_m_usd'
  | 'output_gt200k_per_m_usd';

type PriceForm = {
  model_id: string;
  effective_from: number | undefined;
  pool_id: 'gemini' | 'claude';
  pool_weight_multiplier: number;
} & Record<PriceRateField, number | undefined>;

const PRICE_RATE_FIELDS: PriceRateField[] = [
  'input_per_m_usd',
  'cache_write_per_m_usd',
  'cache_read_per_m_usd',
  'output_per_m_usd',
  'input_gt200k_per_m_usd',
  'cache_write_gt200k_per_m_usd',
  'cache_read_gt200k_per_m_usd',
  'output_gt200k_per_m_usd',
];

const GT200K_RATE_FIELDS: Array<{ key: PriceRateField; micro: string; label: string; title: string }> = [
  { key: 'input_gt200k_per_m_usd', micro: 'input_gt200k_per_m_micro_usd', label: 'In >200k $/1M', title: 'Input >=200k $/1M' },
  { key: 'cache_write_gt200k_per_m_usd', micro: 'cache_write_gt200k_per_m_micro_usd', label: 'CacheW >200k $/1M', title: 'Cache Write >=200k $/1M' },
  { key: 'cache_read_gt200k_per_m_usd', micro: 'cache_read_gt200k_per_m_micro_usd', label: 'CacheR >200k $/1M', title: 'Cache Read >=200k $/1M' },
  { key: 'output_gt200k_per_m_usd', micro: 'output_gt200k_per_m_micro_usd', label: 'Out >200k $/1M', title: 'Output >=200k $/1M' },
];

const priceForm = ref<PriceForm>({
  model_id: '',
  effective_from: undefined,
  pool_id: 'gemini',
  input_per_m_usd: 2.0,
  cache_write_per_m_usd: 2.5,
  cache_read_per_m_usd: 0.2,
  output_per_m_usd: 12.0,
  input_gt200k_per_m_usd: undefined,
  cache_write_gt200k_per_m_usd: undefined,
  cache_read_gt200k_per_m_usd: undefined,
  output_gt200k_per_m_usd: undefined,
  pool_weight_multiplier: 1.0,
});

// Whether the form is editing an existing (model_id, effective_from) rule, to avoid
// silently creating/overwriting the (model_id, 0) baseline when saving an edit.
const editingRule = ref<{ model_id: string; effective_from: number } | null>(null);

const alertForm = ref({
  provider: 'feishu' as 'feishu' | 'wecom' | 'dingtalk' | 'telegram' | 'discord',
  name: '',
  webhook_url: '',
  secret: '',
  low_quota_threshold_pct: 20,
});

// Inline PATCH editor: `provider`/`id`/`created_at` are immutable server-side, so the form
// never sends them. A blank webhook_url means "keep the stored URL" (revalidated by the API).
const editingAlertId = ref<string | null>(null);
const alertEdit = ref({
  name: '',
  webhook_url: '',
  secret: '',
  enabled: true,
  notify_low_quota: true,
  notify_ghost_drop: true,
  notify_daily_report: true,
  low_quota_threshold_pct: 20,
});

const toast = ref('');
function notify(msg: string) {
  toast.value = msg;
  setTimeout(() => {
    if (toast.value === msg) toast.value = '';
  }, 4000);
}

const T = computed(() =>
  lang.value === 'zh'
    ? {
        overview: '家庭总览',
        members: '成员与设备',
        analytics: '模型与 24h 节律',
        audit: '防篡改审计',
        pricing: '价格与扣池倍率',
        settings: '规则与通知',
        guide: '使用文档',
        backToLogin: '返回登录',
        logout: '退出登录',
        loginTitle: '登录 agy-family-dashboard',
        loginDesc: '使用 /afd open 免密短链进入，或输入管理员 AGYFD_ADMIN_KEY（服务端签发 HttpOnly Cookie）。',
        loginBtn: '验证管理员密钥',
        lockedByWeekly: '周池锁定',
        resetLabel: '重置',
        etaLabel: '燃尽预计',
        apiEquivTotal: '本周期等效 API 总额',
        cacheSavings: 'Prompt Cache 节省率',
        ghostGap: '未归因幽灵差值',
        memberCount: '成员人数',
        memberShareTitle: '成员校准后占池比例（含公平份额虚线）',
        calibratedHint: '已按模型扣池倍率校准',
        langLabel: '切换语言（部分英文）/ Partial English',
        themeLabel: '切换明暗主题',
        switchToLight: '切换到亮色主题',
        switchToDark: '切换到暗色主题',
        sessionExpired: '会话已过期或被撤销，请重新登录',
        loadFailed: '加载失败',
        saveAndRecompute: '保存并重算历史',
        edit: '编辑',
        exportSnapshot: '导出诊断快照 (partial)',
        exportSnapshotFailed: '导出诊断快照失败',
        snapshotTruncated: '该快照已截断（仅部分表/记录），不支持恢复',
        saveConfig: '保存配置',
        minClientVersion: '最低客户端版本 (HTTP 426):',
        guardrailMode: '预算护栏模式:',
        unknownAccountPolicy: '未知账号策略:',
        toastRegion: '状态提示',
      }
    : {
        overview: 'Overview',
        members: 'Members & Devices',
        analytics: 'Analytics & 24h',
        audit: 'Audit & Calibration',
        pricing: 'Pricing & Weights',
        settings: 'Settings & Alerts',
        guide: 'Guide & Docs',
        backToLogin: 'Back to Sign In',
        logout: 'Sign Out',
        loginTitle: 'Sign in to agy-family-dashboard',
        loginDesc: 'Open via `/afd open` magic link or enter AGYFD_ADMIN_KEY (issues HttpOnly session cookie).',
        loginBtn: 'Sign in as Admin',
        lockedByWeekly: 'Locked (Weekly)',
        resetLabel: 'Reset',
        etaLabel: 'ETA Empty',
        apiEquivTotal: 'API-Equivalent Total',
        cacheSavings: 'Prompt Cache Savings',
        ghostGap: 'Unattributed Ghost Gap',
        memberCount: 'Members',
        memberShareTitle: 'Calibrated Member Pool Share (with Fair-Share Marker)',
        calibratedHint: 'Weighted by model pool multipliers',
        langLabel: 'Switch language (partial English) / 中文',
        themeLabel: 'Toggle color theme',
        switchToLight: 'Switch to light theme',
        switchToDark: 'Switch to dark theme',
        sessionExpired: 'Session expired or revoked, please sign in again',
        loadFailed: 'Load failed',
        saveAndRecompute: 'Save & recompute history',
        edit: 'Edit',
        exportSnapshot: 'Export diagnostic snapshot (partial)',
        exportSnapshotFailed: 'Diagnostic snapshot export failed',
        snapshotTruncated: 'Snapshot truncated (partial tables/records); restore is not supported',
        saveConfig: 'Save settings',
        minClientVersion: 'Min client version (HTTP 426):',
        guardrailMode: 'Budget guardrail mode:',
        unknownAccountPolicy: 'Unknown account policy:',
        toastRegion: 'Status messages',
      },
);

watch(
  [theme, lang],
  ([nextTheme, nextLang]) => {
    document.documentElement.setAttribute('data-theme', nextTheme);
    document.documentElement.lang = nextLang === 'en' ? 'en' : 'zh-CN';
    persistPreference(THEME_KEY, nextTheme);
    persistPreference(LANG_KEY, nextLang);
  },
  { immediate: true },
);

// Follow the OS color scheme only while the user has not made an explicit choice.
if (!hasStoredTheme) {
  const colorScheme = window.matchMedia('(prefers-color-scheme: dark)');
  const onSchemeChange = (e: MediaQueryListEvent) => {
    theme.value = e.matches ? 'dark' : 'light';
  };
  colorScheme.addEventListener?.('change', onSchemeChange);
}

async function checkAuthAndLoad() {
  authError.value = '';
  try {
    const me = await apiFetch<{ authenticated: boolean; role: 'admin' | 'member' | null }>(
      '/api/v1/auth/me',
    );
    authenticated.value = me.authenticated;
    viewerRole.value = me.role;
    if (me.authenticated) {
      showPublicGuide.value = false;
      await loadCurrentTab();
    } else {
      clearData();
    }
  } catch (e: any) {
    authError.value = e.message;
    handleApiFailure(e);
  }
}

/** One place for 401/403: revoke the local view of the session and drop stale dashboard data. */
function handleApiFailure(e: unknown): boolean {
  if (!(e instanceof ApiError) || (e.status !== 401 && e.status !== 403)) return false;
  authenticated.value = false;
  viewerRole.value = null;
  authError.value = T.value.sessionExpired;
  clearData();
  notify(T.value.sessionExpired);
  return true;
}

function failureMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

async function loginAdmin() {
  authError.value = '';
  const key = adminKeyInput.value.trim();
  if (!key) return;
  try {
    await apiFetch('/api/v1/auth/admin-login', {
      method: 'POST',
      body: JSON.stringify({ admin_key: key }),
    });
    adminKeyInput.value = '';
    await checkAuthAndLoad();
  } catch {
    authError.value = lang.value === 'zh' ? '管理员密钥无效' : 'Invalid admin key';
  }
}

function clearData() {
  loadGeneration++;
  overview.value = null;
  membersData.value = null;
  analyticsData.value = null;
  auditData.value = null;
  pricingData.value = null;
  settingsData.value = null;
  clearOneTimeSecrets();
}

async function logout() {
  try {
    await apiFetch('/api/v1/auth/logout', { method: 'POST', body: '{}' });
  } catch {
    // ignore
  }
  authenticated.value = false;
  viewerRole.value = null;
  clearData();
}

let loadGeneration = 0;
async function loadCurrentTab() {
  if (activeTab.value === 'guide') return;
  // Ignore out-of-order responses when tabs/windows change rapidly.
  const generation = ++loadGeneration;
  const tab = activeTab.value;
  const isCurrent = () => generation === loadGeneration;
  try {
    let data: any;
    if (tab === 'overview') {
      data = await apiFetch(`/api/v1/dashboard/overview?window=${overviewWindow.value}`);
    } else if (tab === 'members') {
      data = await apiFetch('/api/v1/dashboard/members');
    } else if (tab === 'analytics') {
      data = await apiFetch(`/api/v1/dashboard/analytics?days=${analyticsDays.value}`);
    } else if (tab === 'audit') {
      data = await apiFetch('/api/v1/dashboard/audit');
    } else if (tab === 'pricing') {
      data = await apiFetch('/api/v1/dashboard/pricing');
    } else {
      data = await apiFetch('/api/v1/dashboard/settings');
    }
    if (!isCurrent()) return;
    if (tab === 'overview') overview.value = data;
    else if (tab === 'members') membersData.value = data;
    else if (tab === 'analytics') analyticsData.value = data;
    else if (tab === 'audit') auditData.value = data;
    else if (tab === 'pricing') pricingData.value = data;
    else settingsData.value = data;
  } catch (e: any) {
    if (!isCurrent()) return;
    // Never leave previously fetched numbers on screen after a failed refresh.
    if (tab === 'overview') overview.value = null;
    else if (tab === 'members') membersData.value = null;
    else if (tab === 'analytics') analyticsData.value = null;
    else if (tab === 'audit') auditData.value = null;
    else if (tab === 'pricing') pricingData.value = null;
    else settingsData.value = null;
    if (!handleApiFailure(e)) notify(`${T.value.loadFailed}: ${failureMessage(e)}`);
  }
}

watch([activeTab, overviewWindow, analyticsDays], ([nextTab], [prevTab]) => {
  // Leaving the members tab must drop the one-time invite codes/commands from the DOM.
  if (nextTab !== prevTab) clearOneTimeSecrets();
  if (authenticated.value) loadCurrentTab();
});


async function createInvite() {
  if (!inviteName.value || !inviteEmail.value) return;
  try {
    const res = await apiFetch('/api/v1/admin/invites', {
      method: 'POST',
      body: JSON.stringify({
        display_name: inviteName.value,
        email: inviteEmail.value,
        fair_share_pct: Number(inviteShare.value),
      }),
    });
    showOneTimeSecret('created', res);
    notify('已生成 15 分钟一次性入组命令');
    await loadCurrentTab();
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`生成邀请失败: ${failureMessage(e)}`);
  }
}

async function createSelfInvite() {
  try {
    showOneTimeSecret(
      'self',
      await apiFetch('/api/v1/member/device-invite', { method: 'POST', body: '{}' }),
    );
    notify('已生成本人 15 分钟一次性设备/SSH Host 绑定链接');
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`生成设备绑定链接失败: ${failureMessage(e)}`);
  }
}

async function revokeDevice(deviceId: string, deviceName: string) {
  try {
    await apiFetch(`/api/v1/admin/devices/${encodeURIComponent(deviceId)}`, { method: 'DELETE' });
    notify(`已吊销设备 ${deviceName}`);
    await loadCurrentTab();
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`吊销失败: ${failureMessage(e)}`);
  }
}

async function waiveMember(memberId: string, name: string) {
  try {
    await apiFetch('/api/v1/admin/guardrail/waive', {
      method: 'POST',
      body: JSON.stringify({ member_id: memberId, hours: 6 }),
    });
    notify(`已为 ${name} 豁免 6 小时红线保护锁`);
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`豁免失败: ${failureMessage(e)}`);
  }
}

function selectRuleForEdit(r: any) {
  const effectiveFrom = num(r.effective_from, 0);
  // The table stores micro-USD; the form works in $/1M tokens.
  priceForm.value = {
    model_id: r.model_id,
    effective_from: effectiveFrom,
    pool_id: r.pool_id === 'claude' ? 'claude' : 'gemini',
    input_per_m_usd: num(r.input_per_m_micro_usd) / 1e6,
    cache_write_per_m_usd: num(r.cache_write_per_m_micro_usd) / 1e6,
    cache_read_per_m_usd: num(r.cache_read_per_m_micro_usd) / 1e6,
    output_per_m_usd: num(r.output_per_m_micro_usd) / 1e6,
    input_gt200k_per_m_usd: num(r.input_gt200k_per_m_micro_usd) / 1e6,
    cache_write_gt200k_per_m_usd: num(r.cache_write_gt200k_per_m_micro_usd) / 1e6,
    cache_read_gt200k_per_m_usd: num(r.cache_read_gt200k_per_m_micro_usd) / 1e6,
    output_gt200k_per_m_usd: num(r.output_gt200k_per_m_micro_usd) / 1e6,
    pool_weight_multiplier: num(r.pool_weight_multiplier, 1),
  };
  editingRule.value = { model_id: r.model_id, effective_from: effectiveFrom };
}

async function submitPricing() {
  const form = priceForm.value;
  if (!form.model_id) return;
  // Editing a versioned rule must not insert/overwrite the (model_id, 0) baseline.
  if (editingRule.value && (editingRule.value.model_id !== form.model_id
    || editingRule.value.effective_from !== form.effective_from)) {
    notify(lang.value === 'zh'
      ? '编辑已有版本时不能修改 model_id / effective_from，请先取消编辑再新建'
      : 'Cannot change model_id/effective_from while editing an existing version');
    return;
  }
  const payload: Record<string, unknown> = {
    model_id: form.model_id,
    pool_id: form.pool_id,
    pool_weight_multiplier: form.pool_weight_multiplier,
  };
  if (form.effective_from !== undefined) payload.effective_from = form.effective_from;
  for (const key of PRICE_RATE_FIELDS) {
    const v = form[key];
    // New rules may leave optional rates undefined to use server defaults.
    if (v === undefined) continue;
    // v-model.number yields '' for a cleared number input; never send NaN or a string.
    const n = Number(v);
    if (!Number.isFinite(n) || n < 0) {
      notify(lang.value === 'zh' ? '价格必须是非负有限数字' : 'Rates must be non-negative finite numbers');
      return;
    }
    payload[key] = n;
  }
  try {
    const res = await apiFetch<{ recomputed_buckets: number }>('/api/v1/admin/pricing', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    notify(`已更新定价并重算 ${num(res?.recomputed_buckets)} 个历史 15m 桶`);
    editingRule.value = null;
    await loadCurrentTab();
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`更新定价失败: ${failureMessage(e)}`);
  }
}

async function triggerCalibrate() {
  try {
    const res = await apiFetch<{
      recommendations: any[];
      new_audit_events: number;
      resolved_by_backfill: number;
    }>('/api/v1/admin/calibrate', { method: 'POST', body: '{}' });
    notify(`校准完成：新增审计 ${res.new_audit_events} 条，补传自动销案 ${res.resolved_by_backfill} 条`);
    await loadCurrentTab();
    if (auditData.value && res.recommendations?.length) {
      auditData.value.recommendations = res.recommendations;
    }
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`校准失败: ${failureMessage(e)}`);
  }
}

async function saveSettings() {
  if (!settingsData.value?.settings) return;
  try {
    await apiFetch('/api/v1/admin/settings', {
      method: 'PUT',
      body: JSON.stringify(settingsData.value.settings),
    });
    notify('系统规则已保存');
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`保存配置失败: ${failureMessage(e)}`);
  }
}

async function addAlertChannel() {
  if (!alertForm.value.name || !alertForm.value.webhook_url) return;
  try {
    await apiFetch('/api/v1/admin/alerts', { method: 'POST', body: JSON.stringify(alertForm.value) });
    alertForm.value.name = '';
    alertForm.value.webhook_url = '';
    alertForm.value.secret = '';
    notify('通知通道已添加');
    await loadCurrentTab();
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`添加通道失败: ${failureMessage(e)}`);
  }
}

function startAlertEdit(a: any) {
  editingAlertId.value = a.id;
  alertEdit.value = {
    name: a.name ?? '',
    webhook_url: '',
    secret: '',
    enabled: !!a.enabled,
    notify_low_quota: !!a.notify_low_quota,
    notify_ghost_drop: !!a.notify_ghost_drop,
    notify_daily_report: !!a.notify_daily_report,
    low_quota_threshold_pct: Number(a.low_quota_threshold_pct) || 20,
  };
}

async function saveAlertEdit() {
  const id = editingAlertId.value;
  if (!id || !alertEdit.value.name.trim()) return;
  const body: Record<string, unknown> = {
    name: alertEdit.value.name.trim(),
    enabled: alertEdit.value.enabled,
    notify_low_quota: alertEdit.value.notify_low_quota,
    notify_ghost_drop: alertEdit.value.notify_ghost_drop,
    notify_daily_report: alertEdit.value.notify_daily_report,
    low_quota_threshold_pct: Math.max(1, Math.min(99, Math.round(Number(alertEdit.value.low_quota_threshold_pct) || 20))),
  };
  if (alertEdit.value.webhook_url.trim()) body.webhook_url = alertEdit.value.webhook_url.trim();
  if (alertEdit.value.secret.trim()) body.secret = alertEdit.value.secret.trim();
  try {
    await apiFetch(`/api/v1/admin/alerts/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
    editingAlertId.value = null;
    notify('通知通道已更新');
    await loadCurrentTab();
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`更新通道失败: ${failureMessage(e)}`);
  }
}

async function testAlertChannel(id: string) {
  try {
    const res = await apiFetch<{ sent: boolean; reason?: string }>(
      `/api/v1/admin/alerts/${encodeURIComponent(id)}/test`,
      { method: 'POST', body: '{}' },
    );
    notify(res.sent ? '测试通知发送成功' : `发送失败: ${res.reason ?? 'unknown'}`);
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`测试通知失败: ${failureMessage(e)}`);
  }
}

async function deleteAlertChannel(id: string) {
  try {
    await apiFetch(`/api/v1/admin/alerts/${encodeURIComponent(id)}`, { method: 'DELETE' });
    notify('通知通道已删除');
    await loadCurrentTab();
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`删除通道失败: ${failureMessage(e)}`);
  }
}

async function downloadBackup() {
  try {
    const data = await apiFetch<any>('/api/v1/admin/backup');
    // The route exports a bounded diagnostic snapshot, not a restorable backup.
    const doc: Record<string, unknown> =
      data && typeof data === 'object' ? { ...(data as Record<string, unknown>) } : {};
    if (doc.truncated === undefined) {
      doc.truncated = Array.isArray(doc.buckets) && doc.buckets.length >= 5000;
    }
    doc.partial = true;
    doc.restore_supported = false;
    doc.note = doc.note ?? T.value.snapshotTruncated;
    const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `agyfd-diagnostic-snapshot-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    // Revoking in the same task can cancel the download in Chrome/Safari.
    setTimeout(() => URL.revokeObjectURL(url), 0);
  } catch (e: any) {
    if (!handleApiFailure(e)) notify(`${T.value.exportSnapshotFailed}: ${failureMessage(e)}`);
  }
}

const tokenStackOption = computed<EChartsCoreOption>(() => {
  const daily = analyticsData.value?.daily ?? [];
  return {
    tooltip: { trigger: 'axis' },
    legend: { bottom: 0 },
    grid: { top: 24, left: 48, right: 16, bottom: 42 },
    xAxis: { type: 'category', data: daily.map((d: any) => d.label) },
    yAxis: { type: 'value', axisLabel: { formatter: (v: number) => formatTokens(v) } },
    series: [
      { name: 'Fresh Input', type: 'bar', stack: 'tok', data: daily.map((d: any) => d.input_tokens) },
      { name: 'Cache Write', type: 'bar', stack: 'tok', data: daily.map((d: any) => d.cache_write_tokens) },
      { name: 'Cache Read', type: 'bar', stack: 'tok', data: daily.map((d: any) => d.cache_read_tokens) },
      { name: 'Thinking+Output', type: 'bar', stack: 'tok', data: daily.map((d: any) => d.thinking_output_tokens) },
    ],
  };
});

const heatmapOption = computed<EChartsCoreOption>(() => {
  const hm = analyticsData.value?.heatmap ?? [];
  return {
    tooltip: { trigger: 'axis' },
    grid: { top: 20, left: 48, right: 16, bottom: 30 },
    xAxis: { type: 'category', data: hm.map((h: any) => `${String(h.hour).padStart(2, '0')}h`) },
    yAxis: { type: 'value', axisLabel: { formatter: (v: number) => formatTokens(v) } },
    series: [
      {
        name: 'Tokens',
        type: 'bar',
        data: hm.map((h: any) => h.tokens),
        itemStyle: { borderRadius: [4, 4, 0, 0] },
      },
    ],
  };
});

function poolColor(p: any): string {
  if (p.is_disabled) return 'var(--muted)';
  const pct = p.remaining_fraction * 100;
  if (pct <= 15) return 'var(--danger)';
  if (pct <= 40) return 'var(--warn)';
  return 'var(--ok)';
}

onMounted(checkAuthAndLoad);
</script>

<template>
  <div class="layout">
    <header class="topbar">
      <div class="brand">
        <span class="brand-dot"></span>
        <span>agy-family-dashboard</span>
      </div>

      <nav class="nav" v-if="authenticated" :aria-label="T.overview">
        <button :class="{ active: activeTab === 'overview' }" @click="activeTab = 'overview'" :aria-current="activeTab === 'overview' ? 'page' : undefined">{{ T.overview }}</button>
        <button :class="{ active: activeTab === 'members' }" @click="activeTab = 'members'" :aria-current="activeTab === 'members' ? 'page' : undefined">{{ T.members }}</button>
        <button :class="{ active: activeTab === 'analytics' }" @click="activeTab = 'analytics'" :aria-current="activeTab === 'analytics' ? 'page' : undefined">{{ T.analytics }}</button>
        <button :class="{ active: activeTab === 'audit' }" @click="activeTab = 'audit'" :aria-current="activeTab === 'audit' ? 'page' : undefined">{{ T.audit }}</button>
        <button :class="{ active: activeTab === 'pricing' }" @click="activeTab = 'pricing'" :aria-current="activeTab === 'pricing' ? 'page' : undefined">{{ T.pricing }}</button>
        <button :class="{ active: activeTab === 'settings' }" @click="activeTab = 'settings'" :aria-current="activeTab === 'settings' ? 'page' : undefined">{{ T.settings }}</button>
        <button :class="{ active: activeTab === 'guide' }" @click="activeTab = 'guide'" :aria-current="activeTab === 'guide' ? 'page' : undefined">{{ T.guide }}</button>
      </nav>

      <div class="actions">
        <button v-if="!authenticated" class="btn" @click="showPublicGuide = !showPublicGuide">
          {{ showPublicGuide ? T.backToLogin : T.guide }}
        </button>
        <button class="btn" :aria-label="T.langLabel" :title="T.langLabel" @click="lang = lang === 'zh' ? 'en' : 'zh'">{{ lang === 'zh' ? 'EN (partial)' : '中 (partial)' }}</button>
        <button
          class="btn"
          :aria-label="theme === 'dark' ? T.switchToLight : T.switchToDark"
          :title="T.themeLabel"
          @click="theme = theme === 'dark' ? 'light' : 'dark'"
        >
          {{ theme === 'dark' ? '☀' : '☾' }}
        </button>
        <button v-if="authenticated" class="btn" @click="logout">{{ T.logout }}</button>
      </div>
    </header>

    <main class="container">
      <div v-if="toast" class="card" role="status" aria-live="polite" :aria-label="T.toastRegion" style="border-color: var(--accent); padding: 10px 16px;">
        {{ toast }}
      </div>

      <!-- Unauthenticated Gate -->
      <div v-if="!authenticated && !showPublicGuide" class="card" style="max-width: 460px; margin: 48px auto; width: 100%;">
        <h2 class="card-title">{{ T.loginTitle }}</h2>
        <p class="muted">{{ T.loginDesc }}</p>
        <div class="form-row" style="margin-top: 12px;">
          <input
            v-model="adminKeyInput"
            type="password"
            placeholder="AGYFD_ADMIN_KEY"
            style="flex: 1;"
            @keyup.enter="loginAdmin"
          />
          <button class="btn btn-primary" @click="loginAdmin">{{ T.loginBtn }}</button>
        </div>
        <p v-if="authError" class="muted" style="color: var(--danger); margin-top: 8px;">{{ authError }}</p>
        <div style="margin-top: 16px; border-top: 1px solid var(--border); padding-top: 12px;">
          <button class="btn" @click="showPublicGuide = true">{{ T.guide }}</button>
        </div>
      </div>

      <!-- 1. Overview -->
      <template v-else-if="activeTab === 'overview' && overview">
        <div style="display: flex; justify-content: flex-end; gap: 6px;">
          <button
            v-for="w in (['5h', '7d', '30d'] as const)"
            :key="w"
            class="btn"
            :class="{ 'btn-primary': overviewWindow === w }"
            @click="overviewWindow = w"
          >
            {{ w }}
          </button>
        </div>

        <section class="grid-4">
          <div class="card" v-for="p in overview.pools" :key="p.pool_id">
            <div class="card-title">
              <span class="mono">{{ p.pool_id }}</span>
              <span v-if="p.is_disabled" class="pill danger">{{ T.lockedByWeekly }}</span>
              <span v-else class="pill" :class="p.remaining_fraction < 0.2 ? 'danger' : p.remaining_fraction < 0.5 ? 'warn' : 'ok'">
                {{ (p.remaining_fraction * 100).toFixed(1) }}%
              </span>
            </div>
            <div class="progress-track">
              <div
                class="progress-fill"
                :style="{ width: `${p.is_disabled ? 0 : p.remaining_fraction * 100}%`, background: poolColor(p) }"
              ></div>
            </div>
            <div class="muted" style="display: flex; justify-content: space-between; margin-top: 6px;">
              <span>{{ T.resetLabel }}: <strong class="mono">{{ formatCountdown(p.reset_at) }}</strong></span>
              <span v-if="p.eta_empty_seconds">{{ T.etaLabel }}: <strong class="mono">{{ Math.round(p.eta_empty_seconds / 3600) }}h</strong></span>
            </div>
          </div>
        </section>

        <section class="grid-4">
          <div class="card">
            <div class="muted">{{ T.apiEquivTotal }}</div>
            <div class="mono" style="font-size: 26px; font-weight: 700;">${{ overview.total_cost_usd }}</div>
          </div>
          <div class="card">
            <div class="muted">{{ T.cacheSavings }}</div>
            <div class="mono" style="font-size: 26px; font-weight: 700; color: var(--ok);">{{ overview.cache_savings_pct }}%</div>
          </div>
          <div class="card">
            <div class="muted">{{ T.ghostGap }}</div>
            <div class="mono" style="font-size: 26px; font-weight: 700;" :style="{ color: overview.ghost_gap_pct > 5 ? 'var(--warn)' : 'var(--text)' }">
              {{ overview.ghost_gap_pct }}%
            </div>
          </div>
          <div class="card">
            <div class="muted">{{ T.memberCount }}</div>
            <div class="mono" style="font-size: 26px; font-weight: 700;">{{ overview.members.length }}</div>
          </div>
        </section>

        <section class="card">
          <h3 class="card-title">
            <span>{{ T.memberShareTitle }}</span>
            <span class="muted">{{ T.calibratedHint }}</span>
          </h3>
          <div v-for="m in overview.members" :key="m.id" style="margin-bottom: 14px;">
            <div style="display: flex; justify-content: space-between; align-items: center; font-size: 13px;">
              <div>
                <strong>{{ m.display_name }}</strong>
                <span v-if="m.calibrated_share_pct > m.fair_share_pct" class="pill warn" style="margin-left: 8px;">
                  {{ (m.calibrated_share_pct / m.fair_share_pct).toFixed(2) }}x 份额
                </span>
              </div>
              <div class="mono">
                {{ m.calibrated_share_pct }}% · ${{ m.raw_cost_usd }} ({{ formatTokens(m.total_tokens) }})
              </div>
            </div>
            <div class="progress-track">
              <div
                class="progress-fill"
                :style="{
                  width: `${Math.min(100, m.calibrated_share_pct)}%`,
                  background: m.calibrated_share_pct > m.hard_cap_pct ? 'var(--danger)' : m.calibrated_share_pct > m.fair_share_pct ? 'var(--warn)' : 'var(--accent)',
                }"
              ></div>
              <div class="fair-marker" :style="{ left: `${Math.min(98, m.fair_share_pct)}%` }" :title="`公平份额 ${m.fair_share_pct}%`"></div>
            </div>
          </div>
        </section>
      </template>

      <!-- 2. Members & Devices -->
      <template v-else-if="activeTab === 'members' && membersData">
        <section v-if="viewerRole === 'admin'" class="card">
          <h3 class="card-title">邀请成员 / 生成一次性设备（含 SSH Host）绑定命令</h3>
          <div class="form-row">
            <input v-model="inviteName" placeholder="成员昵称 (如 Alice)" />
            <input v-model="inviteEmail" placeholder="家庭组 Gmail (服务端仅存加盐 HMAC)" style="min-width: 240px;" />
            <input v-model.number="inviteShare" type="number" step="0.5" style="width: 100px;" />
            <button class="btn btn-primary" @click="createInvite">生成 15 分钟一次性邀请</button>
          </div>
          <div v-if="createdInvite" style="margin-top: 12px; display: flex; flex-direction: column; gap: 8px;">
            <div class="muted">
              macOS / Linux / App SSH Host 一行入组：
              <button class="btn" @click="clearOneTimeSecrets()">隐藏一次性命令</button>
            </div>
            <div class="code-block mono">{{ createdInvite.unix_install_cmd }}</div>
            <div class="muted">Windows PowerShell：</div>
            <div class="code-block mono">{{ createdInvite.windows_install_cmd }}</div>
          </div>
        </section>

        <section v-else-if="viewerRole === 'member'" class="card">
          <h3 class="card-title">
            <span>绑定我的其他电脑或 SSH Host</span>
            <button class="btn btn-primary" @click="createSelfInvite">生成 15 分钟一次性绑定 URI</button>
          </h3>
          <div v-if="selfInvite" class="code-block mono" style="margin-top: 8px;">
            <div>agyfd join "{{ selfInvite.join_uri }}"</div>
            <button class="btn" @click="clearOneTimeSecrets()">隐藏一次性绑定 URI</button>
          </div>
        </section>

        <section class="grid-2">
          <div class="card" v-for="m in membersData.members" :key="m.id">
            <div class="card-title">
              <span>{{ m.display_name }}</span>
              <div style="display: flex; gap: 6px; align-items: center;">
                <span class="pill" :class="m.status === 'active' ? 'ok' : 'warn'">
                  份额 {{ m.fair_share_pct }}% · {{ m.status }}
                </span>
                <button
                  v-if="viewerRole === 'admin'"
                  class="btn"
                  @click="waiveMember(m.id, m.display_name)"
                >
                  豁免 6h
                </button>
              </div>
            </div>
            <table>
              <thead>
                <tr>
                  <th>设备名</th>
                  <th>平台</th>
                  <th>账号模式</th>
                  <th>Hooks</th>
                  <th>最近心跳</th>
                  <th v-if="viewerRole === 'admin'">操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="d in m.devices" :key="d.id">
                  <td class="mono">{{ d.device_name }}</td>
                  <td><span class="pill">{{ d.platform }}</span></td>
                  <td>
                    <span class="pill" :class="d.account_mode === 'external_exempt' ? 'warn' : 'ok'">
                      {{ d.account_mode === 'external_exempt' ? '非家庭号·免计' : `家庭组 (${d.account_confidence})` }}
                    </span>
                  </td>
                  <td>{{ d.hooks_active ? '✅' : '—' }}</td>
                  <td class="mono muted">{{ formatAgo(d.last_heartbeat_at) }}</td>
                  <td v-if="viewerRole === 'admin'">
                    <button class="btn" @click="revokeDevice(d.id, d.device_name)">吊销</button>
                  </td>
                </tr>
                <tr v-if="!m.devices?.length">
                  <td :colspan="viewerRole === 'admin' ? 6 : 5" class="muted">尚未绑定设备</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </template>

      <!-- 3. Analytics -->
      <template v-else-if="activeTab === 'analytics' && analyticsData">
        <div style="display: flex; justify-content: flex-end; gap: 6px;">
          <button
            v-for="d in [7, 14, 30]"
            :key="d"
            class="btn"
            :class="{ 'btn-primary': analyticsDays === d }"
            @click="analyticsDays = d"
          >
            {{ d }}d
          </button>
        </div>

        <section class="grid-2">
          <div class="card">
            <h3 class="card-title">每日 Token 四分类堆叠</h3>
            <EChartBox :option="tokenStackOption" :theme="theme" />
          </div>
          <div class="card">
            <h3 class="card-title">24 小时活跃节律 (UTC)</h3>
            <EChartBox :option="heatmapOption" :theme="theme" />
          </div>
        </section>

        <section class="card">
          <h3 class="card-title">分模型等效金额与校准扣池排行</h3>
          <table>
            <thead>
              <tr>
                <th>模型 ID</th>
                <th>归属池</th>
                <th>轮次</th>
                <th>总 Tokens</th>
                <th>API 等效金额</th>
                <th>校准加权金额</th>
                <th>状态</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="m in analyticsData.model_rank" :key="m.model_id">
                <td class="mono">{{ m.model_id }}</td>
                <td><span class="pill">{{ m.pool_id }}</span></td>
                <td class="mono">{{ m.turns }}</td>
                <td class="mono">{{ formatTokens(m.total_tokens) }}</td>
                <td class="mono">${{ m.cost_usd }}</td>
                <td class="mono">${{ m.weighted_cost_usd }}</td>
                <td>
                  <span class="pill" :class="m.pricing_status === 'unpriced' ? 'danger' : 'ok'">
                    {{ m.pricing_status }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </section>
      </template>

      <!-- 4. Audit & Calibration -->
      <template v-else-if="activeTab === 'audit' && auditData">
        <section class="card">
          <h3 class="card-title">
            <span>单人跨跳变窗口倍率校准建议</span>
            <button v-if="viewerRole === 'admin'" class="btn btn-primary" @click="triggerCalibrate">
              立即运行校准与补传复核
            </button>
          </h3>
          <table>
            <thead>
              <tr>
                <th>模型</th>
                <th>当前倍率</th>
                <th>建议倍率</th>
                <th>有效样本窗口</th>
                <th>反推整池等效容量</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in auditData.recommendations" :key="r.model_id">
                <td class="mono">{{ r.model_id }}</td>
                <td class="mono">{{ r.current_multiplier }}x</td>
                <td class="mono"><strong>{{ r.suggested_multiplier }}x</strong></td>
                <td class="mono">{{ r.sample_count }}</td>
                <td class="mono">${{ r.estimated_pool_usd }}</td>
              </tr>
              <tr v-if="!auditData.recommendations?.length">
                <td colspan="5" class="muted">积累更多单人完整跳变窗口样本后将自动给出扣池倍率建议。</td>
              </tr>
            </tbody>
          </table>
        </section>

        <section class="grid-2">
          <div class="card">
            <h3 class="card-title">14 天幽灵掉额在线交集提示（排查漏绑 SSH Host）</h3>
            <table>
              <thead>
                <tr><th>成员</th><th>重合次数</th><th>重合率</th></tr>
              </thead>
              <tbody>
                <tr v-for="h in auditData.ghost_hints" :key="h.member_id">
                  <td>{{ h.display_name }}</td>
                  <td class="mono">{{ h.online_overlap_count }} / {{ h.total_ghost_events }}</td>
                  <td class="mono">{{ (h.overlap_ratio * 100).toFixed(0) }}%</td>
                </tr>
                <tr v-if="!auditData.ghost_hints?.length">
                  <td colspan="3" class="muted">过去 14 天无未归因幽灵掉额记录。</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="card">
            <h3 class="card-title">防篡改与对账审计事件流</h3>
            <table>
              <thead>
                <tr><th>类型</th><th>摘要</th><th>状态</th></tr>
              </thead>
              <tbody>
                <tr v-for="ev in auditData.audit_events" :key="ev.id">
                  <td><span class="pill" :class="ev.severity === 'high' ? 'danger' : 'warn'">{{ ev.event_type }}</span></td>
                  <td>{{ ev.summary }}</td>
                  <td><span class="pill">{{ ev.status }}</span></td>
                </tr>
                <tr v-if="!auditData.audit_events?.length">
                  <td colspan="3" class="muted">暂无审计异常。</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </template>

      <!-- 5. Pricing & Weights -->
      <template v-else-if="activeTab === 'pricing' && pricingData">
        <section v-if="pricingData.unpriced_models?.length" class="card" style="border-color: var(--warn);">
          <h3 class="card-title">发现未计价新模型占位符（定价后自动重算历史 15m 桶）</h3>
          <div class="form-row">
            <button
              v-for="u in pricingData.unpriced_models"
              :key="u.model_id"
              class="btn"
              @click="priceForm.model_id = u.model_id"
            >
              定价 {{ u.model_id }} ({{ formatTokens(u.total_tokens) }})
            </button>
          </div>
        </section>

        <section v-if="viewerRole === 'admin'" class="card">
          <h3 class="card-title">新增 / 更新模型价格与扣池倍率（自动重算历史账本）</h3>
          <div class="form-row">
            <input id="price-model-id" v-model="priceForm.model_id" placeholder="model_id (如 gemini-4-argon)" :disabled="!!editingRule" :aria-label="'model_id'" />
            <select id="price-pool-id" v-model="priceForm.pool_id" aria-label="Pool">
              <option value="gemini">gemini</option>
              <option value="claude">claude</option>
            </select>
            <label class="muted" for="price-effective-from">effective_from</label>
            <input
              id="price-effective-from"
              v-model.number="priceForm.effective_from"
              type="number"
              step="1"
              min="0"
              title="effective_from (unix seconds); editing keeps the existing version"
              :disabled="!!editingRule"
              style="width: 130px;"
            />
            <input v-model.number="priceForm.input_per_m_usd" type="number" step="0.1" placeholder="In $/1M" title="Input $/1M" :aria-label="'Input $/1M'" style="width: 90px;" />
            <input v-model.number="priceForm.cache_write_per_m_usd" type="number" step="0.1" placeholder="CacheW $/1M" title="Cache Write $/1M" :aria-label="'Cache Write $/1M'" style="width: 105px;" />
            <input v-model.number="priceForm.cache_read_per_m_usd" type="number" step="0.05" placeholder="CacheR $/1M" title="Cache Read $/1M" :aria-label="'Cache Read $/1M'" style="width: 105px;" />
            <input v-model.number="priceForm.output_per_m_usd" type="number" step="0.5" placeholder="Out $/1M" title="Output $/1M" :aria-label="'Output $/1M'" style="width: 90px;" />
            <input
              v-for="f in GT200K_RATE_FIELDS"
              :key="f.key"
              v-model.number="priceForm[f.key]"
              type="number"
              step="0.1"
              min="0"
              :placeholder="f.label"
              :title="f.title"
              :aria-label="f.title"
              style="width: 130px;"
            />
            <input v-model.number="priceForm.pool_weight_multiplier" type="number" step="0.1" placeholder="倍率" title="Pool Multiplier" aria-label="Pool Multiplier" style="width: 80px;" />
            <button class="btn btn-primary" @click="submitPricing">{{ T.saveAndRecompute }}</button>
            <button v-if="editingRule" class="btn" @click="editingRule = null; priceForm.effective_from = undefined">新建版本</button>
          </div>
          <p v-if="editingRule" class="muted">正在编辑 {{ editingRule.model_id }} @ {{ editingRule.effective_from }}；保存只会更新该版本。</p>
        </section>

        <section class="card">
          <h3 class="card-title">版本化模型价格表（标准 / >=200k 长上下文）</h3>
          <table>
            <thead>
              <tr>
                <th>模型 ID</th>
                <th>池</th>
                <th>标准 Input / Output ($/1M)</th>
                <th>长上下文 >=200k ($/1M)</th>
                <th>扣池倍率</th>
                <th v-if="viewerRole === 'admin'">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in pricingData.rules" :key="`${r.model_id}-${r.effective_from}`">
                <td class="mono">{{ r.model_id }}</td>
                <td><span class="pill">{{ r.pool_id }}</span></td>
                <td class="mono">${{ (r.input_per_m_micro_usd / 1e6).toFixed(2) }} / ${{ (r.output_per_m_micro_usd / 1e6).toFixed(2) }}</td>
                <td class="mono">${{ (r.input_gt200k_per_m_micro_usd / 1e6).toFixed(2) }} / ${{ (r.output_gt200k_per_m_micro_usd / 1e6).toFixed(2) }}</td>
                <td class="mono"><strong>{{ r.pool_weight_multiplier }}x</strong></td>
                <td v-if="viewerRole === 'admin'">
                  <button class="btn" @click="selectRuleForEdit(r)">{{ T.edit }}</button>
                </td>
              </tr>
            </tbody>
          </table>
        </section>
      </template>

      <!-- 6. Settings & Alerts -->
      <template v-else-if="activeTab === 'settings' && settingsData">
        <section class="card">
          <h3 class="card-title">
            <span>系统规则与客户端门禁</span>
            <button v-if="viewerRole === 'admin'" class="btn" @click="downloadBackup">{{ T.exportSnapshot }}</button>
          </h3>
          <p v-if="viewerRole === 'admin'" class="muted" style="font-size: 12px;">{{ T.snapshotTruncated }}</p>
          <div class="form-row">
            <label class="muted" for="setting-min-client-version">{{ T.minClientVersion }}</label>
            <input id="setting-min-client-version" v-model="settingsData.settings.min_client_version" style="width: 110px;" />
            <label class="muted" for="setting-guardrail-mode">{{ T.guardrailMode }}</label>
            <select id="setting-guardrail-mode" v-model="settingsData.settings.guardrail_mode">
              <option value="enforce">三级软锁生效 (enforce)</option>
              <option value="observe_only">仅观测提醒 (observe_only)</option>
            </select>
            <label class="muted" for="setting-unknown-account-policy">{{ T.unknownAccountPolicy }}</label>
            <select id="setting-unknown-account-policy" v-model="settingsData.settings.unknown_account_policy">
              <option value="family">默认记入家庭组 (family)</option>
              <option value="exempt">默认免计 (exempt)</option>
            </select>
            <button v-if="viewerRole === 'admin'" class="btn btn-primary" @click="saveSettings">{{ T.saveConfig }}</button>
          </div>
        </section>

        <section v-if="viewerRole === 'admin'" class="card">
          <h3 class="card-title">群通知 Webhook（飞书 / 企微 / 钉钉 / Telegram / Discord）</h3>
          <div class="form-row" style="margin-bottom: 12px;">
            <select v-model="alertForm.provider">
              <option value="feishu">飞书</option>
              <option value="wecom">企业微信</option>
              <option value="dingtalk">钉钉</option>
              <option value="telegram">Telegram</option>
              <option value="discord">Discord</option>
            </select>
            <input v-model="alertForm.name" placeholder="通道名称" />
            <input v-model="alertForm.webhook_url" placeholder="Webhook URL" style="min-width: 280px;" />
            <input v-model="alertForm.secret" placeholder="加签 Secret / TG chat_id (可选)" />
            <button class="btn btn-primary" @click="addAlertChannel">添加通道</button>
          </div>
          <table>
            <thead>
              <tr><th>名称</th><th>平台</th><th>低余量阈值</th><th>状态</th><th>操作</th></tr>
            </thead>
            <tbody>
              <tr v-for="a in settingsData.alerts" :key="a.id">
                <td>{{ a.name }}</td>
                <td><span class="pill">{{ a.provider }}</span></td>
                <td class="mono">{{ a.low_quota_threshold_pct }}%</td>
                <td><span class="pill ok">{{ a.enabled ? 'enabled' : 'disabled' }}</span></td>
                <td style="display: flex; gap: 6px; flex-wrap: wrap;">
                  <button class="btn" @click="startAlertEdit(a)">编辑</button>
                  <button class="btn" @click="testAlertChannel(a.id)">测试</button>
                  <button class="btn" @click="deleteAlertChannel(a.id)">删除</button>
                </td>
              </tr>
              <tr v-if="editingAlertId">
                <td colspan="5">
                  <div class="form-row" style="margin-bottom: 8px;">
                    <input v-model="alertEdit.name" placeholder="通道名称" aria-label="通道名称" />
                    <input v-model="alertEdit.webhook_url" placeholder="新 Webhook URL (留空保持原值)" aria-label="新 Webhook URL" style="min-width: 280px;" />
                    <input v-model="alertEdit.secret" placeholder="新 Secret (留空保持原值)" aria-label="新 Secret" />
                    <label>阈值 %<input v-model.number="alertEdit.low_quota_threshold_pct" type="number" min="1" max="99" style="width: 80px;" aria-label="低余量阈值" /></label>
                  </div>
                  <div class="form-row">
                    <label><input type="checkbox" v-model="alertEdit.enabled" /> 启用</label>
                    <label><input type="checkbox" v-model="alertEdit.notify_low_quota" /> 低余量</label>
                    <label><input type="checkbox" v-model="alertEdit.notify_ghost_drop" /> 幽灵掉额</label>
                    <label><input type="checkbox" v-model="alertEdit.notify_daily_report" /> 每日战报</label>
                    <button class="btn btn-primary" @click="saveAlertEdit">保存修改</button>
                    <button class="btn" @click="editingAlertId = null">取消</button>
                  </div>
                </td>
              </tr>
              <tr v-if="!settingsData.alerts?.length">
                <td colspan="5" class="muted">尚未配置通知渠道。</td>
              </tr>
            </tbody>
          </table>
        </section>
      </template>
      <!-- 7. Built-in Guide & Docs -->
      <template v-else-if="showPublicGuide || activeTab === 'guide'">
        <section class="card">
          <h3 class="card-title">
            <span>{{ lang === 'zh' ? '工作原理与零隐私承诺' : 'How It Works & Zero-Privacy Guarantee' }}</span>
            <span class="pill ok">0% API 拦截 · 严格白名单</span>
          </h3>
          <p class="muted" style="line-height: 1.7; margin: 0;">
            <template v-if="lang === 'zh'">
              <strong>agy-family-dashboard</strong> 通过纯 Rust 单文件客户端 <code>agyfd</code> 旁路只读扫描本机与远端 SSH Host 的
              <code>~/.gemini/antigravity*/conversations/*.db</code> 元数据，并结合本机 <code>language_server</code> / <code>agy -p /usage</code> 探测官方共享池余量。
              离开本机的字段<strong>仅限</strong>：15 分钟时间桶、归一化模型 ID、长上下文阶梯（<code>standard</code> / <code>gt200k</code>）、5 类纯数值 Token 计数、匿名会话里程数与池余量——<strong>绝不触碰或上传 Prompt、代码、工作区路径、明文邮箱或 Google OAuth 凭证</strong>。
              成员随时可运行 <code>agyfd audit</code> 或在对话中输入 <code>/afd audit</code> 查看最近一次实际发出的完整 JSON。
            </template>
            <template v-else>
              <strong>agy-family-dashboard</strong> runs a zero-runtime static Rust binary (<code>agyfd</code>) that reads local and SSH Host Antigravity conversation metadata (<code>~/.gemini/antigravity*/conversations/*.db</code>) in read-only mode and probes official quota pools locally. Only strict allowlisted numeric token counts per 15-minute bucket, normalized model IDs, context tier, and pool remaining fractions leave your machine — zero prompts, code, file paths, raw emails, or OAuth tokens. Run <code>agyfd audit</code> or <code>/afd audit</code> anytime to inspect the exact outbound JSON.
            </template>
          </p>
        </section>

        <section class="grid-2">
          <div class="card">
            <h3 class="card-title">{{ lang === 'zh' ? '快速入组步骤（电脑 & SSH Host）' : 'Quick Onboarding (Desktop & SSH Host)' }}</h3>
            <ol style="margin: 0; padding-left: 20px; line-height: 1.85; font-size: 13px;">
              <li>
                <strong>{{ lang === 'zh' ? '获取 15 分钟一次性邀请命令' : 'Get a 15-minute one-time invite' }}</strong>：
                {{ lang === 'zh' ? '组长在「成员与设备」生成邀请；已入组成员也可在「成员与设备」自助生成本人新设备 / SSH Host 绑定 URI。' : 'Admins generate invites under Members & Devices; existing members can self-generate bind URIs for extra machines or SSH Hosts.' }}
              </li>
              <li>
                <strong>macOS / Linux / SSH Host 一行安装并入组</strong>：
                <div class="code-block mono" style="margin: 6px 0;">curl -fsSL https://raw.githubusercontent.com/touchfish-lab/agy-family-dashboard/main/scripts/install.sh | sh -s -- --join "agyfd://join?server=...&amp;code=..."</div>
              </li>
              <li>
                <strong>Windows PowerShell 一行安装并入组</strong>：
                <div class="code-block mono" style="margin: 6px 0;">irm https://raw.githubusercontent.com/touchfish-lab/agy-family-dashboard/main/scripts/install.ps1 | iex; agyfd join "agyfd://join?server=...&amp;code=..."</div>
              </li>
              <li>
                {{ lang === 'zh' ? '入组后自动完成：记录入组时间基线（不灌入旧账）、注入 hooks.json（支持 /afd 与轮次后静默同步）、注册 10 分钟系统定时任务兜底。' : 'Join automatically sets the baseline watermark (no pre-join history uploaded), installs hooks.json, and registers a 10-minute OS scheduler.' }}
              </li>
            </ol>
          </div>

          <div class="card">
            <h3 class="card-title">{{ lang === 'zh' ? '三级预算软护栏（防跑飞君子协议）' : '3-Tier Soft Budget Guardrails' }}</h3>
            <table>
              <thead>
                <tr>
                  <th>{{ lang === 'zh' ? '等级' : 'Tier' }}</th>
                  <th>{{ lang === 'zh' ? '触发条件（按池独立评估）' : 'Trigger (Per-Pool)' }}</th>
                  <th>{{ lang === 'zh' ? '行为' : 'Action' }}</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><span class="pill ok">Tier 0</span></td>
                  <td>{{ lang === 'zh' ? '正常范围内' : 'Within fair share' }}</td>
                  <td>{{ lang === 'zh' ? '无感放行' : 'Allow silently' }}</td>
                </tr>
                <tr>
                  <td><span class="pill">Tier 1</span></td>
                  <td>{{ lang === 'zh' ? '个人占整池消耗 ≥ 公平份额 × 80%' : 'Effective pool usage ≥ 80% of fair share' }}</td>
                  <td>{{ lang === 'zh' ? '对话前注入单行 0-Token 提醒并放行' : 'Inline 0-token banner, allow' }}</td>
                </tr>
                <tr>
                  <td><span class="pill warn">Tier 2</span></td>
                  <td>{{ lang === 'zh' ? '超个人份额 且 对应池余量 < 50%' : 'Over fair share & pool < 50%' }}</td>
                  <td>{{ lang === 'zh' ? '软拦截，输入 /afd confirm-burst 应急放行 1 小时' : 'Soft stop; /afd confirm-burst grants 1h burst' }}</td>
                </tr>
                <tr>
                  <td><span class="pill danger">Tier 3</span></td>
                  <td>{{ lang === 'zh' ? '超个人硬上限 且 对应池余量 < 15%' : 'Over hard cap & pool < 15%' }}</td>
                  <td>{{ lang === 'zh' ? '暂停该成员重型模型（轻量模型可用，组长可豁免 6h）' : 'Pause heavy models for that member (light models allowed; admin can waive 6h)' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section class="grid-2">
          <div class="card">
            <h3 class="card-title">{{ lang === 'zh' ? '聊天框 0-Token 指令（/afd）' : 'Chat Slash Commands (0-Token /afd)' }}</h3>
            <table>
              <thead>
                <tr><th>{{ lang === 'zh' ? '指令' : 'Command' }}</th><th>{{ lang === 'zh' ? '说明' : 'Description' }}</th></tr>
              </thead>
              <tbody>
                <tr><td class="mono">/afd</td><td>{{ lang === 'zh' ? '查看本机近 5 小时用量与当前共享池余量' : 'Show local 5h usage & pool status' }}</td></tr>
                <tr><td class="mono">/afd 7d / 30d</td><td>{{ lang === 'zh' ? '查看本机近 7 天或 30 天分模型统计' : 'Show local 7d or 30d breakdown' }}</td></tr>
                <tr><td class="mono">/afd devices</td><td>{{ lang === 'zh' ? '查看本机绑定信息与远端 SSH Host 提示' : 'Show device binding & SSH Host reminder' }}</td></tr>
                <tr><td class="mono">/afd audit</td><td>{{ lang === 'zh' ? '打印最近一次实际发出的完整出境 JSON' : 'Print last outbound JSON payload' }}</td></tr>
                <tr><td class="mono">/afd sync</td><td>{{ lang === 'zh' ? '立即触发后台异步扫描与上报' : 'Trigger immediate background sync' }}</td></tr>
                <tr><td class="mono">/afd confirm-burst</td><td>{{ lang === 'zh' ? '临时放行 Tier 2 软锁（有效期 1 小时）' : 'Acknowledge Tier 2 burst for 1 hour' }}</td></tr>
              </tbody>
            </table>
          </div>

          <div class="card">
            <h3 class="card-title">{{ lang === 'zh' ? '终端 CLI 常用命令（agyfd）' : 'Terminal CLI Reference (agyfd)' }}</h3>
            <table>
              <thead>
                <tr><th>{{ lang === 'zh' ? '命令' : 'Command' }}</th><th>{{ lang === 'zh' ? '说明' : 'Description' }}</th></tr>
              </thead>
              <tbody>
                <tr><td class="mono">agyfd status</td><td>{{ lang === 'zh' ? '查看绑定设备、Hooks、待同步桶与护栏状态' : 'Show binding, hooks, dirty buckets, guardrail' }}</td></tr>
                <tr><td class="mono">agyfd sync</td><td>{{ lang === 'zh' ? '手动扫描本地会话库、探测配额并立即同步' : 'Scan local DBs, probe quotas, sync now' }}</td></tr>
                <tr><td class="mono">agyfd sync --dry-run</td><td>{{ lang === 'zh' ? '仅打印即将发送的 JSON，不上传不改队列' : 'Preview outbound payload without sending' }}</td></tr>
                <tr><td class="mono">agyfd open</td><td>{{ lang === 'zh' ? '生成 5 分钟单次免密跳转链接并打开看板' : 'Open dashboard via 5-min magic link' }}</td></tr>
                <tr><td class="mono">agyfd audit</td><td>{{ lang === 'zh' ? '在终端输出最近一次上传的完整 JSON' : 'Print last transmitted JSON payload' }}</td></tr>
                <tr><td class="mono">agyfd uninstall</td><td>{{ lang === 'zh' ? '干净卸载 Hooks、定时任务与本机状态目录' : 'Cleanly remove hooks, scheduler, and state' }}</td></tr>
              </tbody>
            </table>
          </div>
        </section>
      </template>
    </main>
  </div>
</template>
