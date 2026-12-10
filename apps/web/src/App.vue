<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import type * as echarts from 'echarts';
import EChartBox from './components/EChartBox.vue';
import {
  apiFetch,
  formatAgo,
  formatCountdown,
  formatTokens,
  getDemoFlag,
  getStoredAdminKey,
  setStoredAdminKey,
} from './api';

type TabId = 'overview' | 'members' | 'analytics' | 'audit' | 'pricing' | 'settings';

const lang = ref<'zh' | 'en'>('zh');
const theme = ref<'light' | 'dark'>(
  window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light',
);
const demo = ref<boolean>(getDemoFlag());
const activeTab = ref<TabId>('overview');
const adminKeyInput = ref<string>(getStoredAdminKey());
const authError = ref<string>('');
const authenticated = ref<boolean>(demo.value);
const viewerRole = ref<'admin' | 'member' | null>(demo.value ? 'admin' : null);

const overview = ref<any>(null);
const membersData = ref<any>(null);
const analyticsData = ref<any>(null);
const auditData = ref<any>(null);
const pricingData = ref<any>(null);
const settingsData = ref<any>(null);

// Admin interactive form states
const inviteName = ref('');
const inviteEmail = ref('');
const inviteShare = ref(16.67);
const createdInvite = ref<any>(null);

const priceForm = ref({
  model_id: '',
  pool_id: 'gemini' as 'gemini' | 'claude',
  input_per_m_usd: 2.0,
  cache_write_per_m_usd: 2.5,
  cache_read_per_m_usd: 0.2,
  output_per_m_usd: 12.0,
  pool_weight_multiplier: 1.0,
});

const alertForm = ref({
  provider: 'feishu' as 'feishu' | 'wecom' | 'dingtalk' | 'telegram' | 'discord',
  name: '',
  webhook_url: '',
  secret: '',
  low_quota_threshold_pct: 20,
});

const toast = ref('');
function notify(msg: string) {
  toast.value = msg;
  setTimeout(() => {
    if (toast.value === msg) toast.value = '';
  }, 3500);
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
        demoBadge: '演示模式',
        enterDemo: '预览 Demo',
        exitDemo: '退出 Demo',
        loginTitle: '登录 agy-family-dashboard',
        loginDesc: '使用 /afd open 免密短链进入，或输入管理员 AGYFD_ADMIN_KEY。',
        loginBtn: '验证管理员密钥',
      }
    : {
        overview: 'Overview',
        members: 'Members & Devices',
        analytics: 'Analytics & 24h',
        audit: 'Audit & Calibration',
        pricing: 'Pricing & Weights',
        settings: 'Settings & Alerts',
        demoBadge: 'DEMO',
        enterDemo: 'Try Demo',
        exitDemo: 'Exit Demo',
        loginTitle: 'Sign in to agy-family-dashboard',
        loginDesc: 'Open via `/afd open` magic link or enter your AGYFD_ADMIN_KEY.',
        loginBtn: 'Sign in as Admin',
      },
);

watch(
  theme,
  (val) => {
    document.documentElement.setAttribute('data-theme', val);
  },
  { immediate: true },
);

async function checkAuthAndLoad() {
  authError.value = '';
  if (demo.value) {
    authenticated.value = true;
    viewerRole.value = 'admin';
    await loadCurrentTab();
    return;
  }
  try {
    const me = await apiFetch<{ authenticated: boolean; role: 'admin' | 'member' | null }>(
      '/api/v1/auth/me',
      {},
      false,
    );
    authenticated.value = me.authenticated;
    viewerRole.value = me.role;
    if (me.authenticated) {
      await loadCurrentTab();
    }
  } catch (e: any) {
    authError.value = e.message;
  }
}

async function loginAdmin() {
  setStoredAdminKey(adminKeyInput.value.trim());
  await checkAuthAndLoad();
  if (!authenticated.value) {
    authError.value = lang.value === 'zh' ? '管理员密钥无效' : 'Invalid admin key';
  }
}

async function loadCurrentTab() {
  try {
    if (activeTab.value === 'overview') {
      overview.value = await apiFetch('/api/v1/dashboard/overview?window=7d', {}, demo.value);
    } else if (activeTab.value === 'members') {
      membersData.value = await apiFetch('/api/v1/dashboard/members', {}, demo.value);
    } else if (activeTab.value === 'analytics') {
      analyticsData.value = await apiFetch('/api/v1/dashboard/analytics?days=7', {}, demo.value);
    } else if (activeTab.value === 'audit') {
      auditData.value = await apiFetch('/api/v1/dashboard/audit', {}, demo.value);
    } else if (activeTab.value === 'pricing') {
      pricingData.value = await apiFetch('/api/v1/dashboard/pricing', {}, demo.value);
    } else if (activeTab.value === 'settings') {
      settingsData.value = await apiFetch('/api/v1/dashboard/settings', {}, demo.value);
    }
  } catch (e: any) {
    notify(`加载失败: ${e.message}`);
  }
}

watch(activeTab, () => {
  if (authenticated.value) loadCurrentTab();
});

function toggleDemo() {
  demo.value = !demo.value;
  const u = new URL(window.location.href);
  if (demo.value) u.searchParams.set('demo', '1');
  else u.searchParams.delete('demo');
  window.history.replaceState({}, '', u.toString());
  checkAuthAndLoad();
}

async function createInvite() {
  if (!inviteName.value || !inviteEmail.value) return;
  const res = await apiFetch(
    '/api/v1/admin/invites',
    {
      method: 'POST',
      body: JSON.stringify({
        display_name: inviteName.value,
        email: inviteEmail.value,
        fair_share_pct: Number(inviteShare.value),
      }),
    },
    false,
  );
  createdInvite.value = res;
  notify('已生成 15 分钟一次性入组命令');
  loadCurrentTab();
}

async function submitPricing() {
  if (!priceForm.value.model_id) return;
  const res = await apiFetch<{ recomputed_buckets: number }>(
    '/api/v1/admin/pricing',
    { method: 'POST', body: JSON.stringify(priceForm.value) },
    false,
  );
  notify(`已更新定价并重算 ${res.recomputed_buckets} 个历史 15m 桶`);
  loadCurrentTab();
}

async function triggerCalibrate() {
  const res = await apiFetch<{ new_audit_events: number; resolved_by_backfill: number }>(
    '/api/v1/admin/calibrate',
    { method: 'POST', body: '{}' },
    false,
  );
  notify(`校准完成：新增审计 ${res.new_audit_events} 条，补传自动销案 ${res.resolved_by_backfill} 条`);
  loadCurrentTab();
}

async function saveSettings() {
  if (!settingsData.value?.settings) return;
  await apiFetch(
    '/api/v1/admin/settings',
    { method: 'PUT', body: JSON.stringify(settingsData.value.settings) },
    false,
  );
  notify('系统规则已保存');
}

async function addAlertChannel() {
  if (!alertForm.value.name || !alertForm.value.webhook_url) return;
  await apiFetch('/api/v1/admin/alerts', { method: 'POST', body: JSON.stringify(alertForm.value) }, false);
  alertForm.value.name = '';
  alertForm.value.webhook_url = '';
  notify('通知通道已添加');
  loadCurrentTab();
}

const tokenStackOption = computed<echarts.EChartsOption>(() => {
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

const heatmapOption = computed<echarts.EChartsOption>(() => {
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
        <span v-if="demo" class="pill warn">{{ T.demoBadge }}</span>
      </div>

      <nav class="nav" v-if="authenticated">
        <button :class="{ active: activeTab === 'overview' }" @click="activeTab = 'overview'">{{ T.overview }}</button>
        <button :class="{ active: activeTab === 'members' }" @click="activeTab = 'members'">{{ T.members }}</button>
        <button :class="{ active: activeTab === 'analytics' }" @click="activeTab = 'analytics'">{{ T.analytics }}</button>
        <button :class="{ active: activeTab === 'audit' }" @click="activeTab = 'audit'">{{ T.audit }}</button>
        <button :class="{ active: activeTab === 'pricing' }" @click="activeTab = 'pricing'">{{ T.pricing }}</button>
        <button :class="{ active: activeTab === 'settings' }" @click="activeTab = 'settings'">{{ T.settings }}</button>
      </nav>

      <div class="actions">
        <button class="btn" @click="toggleDemo">{{ demo ? T.exitDemo : T.enterDemo }}</button>
        <button class="btn" @click="lang = lang === 'zh' ? 'en' : 'zh'">{{ lang === 'zh' ? 'EN' : '中' }}</button>
        <button class="btn" @click="theme = theme === 'dark' ? 'light' : 'dark'">
          {{ theme === 'dark' ? '☀' : '☾' }}
        </button>
      </div>
    </header>

    <main class="container">
      <div v-if="toast" class="card" style="border-color: var(--accent); padding: 10px 16px;">
        {{ toast }}
      </div>

      <!-- Unauthenticated Gate -->
      <div v-if="!authenticated" class="card" style="max-width: 460px; margin: 48px auto; width: 100%;">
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
          <button class="btn" @click="toggleDemo">{{ T.enterDemo }} (?demo=1)</button>
        </div>
      </div>

      <!-- 1. Overview -->
      <template v-else-if="activeTab === 'overview' && overview">
        <section class="grid-4">
          <div class="card" v-for="p in overview.pools" :key="p.pool_id">
            <div class="card-title">
              <span class="mono">{{ p.pool_id }}</span>
              <span v-if="p.is_disabled" class="pill danger">周池锁定</span>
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
              <span>重置: <strong class="mono">{{ formatCountdown(p.reset_at) }}</strong></span>
              <span v-if="p.eta_empty_seconds">燃尽预计: <strong class="mono">{{ Math.round(p.eta_empty_seconds / 3600) }}h</strong></span>
            </div>
          </div>
        </section>

        <section class="grid-4">
          <div class="card">
            <div class="muted">本周期等效 API 总额</div>
            <div class="mono" style="font-size: 26px; font-weight: 700;">${{ overview.total_cost_usd }}</div>
          </div>
          <div class="card">
            <div class="muted">Prompt Cache 节省率</div>
            <div class="mono" style="font-size: 26px; font-weight: 700; color: var(--ok);">{{ overview.cache_savings_pct }}%</div>
          </div>
          <div class="card">
            <div class="muted">未归因幽灵差值</div>
            <div class="mono" style="font-size: 26px; font-weight: 700;" :style="{ color: overview.ghost_gap_pct > 5 ? 'var(--warn)' : 'var(--text)' }">
              {{ overview.ghost_gap_pct }}%
            </div>
          </div>
          <div class="card">
            <div class="muted">成员人数</div>
            <div class="mono" style="font-size: 26px; font-weight: 700;">{{ overview.members.length }}</div>
          </div>
        </section>

        <section class="card">
          <h3 class="card-title">
            <span>成员校准后占池比例（含公平份额虚线）</span>
            <span class="muted">已按模型扣池倍率校准</span>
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
        <section v-if="viewerRole === 'admin' && !demo" class="card">
          <h3 class="card-title">邀请成员 / 生成一次性设备（含 SSH Host）绑定命令</h3>
          <div class="form-row">
            <input v-model="inviteName" placeholder="成员昵称 (如 Alice)" />
            <input v-model="inviteEmail" placeholder="家庭组 Gmail (服务端仅存加盐 HMAC)" style="min-width: 240px;" />
            <input v-model.number="inviteShare" type="number" step="0.5" style="width: 100px;" />
            <button class="btn btn-primary" @click="createInvite">生成 15 分钟一次性邀请</button>
          </div>
          <div v-if="createdInvite" style="margin-top: 12px; display: flex; flex-direction: column; gap: 8px;">
            <div class="muted">macOS / Linux / App SSH Host 一行入组：</div>
            <div class="code-block mono">{{ createdInvite.unix_install_cmd }}</div>
            <div class="muted">Windows PowerShell：</div>
            <div class="code-block mono">{{ createdInvite.windows_install_cmd }}</div>
          </div>
        </section>

        <section class="grid-2">
          <div class="card" v-for="m in membersData.members" :key="m.id">
            <div class="card-title">
              <span>{{ m.display_name }}</span>
              <span class="pill" :class="m.status === 'active' ? 'ok' : 'warn'">
                份额 {{ m.fair_share_pct }}% · {{ m.status }}
              </span>
            </div>
            <table>
              <thead>
                <tr>
                  <th>设备名</th>
                  <th>平台</th>
                  <th>账号模式</th>
                  <th>Hooks</th>
                  <th>最近心跳</th>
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
                </tr>
                <tr v-if="!m.devices?.length">
                  <td colspan="5" class="muted">尚未绑定设备</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </template>

      <!-- 3. Analytics -->
      <template v-else-if="activeTab === 'analytics' && analyticsData">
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
            <button v-if="viewerRole === 'admin' && !demo" class="btn btn-primary" @click="triggerCalibrate">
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

        <section v-if="viewerRole === 'admin' && !demo" class="card">
          <h3 class="card-title">新增 / 更新模型价格与扣池倍率（自动重算历史账本）</h3>
          <div class="form-row">
            <input v-model="priceForm.model_id" placeholder="model_id (如 gemini-4-argon)" />
            <select v-model="priceForm.pool_id">
              <option value="gemini">gemini</option>
              <option value="claude">claude</option>
            </select>
            <input v-model.number="priceForm.input_per_m_usd" type="number" step="0.1" placeholder="In $/1M" style="width: 95px;" />
            <input v-model.number="priceForm.cache_read_per_m_usd" type="number" step="0.05" placeholder="CacheR $/1M" style="width: 110px;" />
            <input v-model.number="priceForm.output_per_m_usd" type="number" step="0.5" placeholder="Out $/1M" style="width: 95px;" />
            <input v-model.number="priceForm.pool_weight_multiplier" type="number" step="0.1" placeholder="倍率" style="width: 85px;" />
            <button class="btn btn-primary" @click="submitPricing">保存并重算历史</button>
          </div>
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
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in pricingData.rules" :key="`${r.model_id}-${r.effective_from}`">
                <td class="mono">{{ r.model_id }}</td>
                <td><span class="pill">{{ r.pool_id }}</span></td>
                <td class="mono">${{ (r.input_per_m_micro_usd / 1e6).toFixed(2) }} / ${{ (r.output_per_m_micro_usd / 1e6).toFixed(2) }}</td>
                <td class="mono">${{ (r.input_gt200k_per_m_micro_usd / 1e6).toFixed(2) }} / ${{ (r.output_gt200k_per_m_micro_usd / 1e6).toFixed(2) }}</td>
                <td class="mono"><strong>{{ r.pool_weight_multiplier }}x</strong></td>
              </tr>
            </tbody>
          </table>
        </section>
      </template>

      <!-- 6. Settings & Alerts -->
      <template v-else-if="activeTab === 'settings' && settingsData">
        <section class="card">
          <h3 class="card-title">系统规则与客户端门禁</h3>
          <div class="form-row">
            <label class="muted">最低客户端版本 (HTTP 426):</label>
            <input v-model="settingsData.settings.min_client_version" style="width: 110px;" />
            <label class="muted">预算护栏模式:</label>
            <select v-model="settingsData.settings.guardrail_mode">
              <option value="enforce">三级软锁生效 (enforce)</option>
              <option value="observe_only">仅观测提醒 (observe_only)</option>
            </select>
            <label class="muted">未知账号策略:</label>
            <select v-model="settingsData.settings.unknown_account_policy">
              <option value="family">默认记入家庭组 (family)</option>
              <option value="exempt">默认免计 (exempt)</option>
            </select>
            <button v-if="viewerRole === 'admin' && !demo" class="btn btn-primary" @click="saveSettings">保存配置</button>
          </div>
        </section>

        <section v-if="viewerRole === 'admin' && !demo" class="card">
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
            <input v-model="alertForm.secret" placeholder="Secret / TG chat_id (可选)" />
            <button class="btn btn-primary" @click="addAlertChannel">添加通道</button>
          </div>
          <table>
            <thead>
              <tr><th>名称</th><th>平台</th><th>低余量阈值</th><th>状态</th></tr>
            </thead>
            <tbody>
              <tr v-for="a in settingsData.alerts" :key="a.id">
                <td>{{ a.name }}</td>
                <td><span class="pill">{{ a.provider }}</span></td>
                <td class="mono">{{ a.low_quota_threshold_pct }}%</td>
                <td><span class="pill ok">{{ a.enabled ? 'enabled' : 'disabled' }}</span></td>
              </tr>
              <tr v-if="!settingsData.alerts?.length">
                <td colspan="4" class="muted">尚未配置通知渠道。</td>
              </tr>
            </tbody>
          </table>
        </section>
      </template>
    </main>
  </div>
</template>
