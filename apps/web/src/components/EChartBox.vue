<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import * as echarts from 'echarts';

const props = defineProps<{
  option: echarts.EChartsOption;
  theme?: 'light' | 'dark';
}>();

const el = ref<HTMLDivElement | null>(null);
let chart: echarts.ECharts | null = null;

function render() {
  if (!el.value) return;
  if (chart) chart.dispose();
  chart = echarts.init(el.value, props.theme === 'dark' ? 'dark' : undefined);
  chart.setOption({ backgroundColor: 'transparent', ...props.option });
}

const onResize = () => chart?.resize();

onMounted(() => {
  render();
  window.addEventListener('resize', onResize);
});

watch(() => [props.option, props.theme], render, { deep: true });

onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize);
  chart?.dispose();
});
</script>

<template>
  <div ref="el" class="chart-box"></div>
</template>
