<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import * as echarts from 'echarts';

const props = defineProps<{
  option: echarts.EChartsOption;
  theme?: 'light' | 'dark';
}>();

const el = ref<HTMLDivElement | null>(null);
let chart: echarts.ECharts | null = null;

function initChart() {
  if (!el.value) return;
  if (chart) chart.dispose();
  chart = echarts.init(el.value, props.theme === 'dark' ? 'dark' : undefined);
  chart.setOption({ backgroundColor: 'transparent', ...props.option });
}

function updateOption() {
  if (!chart) {
    initChart();
    return;
  }
  chart.setOption({ backgroundColor: 'transparent', ...props.option }, { notMerge: true });
}

const onResize = () => chart?.resize();

onMounted(() => {
  initChart();
  window.addEventListener('resize', onResize);
});

watch(() => props.theme, initChart);
watch(() => props.option, updateOption, { deep: true });

onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize);
  chart?.dispose();
});
</script>

<template>
  <div ref="el" class="chart-box"></div>
</template>
