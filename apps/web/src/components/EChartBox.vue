<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { BarChart } from 'echarts/charts';
import {
  GridComponent,
  LegendComponent,
  TooltipComponent,
} from 'echarts/components';
import type { EChartsCoreOption } from 'echarts/core';
import { init, use } from 'echarts/core';
import { CanvasRenderer } from 'echarts/renderers';

use([BarChart, GridComponent, LegendComponent, TooltipComponent, CanvasRenderer]);

const props = defineProps<{
  option: EChartsCoreOption;
  theme?: 'light' | 'dark';
}>();

const el = ref<HTMLDivElement | null>(null);
let chart: ReturnType<typeof init> | null = null;
let observer: ResizeObserver | null = null;

function initChart() {
  if (!el.value) return;
  if (chart) chart.dispose();
  chart = init(el.value, props.theme === 'dark' ? 'dark' : undefined);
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
  if (typeof ResizeObserver !== 'undefined' && el.value) {
    observer = new ResizeObserver(() => chart?.resize());
    observer.observe(el.value);
  }
});

watch(() => props.theme, initChart);
// Options are replaced wholesale on each data load, so a shallow watch is sufficient and
// avoids re-rendering the whole chart on every nested mutation.
watch(() => props.option, updateOption);

onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize);
  observer?.disconnect();
  observer = null;
  chart?.dispose();
});
</script>

<template>
  <div ref="el" class="chart-box"></div>
</template>
