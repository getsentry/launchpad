import ReactECharts from 'echarts-for-react';
import React from 'react';
import type { EChartsTreemapData, TreemapElement } from '../types/treemap';
import { TreemapType } from '../types/treemap';
import type { FileAnalysisReport } from '../utils/dataConverter';

interface TreemapVisualizationProps {
  data: FileAnalysisReport;
  sizeMode: 'install' | 'download';
}

// Sentry color constants, see: https://develop.sentry.dev/frontend/component-library/
const COLORS = {
  // Base colors
  gray900: '#0F0C13',
  gray700: '#1E1825',
  gray500: '#2D2435',
  gray300: '#4A3B57',
  gray200: '#ddd',
  gray100: 'hsla(270, 20%, 50%, 0.5)',

  border: 'hsla(0, 0.00%, 0.00%, 0.8)',
  shadow: 'hsla(0, 0.00%, 0.00%, 0.4)',
  purple: 'hsla(252, 85%, 60%, 0.7)',
  indigo: 'hsla(265, 71%, 43%, 0.7)',
  pink: 'hsla(324, 91%, 59%, 0.7)',
  salmon: 'hsla(2, 95%, 71%, 0.7)',
  orange: 'hsla(33, 100%, 61%, 0.7)',
  kiwi: 'hsla(69, 80%, 40%, 0.60)',
  cyan: 'hsla(192, 100%, 50%, 0.5)',
  red: 'hsla(0, 85%, 55%, 0.9)',

  white: '#FFFFFF',
} as const;

const TYPE_COLORS: Record<TreemapType, string> = {
  // File Types
  [TreemapType.FILES]: COLORS.gray100,
  [TreemapType.EXECUTABLES]: COLORS.gray100,
  [TreemapType.RESOURCES]: COLORS.gray100,
  [TreemapType.ASSETS]: COLORS.gray100,

  // Platform Assets
  [TreemapType.MANIFESTS]: COLORS.cyan,
  [TreemapType.SIGNATURES]: COLORS.cyan,
  [TreemapType.FONTS]: COLORS.cyan,

  // iOS Specific
  [TreemapType.FRAMEWORKS]: COLORS.pink,
  [TreemapType.EXTENSIONS]: COLORS.pink,
  [TreemapType.PLISTS]: COLORS.pink,
  [TreemapType.DYLD]: COLORS.pink,
  [TreemapType.MACHO]: COLORS.pink,
  [TreemapType.FUNCTION_STARTS]: COLORS.pink,
  [TreemapType.CODE_SIGNATURE]: COLORS.pink,

  // Android Specific
  [TreemapType.DEX]: COLORS.kiwi,
  [TreemapType.NATIVE_LIBRARIES]: COLORS.kiwi,
  [TreemapType.COMPILED_RESOURCES]: COLORS.kiwi,

  // Binary Analysis
  [TreemapType.MODULES]: COLORS.cyan,
  [TreemapType.CLASSES]: COLORS.cyan,
  [TreemapType.METHODS]: COLORS.cyan,
  [TreemapType.STRINGS]: COLORS.cyan,
  [TreemapType.SYMBOLS]: COLORS.cyan,
  [TreemapType.BINARY]: COLORS.cyan,
  [TreemapType.EXTERNAL_METHODS]: COLORS.cyan,

  // Container images
  [TreemapType.LAYERS]: COLORS.indigo,
  [TreemapType.WASTED]: COLORS.red,

  // Catch-all
  [TreemapType.OTHER]: COLORS.purple,
  [TreemapType.UNMAPPED]: COLORS.purple,
};

function formatBytes(bytes: number, usesSiUnits: boolean): string {
  if (bytes === 0) return '0 Bytes';
  const k = usesSiUnits ? 1000 : 1024;
  const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function convertToEChartsData(
  element: TreemapElement,
  sizeMode: 'install' | 'download'
): EChartsTreemapData {
  // TreemapElement only has a single size field - the sizeMode doesn't affect individual elements
  const size = element.size;
  // Get border color with fallbacks for safety
  const borderColor = (element.type && TYPE_COLORS[element.type]) || TYPE_COLORS[TreemapType.OTHER];

  // Use a very transparent version of the border color for the fill to avoid white background
  // Convert the border color to a more transparent version (fallback to gray if conversion fails)
  const fillColor = borderColor ? borderColor.replace(/,\s*[\d.]+\)$/, ', 0.1)') : COLORS.gray100;

  const data: EChartsTreemapData = {
    name: element.name,
    value: size,
    path: element.path,
    itemStyle: {
      color: fillColor,
      borderColor: borderColor,
      borderWidth: 6,
      gapWidth: 2, // Base gap width
    },
    label: {
      fontSize: 12,
      fontWeight: 'bold',
      color: COLORS.white,
      fontFamily: 'Rubik',
      padding: 0,
      textShadowBlur: 2,
      textShadowColor: COLORS.shadow,
      textShadowOffsetY: .5,
    },
    upperLabel: {
      show: true,
      color: COLORS.white,
      backgroundColor: 'transparent',
      height: 24,
      fontSize: 12,
      fontWeight: 'bold',
      borderRadius: [2, 2, 0, 0],
      fontFamily: 'Rubik',
      padding: 0,
      textShadowBlur: 2,
      textShadowColor: COLORS.shadow,
      textShadowOffsetY: .5,
    },
  };

  // Recursively process children if they exist
  if (element.children && element.children.length > 0) {
    data.children = element.children.map(child => convertToEChartsData(child, sizeMode));
  }

  return data;
}

export const TreemapVisualization: React.FC<TreemapVisualizationProps> = ({
  data,
  sizeMode
}) => {
  const treemapData = data.treemap;
  const chartData = convertToEChartsData(treemapData.root, sizeMode);
  const totalSize = sizeMode === 'install' ? data.install_size : data.download_size;

  const option = {
    tooltip: {
      trigger: 'item',
      borderWidth: 0,
      backgroundColor: COLORS.white,
      hideDelay: 0,
      transitionDuration: 0,
      padding: 12,
      extraCssText: 'border-radius: 6px;',
      textStyle: {
        color: COLORS.gray500,
        fontFamily: 'Rubik',
      },
      formatter: function (info: { name: string; value: number; data?: EChartsTreemapData }) {
        const value = info.value;
        const percent = ((value / totalSize) * 100).toFixed(2);
        const path = info.data?.path;

        return `
          <div>
            <div style="display: flex; align-items: center; font-size: 12px; font-family: Rubik; font-weight: bold; line-height: 1;">
              <div style="width: 8px; height: 8px; border-radius: 50%; background-color: ${info.data?.itemStyle?.borderColor || COLORS.gray300}; margin-right: 4px;"></div>
              <span style="color: ${COLORS.gray300}">Category Name</span>
            </div>
            <div style="font-family: Rubik; line-height: 1;">
              <p style="font-size: 14px; font-weight: bold; margin-bottom: -2px;">${info.name}</p>
              ${path ? `<p style="font-size: 12px; margin-bottom: -4px;">${path}</p>` : ''}
              <p style="font-size: 12px; margin-bottom: -4px;">Size: ${formatBytes(value, data.use_si_units)}</p>
              <p style="font-size: 12px;">Percentage: ${percent}%</p>
            </div>
          </div>
        `;
      },
    },
    series: [
      {
        name: 'Size Analysis',
        type: 'treemap',
        animationEasing: 'quarticOut',
        animationDuration: 300,
        height: `100%`,
        width: `100%`,
        top: '22',

        // Hide breadcrumb nav for now
        breadcrumb: {
          show: true, // Intentionally back on for debugging
          left: '0',
          top: '0',
          emphasis: {
            itemStyle: {
              color: COLORS.white,
              textStyle: {
                fontSize: 12,
                fontWeight: 'bold',
                fontFamily: 'Rubik',
                color: COLORS.gray500,
              },
            },
          },
          itemStyle: {
            textStyle: {
              fontSize: 12,
              fontWeight: 'bold',
              fontFamily: 'Rubik',
              color: COLORS.white,
            },
          },
        },
        zoomToNodeRatio: 0.1,
        visibleMin: 300,

        // Customize styles for each level
        levels: [
          {
            itemStyle: {
              gapWidth: 6,
              borderRadius: 6,
            },
            colorSaturation: [0.3, 0.5],
          },
          {
            itemStyle: {
              borderRadius: 6,
            },
            colorSaturation: [0.4, 0.6],
          },
          {
            itemStyle: {
              borderRadius: 4,
            },
            colorSaturation: [0.4, 0.6],
          },
          {
            itemStyle: {
              borderRadius: 2,
            },
            colorSaturation: [0.4, 0.6],
          },
          {
            itemStyle: {
              borderRadius: 1,
            },
            colorSaturation: [0.4, 0.6],
          },
        ],
        data: chartData.children || [chartData],
      },
    ],
    visualMap: {
      show: false,
      type: 'continuous',
      dimension: 1,
      min: 0,
      max: 1000, // calculate or hardcode
      inRange: {
        colorSaturation: [0.1, 1]
      },
      seriesIndex: 0
    }
  };

  return (
    <div style={{ width: '100%', height: '600px' }}>
      <ReactECharts
        option={option}
        style={{ height: '100%', width: '100%' }}
        opts={{ renderer: 'canvas' }}
      />
    </div>
  );
};

export default TreemapVisualization;
