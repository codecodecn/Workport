import { defineConfig, presetWind3 } from 'unocss'

export default defineConfig({
  presets: [presetWind3()],
  theme: {
    fontFamily: {
      sans: [
        'Inter',
        '-apple-system',
        'BlinkMacSystemFont',
        'PingFang SC',
        'Microsoft YaHei',
        'sans-serif',
      ],
      mono: ['JetBrains Mono', 'SF Mono', 'Menlo', 'monospace'],
    },
    colors: {
      paper: {
        50: '#FCFCFB',
        100: '#F7F6F3',
        200: '#EFECE6',
        300: '#E5E2DA',
      },
      ink: {
        900: '#18181B',
        700: '#3F3F46',
        500: '#71717A',
        400: '#A1A1AA',
      },
    },
  },
})
