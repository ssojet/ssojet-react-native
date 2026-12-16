import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  // Hermes and JavaScriptCore on React Native 0.74+ run ES2020 with BigInt.
  target: 'es2020',
  platform: 'neutral',
  external: [
    'react',
    'react/jsx-runtime',
    'react-native',
    'expo-crypto',
    'expo-secure-store',
    'expo-web-browser',
  ],
  minify: false,
})
