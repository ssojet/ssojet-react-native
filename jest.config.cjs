/** @type {import('jest').Config} */
module.exports = {
  preset: '@react-native/jest-preset',
  testMatch: ['<rootDir>/test/**/*.test.{ts,tsx}'],
  setupFilesAfterEnv: ['<rootDir>/test/setup.ts'],
  // The native modules are replaced by test doubles (see test/mocks).
  moduleNameMapper: {
    // Sources import './x.js' (ESM style); jest resolves the .ts file.
    '^(\\.{1,2}/.*)\\.js$': '$1',
    '^expo-crypto$': '<rootDir>/test/mocks/expo-crypto.ts',
    '^expo-secure-store$': '<rootDir>/test/mocks/expo-secure-store.ts',
    '^expo-web-browser$': '<rootDir>/test/mocks/expo-web-browser.ts',
  },
  transformIgnorePatterns: [
    'node_modules/(?!(\\.pnpm/[^/]+/node_modules/)?((jest-)?react-native|@react-native(-community)?|expo(nent)?|@expo(nent)?/.*|expo-.*)/)',
  ],
  collectCoverageFrom: ['src/**/*.{ts,tsx}'],
}
