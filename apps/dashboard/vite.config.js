import { fileURLToPath } from 'node:url';
import { loadEnv } from 'vite';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

const dashboardRoot = fileURLToPath(new URL('.', import.meta.url));
const publicEnvKeys = [
  'VITE_API_URL',
  'VITE_ENVIRONMENT',
  'VITE_ONBOARDING_GUIDED_IMPORT_STEPS',
];

const publicEnvironment = {
  name: 'tokentimer-public-env',
  config(_config, { mode }) {
    const env = loadEnv(mode, dashboardRoot, publicEnvKeys);
    return {
      envPrefix: [],
      define: Object.fromEntries(
        publicEnvKeys
          .filter(key => Object.hasOwn(env, key))
          .map(key => [`import.meta.env.${key}`, JSON.stringify(env[key])])
      ),
    };
  },
};

export default defineConfig({
  plugins: [react(), publicEnvironment],
  resolve: {
    dedupe: ['react', 'react-dom', '@emotion/react', '@emotion/styled'],
  },
  esbuild: {
    drop: ['console', 'debugger'],
    legalComments: 'none',
    keepNames: false,
  },
  build: {
    chunkSizeWarningLimit: 500,
    sourcemap: false,
    // ES2022 eliminates most polyfills (class transforms, Math.trunc, etc.)
    target: 'es2022',
    modulePreload: {
      polyfill: false,
    },
    cssCodeSplit: true,
    rollupOptions: {
      output: {
        // Enable code splitting for lazy-loaded pages
        manualChunks: {
          // Core vendor libs that rarely change (good cache hits)
          'vendor-react': ['react', 'react-dom', 'react-router'],
          'vendor-chakra': [
            '@chakra-ui/react',
            '@emotion/react',
            '@emotion/styled',
            'framer-motion',
          ],
          // Tour only needed post-login
          'vendor-tour': ['react-joyride'],
        },
      },
    },
  },
  server: {
    host: 'localhost',
    port: 5173,
    strictPort: true,
    cors: false,
    allowedHosts: [],
    fs: { strict: true, allow: [dashboardRoot] },
  },
  preview: {
    host: 'localhost',
    port: 5173,
    strictPort: true,
  },
  optimizeDeps: {
    include: [
      '@emotion/react',
      '@emotion/styled',
      '@chakra-ui/react',
      '@chakra-ui/theme',
    ],
  },
  test: {
    environment: 'jsdom',
    setupFiles: './vitest.setup.js',
    globals: true,
    // TokenDetailModal / CertificateDetailsModal are large Chakra trees; under
    // parallel V8 coverage instrumentation they intermittently fail to load
    // (worker OOM / transform hang) and swing the frontend coverage floor.
    // Serialize file execution whenever --coverage is on the argv.
    ...(process.argv.includes('--coverage')
      ? { fileParallelism: false, maxWorkers: 2, testTimeout: 15000 }
      : {}),
    coverage: {
      provider: 'v8',
      reporter: ['text', 'lcov', 'html'],
      reportsDirectory: './coverage',
      // No coverage.include: Vitest 4 reports only files loaded by the unit suite.
      // A broad include forces App.jsx and other monoliths (0% hit) into the
      // denominator and fails the CI gate after the v8 remapping upgrade.
      exclude: ['src/**/*.test.{js,jsx}', 'src/main.jsx'],
    },
  },
});
