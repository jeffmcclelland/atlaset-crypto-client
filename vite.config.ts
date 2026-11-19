import { defineConfig } from 'vite'

export default defineConfig({
  build: {
    lib: {
      entry: {
        index: 'src/index.ts',
        'legacy-migration': 'src/legacyMigration.ts',
      },
      formats: ['es'],
      fileName: (_format, entryName) => `${entryName}.js`,
    },
    rollupOptions: {
      external: [
        '@scure/base',
        '@scure/bip39',
        '@scure/bip39/wordlists/english.js',
        '@serenity-kit/opaque',
        'libsodium-wrappers-sumo',
        'shamir-secret-sharing',
      ],
    },
    sourcemap: true,
  },
})
