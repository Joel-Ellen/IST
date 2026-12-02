import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { readFileSync } from 'node:fs';

const localTlsPfx = process.env.AEGIS_DEV_TLS_PFX;

// 北向 API 前缀见 config/settings.yaml: api.prefix（附录 D）
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    https: localTlsPfx ? {
      pfx: readFileSync(localTlsPfx),
      passphrase: process.env.AEGIS_DEV_TLS_PASSPHRASE,
    } : undefined,
    proxy: {
      '/api': { target: process.env.AEGIS_DEV_API_TARGET ?? 'http://127.0.0.1:8080', changeOrigin: false, xfwd: Boolean(localTlsPfx) },
      '/health': { target: process.env.AEGIS_DEV_API_TARGET ?? 'http://127.0.0.1:8080', changeOrigin: false },
    },
  },
  build: {
    outDir: 'dist',
    // 默认不产出 sourcemap：完整源码映射会把后端接口路径、权限键名与内部逻辑
    // 一并交给任何能打开控制台的人。排障时用 AEGIS_BUILD_SOURCEMAP=1 单独构建。
    sourcemap: process.env.AEGIS_BUILD_SOURCEMAP === '1',
    // 刻意不配置 manualChunks：实测把 antd 整体吊成一个 chunk 会把首屏必需体积
    // 从 756 KB 抬到 1268 KB（路由里用不到的组件也被提前加载）。
    // Vite 默认的按可达性拆分已经更优，只有出现重复打包时才需要介入。
  },
});
