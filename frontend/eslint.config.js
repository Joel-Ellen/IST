import js from '@eslint/js';
import globals from 'globals';
import reactHooks from 'eslint-plugin-react-hooks';
import tseslint from 'typescript-eslint';

// 只挑会真正引发 bug 的规则：tsc 已经覆盖类型问题，这里补的是类型系统看不见的部分
// （hooks 依赖、在渲染期做副作用等）。不做风格检查，避免与既有代码大面积冲突。
export default tseslint.config(
  { ignores: ['dist/**', 'node_modules/**'] },
  {
    files: ['src/**/*.{ts,tsx}'],
    extends: [js.configs.recommended, ...tseslint.configs.recommended],
    languageOptions: {
      ecmaVersion: 2022,
      globals: globals.browser,
    },
    plugins: { 'react-hooks': reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // 这两条来自 React Compiler 的静态分析，假设项目启用了编译器优化：
      //   set-state-in-effect        —— 会误报「挂载时拉数据」这一本项目的主要数据获取模式（14 处）
      //   preserve-manual-memoization —— 未启用 React Compiler 时无意义
      // 保留 refs / exhaustive-deps / rules-of-hooks：它们在本仓库确实抓到过真问题。
      'react-hooks/set-state-in-effect': 'off',
      'react-hooks/preserve-manual-memoization': 'off',
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
    },
  },
);
