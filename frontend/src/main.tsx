import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { App as AntdApp, ConfigProvider } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import App from './App';
import './app.css';

// 调色板以 app.css 的 :root 为唯一真相源：这里把变量读回来喂给 antd，
// 避免同一套色值在 CSS 与 ConfigProvider 各写一遍、改一处漏一处。
// CSS 在模块体执行前已注入（dev）或已随 <link> 阻塞加载完成（build），读取是可靠的。
function cssVar(name: string, fallback: string): string {
  const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return value || fallback;
}

ReactDOM.createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    <ConfigProvider
      locale={zhCN}
      wave={{ disabled: true }}
      button={{ autoInsertSpace: false }}
      theme={{
        token: {
          colorPrimary: cssVar('--primary', '#2563eb'),
          colorInfo: cssVar('--primary', '#2563eb'),
          colorSuccess: cssVar('--success', '#15803d'),
          colorWarning: cssVar('--warning', '#b45309'),
          colorError: cssVar('--danger', '#b91c1c'),
          colorText: cssVar('--ink', '#0f172a'),
          colorTextSecondary: cssVar('--muted', '#64748b'),
          colorTextTertiary: cssVar('--muted-2', '#94a3b8'),
          colorBorder: cssVar('--line', '#e2e8f0'),
          colorBorderSecondary: cssVar('--line-soft', '#edf1f5'),
          colorBgLayout: cssVar('--bg', '#f4f6f9'),
          colorFillSecondary: cssVar('--neutral-bg', '#f1f5f9'),
          borderRadius: 6,
          borderRadiusLG: 8,
          controlHeight: 32,
          fontSize: 12,
          fontFamily: cssVar('--sans', '"Segoe UI", "PingFang SC", "Microsoft YaHei", "Noto Sans SC", system-ui, sans-serif'),
        },
        components: {
          Button: {
            primaryShadow: 'none',
            defaultShadow: 'none',
            dangerShadow: 'none',
            fontWeight: 500,
          },
          Table: {
            headerBg: '#f8fafc',
            headerColor: '#64748b',
            headerSplitColor: '#e2e8f0',
            rowHoverBg: '#f8fafc',
            cellPaddingBlock: 10,
            cellPaddingInline: 12,
            fontSize: 12,
          },
          Tabs: {
            itemColor: '#64748b',
            itemSelectedColor: '#0f172a',
            itemHoverColor: '#0f172a',
            inkBarColor: '#2563eb',
          },
          Segmented: {
            itemSelectedBg: '#ffffff',
            trackBg: '#f1f5f9',
          },
          Drawer: {
            paddingLG: 20,
          },
          Descriptions: {
            labelBg: '#f8fafc',
          },
          Card: {
            paddingLG: 16,
          },
          Alert: {
            borderRadiusLG: 6,
          },
        },
      }}
    >
      <AntdApp>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </AntdApp>
    </ConfigProvider>
  </React.StrictMode>,
);
