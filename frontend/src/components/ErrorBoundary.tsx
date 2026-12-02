import { Component, type ErrorInfo, type ReactNode } from 'react';
import { Button } from 'antd';

export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('页面渲染失败', error, info.componentStack);
  }

  render() {
    if (this.state.failed) {
      return (
        <div className="fatal-state">
          <strong>页面渲染失败</strong>
          <p>该页面无法渲染，其他功能不受影响：切换到左侧其他菜单即可继续使用。若本页持续失败，请刷新或联系平台管理员并附上当前页面地址。</p>
          <Button type="primary" onClick={() => window.location.reload()}>重新加载</Button>
        </div>
      );
    }
    return this.props.children;
  }
}
