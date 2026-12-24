import { Component, type ErrorInfo, type ReactNode } from 'react'
import { Link } from 'react-router-dom'

type Props = { children: ReactNode }
type State = { error: Error | null }

export default class AppErrorBoundary extends Component<Props, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Txt2Pcap Studio 页面加载失败', error, info)
  }

  render() {
    if (!this.state.error) return this.props.children
    return (
      <div className="page error-page" role="alert">
        <section className="panel panel-body stack">
          <h1>页面加载失败</h1>
          <p>当前页面模块没有成功加载。可以刷新资源后重试，或者返回工作台继续使用其他功能。</p>
          <p className="muted mono">{this.state.error.message || 'UNKNOWN_CHUNK_ERROR'}</p>
          <div className="row">
            <button type="button" className="btn primary" onClick={() => window.location.reload()}>
              重新加载
            </button>
            <Link className="btn" to="/">
              返回工作台
            </Link>
          </div>
        </section>
      </div>
    )
  }
}
