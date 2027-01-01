import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Link, useNavigate } from 'react-router-dom'
import { Pencil } from 'lucide-react'
import { ApiError, request } from './api'
import { Failure, Modal } from './ui'
import type { Scenario } from './model'
import { makeDraftLink } from './handoff'

interface Result {
  scenario: Scenario
  changes: string[]
  flow: number
  sha256: string
}
interface Source {
  projectId: string
  taskId: string
  flow?: number
  sha256?: string | null
  label?: string
}
export function Rebuild({ projectId, taskId, flow, sha256, label = '编辑会话副本' }: Source) {
  const [open, setOpen] = useState(false)
  const [mode, setMode] = useState('clean')
  const navigate = useNavigate()
  const rebuild = useMutation({
    gcTime: 0,
    mutationFn: async () => {
      let id = flow,
        digest = sha256
      if (!id || !digest) {
        const pick = await request<{ left: { sha256: string; selected: { id: number } | null } }>(
          '/analysis?left=' + taskId + '&project_id=' + encodeURIComponent(projectId),
        )
        if (!id && !pick.left.selected)
          throw new ApiError('此文件包含多条会话，请先在「会话与对比」中选择一条。', 'MULTIPLE')
        id = id || pick.left.selected?.id
        digest = pick.left.sha256
      }
      return request<Result>('/tasks/' + taskId + '/rebuild', {
        method: 'POST',
        body: JSON.stringify({
          project_id: projectId,
          sha256: digest,
          flow: id,
          sanitize: mode !== 'original',
          anonymize: mode === 'sample',
        }),
      })
    },
  })
  const result = rebuild.data
  return (
    <>
      <button
        className="btn small"
        type="button"
        onClick={() => {
          rebuild.reset()
          setMode('clean')
          setOpen(true)
        }}
      >
        <Pencil />
        {label}
      </button>
      {open && (
        <Modal
          title="从原包生成可编辑副本"
          close={() => {
            rebuild.reset()
            setOpen(false)
          }}
        >
          <div className="stack">
            <p>
              适用于完整的单轮明文 HTTP、普通 TCP 或一组 UDP
              请求和响应。重新构造时会重算握手、时间、分段、长度与校验和。原始抓包保持不变。
            </p>
            <label className="field">
              带入内容
              <select
                aria-label="带入内容"
                value={mode}
                disabled={rebuild.isPending}
                onChange={(e) => {
                  setMode(e.target.value)
                  rebuild.reset()
                }}
              >
                <option value="clean">移除常见凭据、Cookie 和查询串</option>
                <option value="sample">示例副本 · 替换地址、端口、路径并移除正文</option>
                <option value="original">保留原始内容 · 仅供本机检查</option>
              </select>
            </label>
            <p className="scope-note">
              无法保证找出全部敏感信息。载入后先核对首部和正文，生成新文件时会保存配置。敏感内容请勿对外分享。
            </p>
            <Failure error={rebuild.error} />
            {rebuild.error instanceof ApiError && rebuild.error.code === 'MULTIPLE' && (
              <Link className="link" to={'/analysis?task=' + taskId}>
                选择会话
              </Link>
            )}
            {result && (
              <div className="draft-entry">
                <strong>
                  {result.scenario.protocol.toUpperCase()} · 会话 {result.flow}
                </strong>
                <p className="mono">
                  {result.scenario.client_ip} → {result.scenario.server_ip}
                </p>
                {result.changes.map((change) => (
                  <div className="muted" key={change}>
                    {change}
                  </div>
                ))}
                <p>已检查可构造性，尚未新建任务。</p>
              </div>
            )}
            <div className="row end">
              <button type="button" className="btn" onClick={() => setOpen(false)}>
                取消
              </button>
              {result ? (
                <button
                  type="button"
                  className="btn primary"
                  onClick={() =>
                    navigate('/builder', {
                      state: makeDraftLink(
                        projectId,
                        result.scenario,
                        result.scenario.protocol.toUpperCase() + ' · 会话 ' + result.flow + ' 副本',
                        taskId,
                        result.flow,
                        result.changes,
                      ),
                    })
                  }
                >
                  载入构造器
                </button>
              ) : (
                <button
                  type="button"
                  className="btn primary"
                  disabled={rebuild.isPending}
                  onClick={() => rebuild.mutate()}
                >
                  {rebuild.isPending ? '读取中…' : '预览副本'}
                </button>
              )}
            </div>
          </div>
        </Modal>
      )}
    </>
  )
}
