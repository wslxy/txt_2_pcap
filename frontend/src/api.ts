import { useQuery } from '@tanstack/react-query'
import type { Project, Task, Template, Tshark } from './model'

const base = (import.meta.env.VITE_API_BASE_URL || '/api').replace(/\/+$/, '')
export const apiUrl = (path: string) => base + '/' + path.replace(/^\/api\//, '').replace(/^\/+/, '')

export class ApiError extends Error {
  constructor(
    message: string,
    public code: string,
    public details?: unknown,
  ) {
    super(message)
  }
}

export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (typeof init.body === 'string' && !headers.has('Content-Type'))
    headers.set('Content-Type', 'application/json')
  let response: Response
  const timeout = AbortSignal.timeout(
    init.body instanceof FormData || path.includes('/batches') ? 120000 : 45000,
  )
  const signal = init.signal ? AbortSignal.any([init.signal, timeout]) : timeout
  try {
    response = await fetch(apiUrl(path), { ...init, headers, signal })
  } catch (error) {
    if (init.signal?.aborted) throw error
    if (timeout.aborted) throw new ApiError('请求超时，请在任务中心核对处理状态。', 'TIMEOUT')
    throw new ApiError('无法连接本地服务，请确认后端已启动。', 'OFFLINE')
  }
  if (response.status === 204) return undefined as T
  const data = await response.json().catch(() => null)
  if (!response.ok) {
    const message = data?.message || (typeof data?.detail === 'string' ? data.detail : null)
    throw new ApiError(
      message || '本地服务请求失败（HTTP ' + response.status + '）',
      data?.code || 'HTTP_ERROR',
      data?.details,
    )
  }
  if (data === null) throw new ApiError('服务返回了无效的数据。请检查接口地址。', 'INVALID_RESPONSE')
  return data
}

export function upload<T>(path: string, file: File) {
  const body = new FormData()
  body.append('file', file)
  return request<T>(path, { method: 'POST', body })
}

export function useHealth() {
  return useQuery({
    queryKey: ['health'],
    queryFn: () => request<{ status: string; version: string; tshark: Tshark }>('/health'),
    refetchInterval: 20000,
    retry: false,
  })
}

export function useProjects() {
  return useQuery({ queryKey: ['projects'], queryFn: () => request<Project[]>('/projects') })
}

export function useReadiness() {
  return useQuery({
    queryKey: ['ready'],
    queryFn: ({ signal }) => request<{ ready: boolean; pending_deletions: number }>('/ready', { signal }),
    refetchInterval: 30000,
    retry: false,
  })
}

export function useTemplateSummaries(projectId: string) {
  return useQuery({
    queryKey: ['templates', projectId, 'compact'],
    queryFn: ({ signal }) =>
      request<Omit<Template, 'scenario'>[]>(
        '/templates?compact=true&project_id=' + encodeURIComponent(projectId),
        { signal },
      ),
  })
}

export function useTemplates(projectId: string) {
  return useQuery({
    queryKey: ['templates', projectId],
    queryFn: () => request<Template[]>('/templates?project_id=' + encodeURIComponent(projectId)),
  })
}

export function useTasks(projectId: string) {
  return useQuery({
    queryKey: ['tasks', projectId],
    refetchOnMount: 'always',
    queryFn: () => request<Task[]>('/tasks?project_id=' + encodeURIComponent(projectId)),
    refetchInterval: (query) =>
      query.state.data?.some((t) => ['queued', 'running', 'cancelling'].includes(t.status)) ? 2000 : 15000,
  })
}
