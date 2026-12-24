import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect } from 'react'
import { request } from './api'
import type { TaskDetail } from './model'

export function pendingJob(status?: string) {
  return ['queued', 'running', 'cancelling'].includes(status || '')
}

export function useCaptureJob<T>(submit: (input: T) => Promise<TaskDetail>) {
  const client = useQueryClient()
  const start = useMutation({
    mutationFn: submit,
    onSuccess: () => client.invalidateQueries({ queryKey: ['tasks'] }),
  })
  const id = start.data?.id
  const detail = useQuery({
    queryKey: ['task', id],
    enabled: !!id,
    queryFn: ({ signal }) => request<TaskDetail>('/jobs/' + id + '?compact=true', { signal }),
    refetchInterval: (q) => (pendingJob(q.state.data?.status) ? 500 : false),
  })
  const cancel = useMutation({
    mutationFn: () => request('/jobs/' + id + '/cancel', { method: 'POST' }),
    onSettled: () => detail.refetch(),
  })
  const task = id ? (detail.data ?? start.data) : undefined
  const active = pendingJob(task?.status)
  useEffect(() => {
    if (id && !active) client.invalidateQueries({ queryKey: ['tasks'] })
  }, [active, client, id])
  return {
    data: task,
    mutate: start.mutate,
    isPending: start.isPending || (active && !detail.isError),
    error: start.error || detail.error || (active ? cancel.error : null),
    retry: detail.isError ? detail.refetch : undefined,
    cancel: active && task?.status !== 'cancelling' && !cancel.isPending ? () => cancel.mutate() : undefined,
    reset: () => {
      start.reset()
      cancel.reset()
    },
  }
}
