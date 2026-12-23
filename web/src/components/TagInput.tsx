import React, { useEffect, useState } from 'react'
import { Plus, X } from 'lucide-react'

interface TagInputProps {
  values: string[]
  onChange: (next: string[]) => void
  placeholder?: string
  color?: 'slate' | 'emerald' | 'amber' | 'rose' | 'indigo'
  emptyHint?: string
  splitOnSpace?: boolean
  resetKey?: string
  onDraftChange?: (draft: string) => void
}

const colorMap = {
  slate: 'bg-slate-100 text-slate-700 border-slate-200',
  emerald: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  amber: 'bg-amber-50 text-amber-700 border-amber-200',
  rose: 'bg-rose-50 text-rose-700 border-rose-200',
  indigo: 'bg-indigo-50 text-indigo-700 border-indigo-200',
}

export const TagInput: React.FC<TagInputProps> = ({
  values,
  onChange,
  placeholder = '输入后按回车添加',
  color = 'slate',
  emptyHint,
  splitOnSpace = true,
  resetKey,
  onDraftChange,
}) => {
  const [draft, setDraft] = useState('')

  useEffect(() => {
    setDraft('')
    onDraftChange?.('')
  }, [resetKey])

  const updateDraft = (val: string) => {
    setDraft(val)
    onDraftChange?.(val)
  }

  const add = () => {
    const splitter = splitOnSpace ? /[,，\s]+/ : /[,，\n]+/
    const parts = draft
      .split(splitter)
      .map((s) => s.trim())
      .filter(Boolean)
    if (parts.length === 0) return
    const next = [...values]
    for (const p of parts) {
      if (!next.includes(p)) next.push(p)
    }
    onChange(next)
    updateDraft('')
  }

  const remove = (idx: number) => {
    onChange(values.filter((_, i) => i !== idx))
  }

  return (
    <div className="rounded-lg border border-slate-200 bg-white p-2 focus-within:border-indigo-400 focus-within:ring-2 focus-within:ring-indigo-100">
      <div className="flex flex-wrap gap-1.5 mb-1.5">
        {values.length === 0 && emptyHint && (
          <span className="text-xs text-slate-400 px-1 py-0.5">{emptyHint}</span>
        )}
        {values.map((v, i) => (
          <span
            key={`${v}-${i}`}
            className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-mono ${colorMap[color]}`}
          >
            {v}
            <button
              type="button"
              onClick={() => remove(i)}
              className="opacity-60 hover:opacity-100"
              aria-label={`移除 ${v}`}
            >
              <X className="h-3 w-3" />
            </button>
          </span>
        ))}
      </div>
      <div className="flex items-center gap-2">
        <input
          type="text"
          value={draft}
          onChange={(e) => updateDraft(e.target.value)}
          onBlur={() => {
            if (draft.trim()) add()
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault()
              add()
            }
          }}
          placeholder={placeholder}
          className="flex-1 bg-transparent px-1 py-1 text-xs font-mono outline-none placeholder:text-slate-400"
        />
        <button
          type="button"
          onClick={add}
          className="inline-flex items-center gap-1 rounded bg-slate-100 px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-200"
        >
          <Plus className="h-3 w-3" />
          添加
        </button>
      </div>
    </div>
  )
}
