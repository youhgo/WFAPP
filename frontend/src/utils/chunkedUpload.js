const CHUNK_SIZE = 10 * 1024 * 1024 // 10 MB per chunk
const MAX_CHUNK_RETRIES = 5
const CHUNK_TIMEOUT_MS = 5 * 60 * 1000 // 5 min per 10 MB chunk
const COMPLETE_TIMEOUT_MS = 10 * 60 * 1000 // 10 min for server-side assembly

function makeUploadId() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID().replace(/-/g, '')
  }
  return `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 12)}`
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function parseServerError(text, status) {
  try {
    const parsed = JSON.parse(text)
    if (parsed?.error) return parsed.error
  } catch {
    // Non-JSON error (e.g. HTML 502 page from proxy)
  }
  if (status === 502) return '502 Bad Gateway (temporary proxy interruption)'
  if (status === 503) return '503 Service Unavailable'
  if (status === 504) return '504 Gateway Timeout'
  return text || `HTTP Error ${status}`
}

function isRetryableStatus(status) {
  return status === 0 || status === 408 || status === 429 || status >= 500
}

function sendChunkOnce({ uploadId, filename, chunkIndex, totalChunks, blob, onChunkProgress }) {
  return new Promise((resolve, reject) => {
    const formData = new FormData()
    formData.append('uploadId', uploadId)
    formData.append('filename', filename)
    formData.append('chunkIndex', String(chunkIndex))
    formData.append('totalChunks', String(totalChunks))
    formData.append('chunk', blob, `${filename}.part`)

    const xhr = new XMLHttpRequest()
    xhr.timeout = CHUNK_TIMEOUT_MS

    xhr.upload.addEventListener('progress', (event) => {
      if (event.lengthComputable && onChunkProgress) {
        onChunkProgress(event.loaded)
      }
    })

    xhr.addEventListener('load', () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve()
      } else {
        const err = new Error(parseServerError(xhr.responseText, xhr.status))
        err.status = xhr.status
        err.retryable = isRetryableStatus(xhr.status)
        reject(err)
      }
    })

    xhr.addEventListener('error', () => {
      const err = new Error('Network error while uploading chunk')
      err.status = 0
      err.retryable = true
      reject(err)
    })

    xhr.addEventListener('timeout', () => {
      const err = new Error('Chunk upload timed out')
      err.status = 0
      err.retryable = true
      reject(err)
    })

    xhr.open('POST', '/api/parse/upload_chunk')
    xhr.send(formData)
  })
}

function completeUploadRequest({ uploadId, filename, totalChunks, mode, jsonData }) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.timeout = COMPLETE_TIMEOUT_MS

    xhr.addEventListener('load', () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText))
        } catch {
          resolve({})
        }
      } else {
        const err = new Error(parseServerError(xhr.responseText, xhr.status))
        err.status = xhr.status
        reject(err)
      }
    })

    xhr.addEventListener('error', () => {
      const err = new Error('Network error while finalizing upload')
      err.status = 0
      reject(err)
    })

    xhr.addEventListener('timeout', () => {
      const err = new Error('Timed out while assembling archive on server')
      err.status = 0
      reject(err)
    })

    xhr.open('POST', '/api/parse/upload_complete')
    xhr.setRequestHeader('Content-Type', 'application/json')
    xhr.send(
      JSON.stringify({
        uploadId,
        filename,
        totalChunks,
        mode,
        json: jsonData
      })
    )
  })
}

async function abortUpload(uploadId) {
  try {
    await fetch('/api/parse/upload_abort', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ uploadId }),
      keepalive: true
    })
  } catch {
    // Best-effort cleanup
  }
}

/**
 * Upload a forensic archive in 10 MB chunks with automatic retries, then assemble & queue.
 */
export async function uploadArchiveInChunks({ file, mode, jsonData, onProgress }) {
  if (!file || file.size === 0) {
    throw new Error('Selected archive file is empty.')
  }

  const uploadId = makeUploadId()
  const totalChunks = Math.ceil(file.size / CHUNK_SIZE)

  try {
    for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex++) {
      const start = chunkIndex * CHUNK_SIZE
      const end = Math.min(start + CHUNK_SIZE, file.size)
      const blob = file.slice(start, end)

      let lastErr = null
      for (let attempt = 1; attempt <= MAX_CHUNK_RETRIES; attempt++) {
        try {
          await sendChunkOnce({
            uploadId,
            filename: file.name,
            chunkIndex,
            totalChunks,
            blob,
            onChunkProgress: (loadedInChunk) => {
              const totalLoaded = Math.min(start + loadedInChunk, file.size)
              const percent = Math.min(99, Math.round((totalLoaded * 100) / file.size))
              onProgress?.({
                percent,
                chunkIndex: chunkIndex + 1,
                totalChunks,
                label: `Uploading... ${percent}% (${chunkIndex + 1}/${totalChunks})`
              })
            }
          })
          lastErr = null
          break
        } catch (err) {
          lastErr = err
          if (err.status === 401 || !err.retryable || attempt === MAX_CHUNK_RETRIES) {
            throw err
          }
          const delayMs = Math.min(1000 * Math.pow(2, attempt - 1), 10000)
          const percent = Math.min(99, Math.round((start * 100) / file.size))
          onProgress?.({
            percent,
            chunkIndex: chunkIndex + 1,
            totalChunks,
            label: `Network glitch, retrying part ${chunkIndex + 1}/${totalChunks} (${attempt}/${MAX_CHUNK_RETRIES})...`
          })
          await sleep(delayMs)
        }
      }

      if (lastErr) throw lastErr
    }

    onProgress?.({
      percent: 100,
      chunkIndex: totalChunks,
      totalChunks,
      label: 'Assembling & queuing archive...'
    })

    return await completeUploadRequest({
      uploadId,
      filename: file.name,
      totalChunks,
      mode,
      jsonData
    })
  } catch (err) {
    if (err.status !== 401) {
      await abortUpload(uploadId)
    }
    throw err
  }
}
