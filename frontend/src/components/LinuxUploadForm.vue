<template>
  <div class="upload-form-container glass-panel p-4">
    <h2 class="mb-4 text-2xl font-bold">New Analysis (Linux / UAC)</h2>

    <form @submit.prevent="handleUpload" class="d-flex flex-col gap-4">
      <!-- Archive Info -->
      <div class="form-row">
        <div class="form-group flex-1">
          <label class="text-sm font-bold text-muted uppercase tracking-wider">Case Name</label>
          <input v-model="caseName" type="text" class="input-field mt-1 w-full rounded-lg" required placeholder="e.g. INC-2025-LINUX" />
        </div>

        <div class="form-group flex-1">
          <label class="text-sm font-bold text-muted uppercase tracking-wider">Machine Name</label>
          <input v-model="machineName" type="text" class="input-field mt-1 w-full rounded-lg" required placeholder="e.g. DFIRHro (auto-detected from UAC)" />
        </div>

        <div class="form-group flex-1">
          <label class="text-sm font-bold text-muted uppercase tracking-wider">Archive Type</label>
          <select v-model="archiveType" class="input-field mt-1 w-full rounded-lg">
            <option value="UAC">UAC (Unix-like Artifacts Collector)</option>
          </select>
        </div>
      </div>

      <!-- Linux / UAC Modules -->
      <div class="module-config-section mt-4">
        <div class="d-flex align-center justify-between mb-4">
          <h3 class="text-sm font-bold text-muted uppercase tracking-wider m-0">UAC Modules &amp; Post-processing</h3>
          <div class="module-actions">
            <button type="button" @click="selectAll" title="Select All" class="action-btn text-primary">✓ All</button>
            <button type="button" @click="deselectAll" title="Deselect All" class="action-btn text-danger">✕ None</button>
          </div>
        </div>

        <div class="module-grid">
          <!-- Parsing Pipelines -->
          <div class="module-card">
            <div class="module-card-header">
              <h4 class="module-category-title">1. UAC Artifact Parsers</h4>
            </div>
            <div class="module-list custom-scrollbar">
              <div v-for="mod in parsingModules" :key="mod.name" class="module-item">
                <label :for="'uac-' + mod.name" class="truncate flex-1 m-0 text-sm font-medium cursor-pointer" :title="mod.description">
                  {{ formatName(mod.name) }}
                </label>
                <label class="switch shrink-0">
                  <input type="checkbox" :id="'uac-' + mod.name" v-model="selectedModules[mod.name]" />
                  <span class="slider"></span>
                </label>
              </div>
            </div>
          </div>

          <!-- Post-processing & SIEM -->
          <div class="module-card">
            <div class="module-card-header">
              <h4 class="module-category-title">2. Timeline &amp; SIEM</h4>
            </div>
            <div class="module-list custom-scrollbar">
              <div v-for="mod in postModules" :key="mod.name" class="module-item" :class="{ 'disabled-item': isModuleDisabled(mod.name) }">
                <label :for="'uac-' + mod.name" class="truncate flex-1 m-0 text-sm font-medium cursor-pointer" :title="mod.description">
                  {{ formatName(mod.name) }}
                </label>
                <label class="switch shrink-0">
                  <input type="checkbox" :id="'uac-' + mod.name" v-model="selectedModules[mod.name]" :disabled="isModuleDisabled(mod.name)" />
                  <span class="slider"></span>
                </label>
              </div>
              <div class="text-xs text-muted mt-2" style="padding: 0 0.25rem;">
                Note: <code>live_response/</code> is automatically copied to <code>parsed/live_response/</code>.
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Archive Upload Dropzone -->
      <div class="form-group mt-2">
        <label class="text-sm font-bold text-muted uppercase tracking-wider">UAC Archive (.tar.gz, .tgz, .tar, .zip)</label>
        <div
          class="dropzone mt-1"
          :class="{ 'dropzone-active': isDraggingFile, 'dropzone-has-file': selectedFile }"
          @dragover.prevent="isDraggingFile = true"
          @dragleave.prevent="isDraggingFile = false"
          @drop.prevent="onFileDrop"
          @click="$refs.fileInput.click()"
        >
          <input ref="fileInput" type="file" class="hidden" accept=".tar.gz,.tgz,.tar,.zip,.gz,.xz,.bz2" @change="onFileChange" />
          <div v-if="!selectedFile" class="dropzone-content">
            <p class="m-0 font-semibold">Drop your UAC archive here or click to browse</p>
            <p class="m-0 text-xs text-muted">Supports .tar.gz, .tgz, .tar, .zip</p>
          </div>
          <div v-else class="dropzone-file-info">
            <span class="font-bold text-emerald-400">{{ selectedFile.name }}</span>
            <span class="text-xs text-muted">({{ formatBytes(selectedFile.size) }})</span>
          </div>
        </div>
      </div>

      <!-- Progress Bar -->
      <div v-if="isUploading" class="progress-wrapper">
        <div class="progress-bar" :style="{ width: uploadProgress + '%' }"></div>
        <span class="progress-text">{{ uploadProgress }}%</span>
      </div>

      <!-- Submit -->
      <button type="submit" class="btn btn-primary w-full py-3 font-bold" :disabled="isUploading || !selectedFile">
        {{ isUploading ? 'Uploading &amp; Dispatching...' : 'Start UAC Analysis' }}
      </button>

      <div v-if="statusMsg" class="status-banner" :class="'status-' + statusType">
        {{ statusMsg }}
      </div>
    </form>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted, watch } from 'vue'

const emit = defineEmits(['upload-success'])

const caseName = ref('')
const machineName = ref('')
const archiveType = ref('UAC')
const selectedFile = ref(null)
const isDraggingFile = ref(false)
const isUploading = ref(false)
const uploadProgress = ref(0)
const statusMsg = ref('')
const statusType = ref('info')

const selectedModules = reactive({})
const parsingModules = ref([])
const postModules = ref([])

const FALLBACK_LINUX_PIPELINES = [
  { name: 'bodyfile', description: 'Parses UAC bodyfile.txt into a MACB timeline CSV.', type: 'pipeline', recommended: true },
  { name: 'uac_systeminfo', description: 'Parses Linux system metadata, /etc/passwd, and /etc/group.', type: 'pipeline', recommended: true },
  { name: 'uac_process', description: 'Parses running processes (ps) and executable hashes.', type: 'pipeline', recommended: true },
  { name: 'uac_network', description: 'Parses ss, lsof network, ip addr, ip route, and /etc/hosts.', type: 'pipeline', recommended: true },
  { name: 'uac_history', description: 'Parses shell histories, last/lastb/lastlog, and authorized_keys.', type: 'pipeline', recommended: true },
  { name: 'uac_logs', description: 'Parses /var/log (auth.log, syslog, kern.log, dpkg, apt, wtmp/btmp, etc.).', type: 'pipeline', recommended: true },
  { name: 'uac_persistence', description: 'Parses systemd units/timers, cron jobs, SUID/SGID, and capabilities.', type: 'pipeline', recommended: true },
  { name: 'uac_packages', description: 'Parses dpkg, snap, pip packages and Docker containers/images.', type: 'pipeline', recommended: false },
  { name: 'uac_timeline', description: 'Builds a unified chronologically sorted timeline CSV.', type: 'postprocessor', recommended: true },
  { name: 'siem_timeline', description: 'Exports the unified UAC timeline as *.timeline.csv for Vector/SIEM ingestion.', type: 'export', recommended: false }
]

const formatName = (name) => {
  if (name === 'siem_timeline') return 'Send Timeline to SIEM'
  return name.replace(/^uac_/, '').replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase())
}

const isModuleDisabled = (moduleName) => {
  if (moduleName === 'siem_timeline') return !selectedModules['uac_timeline']
  return false
}

watch(() => selectedModules['uac_timeline'], (newVal) => {
  if (!newVal) {
    selectedModules['siem_timeline'] = false
  }
})

const populateModules = (linuxPlugins) => {
  parsingModules.value = []
  postModules.value = []
  linuxPlugins.forEach(mod => {
    selectedModules[mod.name] = mod.recommended !== false
    if (mod.type === 'postprocessor' || mod.type === 'export') {
      postModules.value.push(mod)
    } else {
      parsingModules.value.push(mod)
    }
  })
}

const fetchPipelines = async () => {
  try {
    const response = await fetch('/api/pipelines')
    const data = await response.json()
    if (data.status === 'OK' && Array.isArray(data.pipelines)) {
      const linuxPlugins = data.pipelines.filter(p => p.os === 'linux')
      if (linuxPlugins.length > 0) {
        populateModules(linuxPlugins)
        return
      }
    }
  } catch (err) {
    console.error('Failed to fetch Linux pipelines:', err)
  }
  populateModules(FALLBACK_LINUX_PIPELINES)
}

const selectAll = () => {
  Object.keys(selectedModules).forEach(k => { selectedModules[k] = true })
}

const deselectAll = () => {
  Object.keys(selectedModules).forEach(k => { selectedModules[k] = false })
}

const handleFile = (file) => {
  if (!file) return
  selectedFile.value = file
  if (!machineName.value) {
    const match = file.name.match(/^uac-([^-]+)-/i)
    if (match && match[1]) {
      machineName.value = match[1]
    }
  }
}

const onFileChange = (e) => handleFile(e.target.files[0])
const onFileDrop = (e) => {
  isDraggingFile.value = false
  if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0])
}

const formatBytes = (bytes, decimals = 2) => {
  if (bytes === 0) return '0 Bytes'
  const k = 1024
  const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return parseFloat((bytes / Math.pow(k, i)).toFixed(decimals)) + ' ' + sizes[i]
}

const handleUpload = async () => {
  if (!selectedFile.value) return

  isUploading.value = true
  statusMsg.value = 'Uploading UAC archive...'
  statusType.value = 'info'
  uploadProgress.value = 0

  const parserConfig = {}
  for (const [key, val] of Object.entries(selectedModules)) {
    parserConfig[key] = val ? 1 : 0
  }

  const formData = new FormData()
  formData.append('file', selectedFile.value)
  formData.append('json', JSON.stringify({
    caseName: caseName.value,
    machineName: machineName.value,
    archiveType: archiveType.value,
    parser_config: parserConfig
  }))

  try {
    const xhr = new XMLHttpRequest()
    xhr.upload.addEventListener('progress', (event) => {
      if (event.lengthComputable) {
        uploadProgress.value = Math.round((event.loaded * 100) / event.total)
      }
    })
    xhr.addEventListener('load', () => {
      isUploading.value = false
      if (xhr.status >= 200 && xhr.status < 300) {
        statusMsg.value = 'UAC analysis task successfully submitted!'
        statusType.value = 'success'
        emit('upload-success')
        setTimeout(() => {
          caseName.value = ''
          machineName.value = ''
          selectedFile.value = null
          statusMsg.value = ''
        }, 3000)
      } else if (xhr.status === 401) {
        window.location.href = '/login_page'
      } else {
        let errText = `Upload failed (${xhr.status})`
        try {
          errText = JSON.parse(xhr.responseText).error || errText
        } catch {}
        statusMsg.value = errText
        statusType.value = 'error'
      }
    })
    xhr.addEventListener('error', () => {
      isUploading.value = false
      statusMsg.value = 'Network error during upload.'
      statusType.value = 'error'
    })
    xhr.open('POST', '/api/parse/parse_uac')
    xhr.send(formData)
  } catch (err) {
    isUploading.value = false
    statusMsg.value = err.message
    statusType.value = 'error'
  }
}

onMounted(() => {
  fetchPipelines()
})
</script>

<style scoped>
.upload-form-container { padding: 1.75rem; }
.form-row { display: flex; gap: 1.25rem; flex-wrap: wrap; }
.form-group { display: flex; flex-direction: column; gap: 0.4rem; min-width: 200px; }
.input-field {
  box-sizing: border-box;
  padding: 0.75rem 1rem;
  background-color: rgba(15, 23, 42, 0.45);
  border: 1px solid rgba(71, 85, 105, 0.6);
  border-radius: 0.5rem;
  color: #f1f5f9;
  font-size: 0.95rem;
  outline: none;
  transition: border-color 0.2s, box-shadow 0.2s;
}
.input-field:focus {
  border-color: #818cf8;
  box-shadow: 0 0 0 2px rgba(129, 140, 248, 0.2);
}
.module-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1.25rem; }
.module-card { background: rgba(15, 23, 42, 0.5); border: 1px solid rgba(148, 163, 184, 0.18); border-radius: 0.75rem; padding: 1.15rem; }
.module-card-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.75rem; }
.module-category-title { margin: 0; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }
.module-list { display: flex; flex-direction: column; gap: 0.5rem; max-height: 290px; overflow-y: auto; }
.module-item { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; padding: 0.55rem 0.8rem; border-radius: 0.5rem; border: 1px solid transparent; transition: all 0.2s; }
.module-item:hover { background: rgba(148, 163, 184, 0.08); border-color: rgba(51, 65, 85, 0.35); }
.module-item.disabled-item { opacity: 0.4; }
.module-item.disabled-item label { cursor: not-allowed; }
.action-btn { background: transparent; border: none; cursor: pointer; font-size: 0.8rem; font-weight: 600; padding: 0.25rem 0.5rem; }
.dropzone { border: 2px dashed rgba(148, 163, 184, 0.35); border-radius: 0.75rem; padding: 2rem 1.5rem; text-align: center; cursor: pointer; transition: all 0.2s; }
.dropzone-active, .dropzone:hover { border-color: #6366f1; background: rgba(99, 102, 241, 0.08); }
.dropzone-has-file { border-color: #10b981; background: rgba(16, 185, 129, 0.08); }
.progress-wrapper { position: relative; height: 22px; background: rgba(15, 23, 42, 0.6); border-radius: 999px; overflow: hidden; }
.progress-bar { height: 100%; background: linear-gradient(90deg, #6366f1, #10b981); transition: width 0.2s; }
.progress-text { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; font-size: 0.75rem; font-weight: bold; }
.status-banner { padding: 0.85rem 1rem; border-radius: 0.5rem; font-size: 0.875rem; font-weight: 600; }
.status-success { background: rgba(16, 185, 129, 0.15); color: #34d399; }
.status-error { background: rgba(239, 68, 68, 0.15); color: #f87171; }
.status-info { background: rgba(99, 102, 241, 0.15); color: #a5b4fc; }
.switch { position: relative; display: inline-block; width: 34px; height: 18px; }
.switch input { opacity: 0; width: 0; height: 0; }
.slider { position: absolute; cursor: pointer; inset: 0; background-color: #334155; transition: .2s; border-radius: 18px; }
.slider:before { position: absolute; content: ""; height: 14px; width: 14px; left: 2px; bottom: 2px; background-color: white; transition: .2s; border-radius: 50%; }
input:checked + .slider { background-color: #6366f1; }
input:checked + .slider:before { transform: translateX(16px); }
.hidden { display: none; }
</style>
