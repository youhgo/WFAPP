<template>
  <div class="upload-form-container glass-panel">
    <div class="form-header">
      <div>
        <h2 class="form-title">New Linux Analysis</h2>
        <p class="form-subtitle">
          Parses <strong>UAC (Unix-like Artifacts Collector)</strong> archives and builds a unified forensic timeline.
        </p>
      </div>
      <span class="auto-badge">
        <span class="auto-dot"></span>
        UAC Engine Active
      </span>
    </div>

    <form @submit.prevent="handleUpload" class="d-flex flex-col gap-5">
      <!-- Archive Info -->
      <div class="form-row">
        <div class="form-group flex-1">
          <label class="field-label">Case Name</label>
          <input v-model="caseName" type="text" class="input-field" required placeholder="e.g. INC-2026-LINUX" />
        </div>

        <div class="form-group flex-1">
          <label class="field-label">Machine Name</label>
          <input v-model="machineName" type="text" class="input-field" required placeholder="e.g. SRV-LINUX (auto-detected)" />
        </div>

        <div class="form-group flex-1">
          <label class="field-label">Collection Type</label>
          <select v-model="archiveType" class="input-field">
            <option value="UAC">UAC (.tar.gz / .zip / .7z)</option>
          </select>
        </div>

        <div class="form-group flex-1">
          <label class="field-label">Archive Password <span class="label-opt">(optional)</span></label>
          <input
            v-model="archivePassword"
            type="password"
            class="input-field"
            placeholder="Password if encrypted"
          />
        </div>
      </div>

      <!-- Linux / UAC Modules -->
      <div class="module-config-section">
        <div class="section-header">
          <div>
            <h3 class="section-title">UAC Modules &amp; Post-processing</h3>
            <p class="section-hint">Hover over a module or the ⓘ icon to view its detailed description.</p>
          </div>
          <div class="d-flex gap-1">
            <button type="button" @click="selectAll" title="Enable all" class="btn btn-ghost btn-xs text-primary">All</button>
            <button type="button" @click="deselectAll" title="Disable all" class="btn btn-ghost btn-xs text-danger">None</button>
          </div>
        </div>

        <div class="module-grid">
          <!-- Parsing Pipelines -->
          <div class="module-card">
            <div class="module-card-header">
              <h4 class="module-category-title">1. UAC Artifact Parsers</h4>
            </div>
            <div class="module-list custom-scrollbar">
              <div
                v-for="mod in parsingModules"
                :key="mod.name"
                class="module-item"
                @mouseenter="showTooltip($event, mod)"
                @mouseleave="hideTooltip"
              >
                <div class="module-label-wrap">
                  <label :for="'uac-' + mod.name" class="module-label">
                    {{ getLabel(mod.name) }}
                  </label>
                  <button
                    type="button"
                    class="info-icon"
                    :aria-label="getDescription(mod)"
                    @focus="showTooltip($event, mod)"
                    @blur="hideTooltip"
                    @click.prevent
                  >
                    i
                  </button>
                </div>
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
              <div
                v-for="mod in postModules"
                :key="mod.name"
                class="module-item"
                :class="{ 'disabled-item': isModuleDisabled(mod.name) }"
                @mouseenter="showTooltip($event, mod)"
                @mouseleave="hideTooltip"
              >
                <div class="module-label-wrap">
                  <label :for="'uac-' + mod.name" class="module-label">
                    {{ getLabel(mod.name) }}
                  </label>
                  <button
                    type="button"
                    class="info-icon"
                    :aria-label="getDescription(mod)"
                    @focus="showTooltip($event, mod)"
                    @blur="hideTooltip"
                    @click.prevent
                  >
                    i
                  </button>
                </div>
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
      <div
        class="drop-zone"
        :class="{ 'is-dragover': isDraggingFile, 'has-file': !!selectedFile }"
        @dragover.prevent="isDraggingFile = true"
        @dragleave.prevent="isDraggingFile = false"
        @drop.prevent="onFileDrop"
        @click="$refs.fileInput.click()"
      >
        <input ref="fileInput" type="file" class="d-none" accept=".tar.gz,.tgz,.tar,.zip,.7z,.gz,.xz,.bz2" @change="onFileChange" />
        <div class="drop-content text-center">
          <span class="upload-icon mb-2">🐧</span>
          <p v-if="!selectedFile" class="m-0">
            Drag &amp; drop your UAC archive here, or <span>click to browse</span>
          </p>
          <p v-else class="m-0 font-bold text-primary">
            {{ selectedFile.name }}
            <span class="text-muted text-sm font-normal">({{ formatBytes(selectedFile.size) }})</span>
          </p>
          <p class="m-0 mt-1 text-xs text-muted">Supported formats: .tar.gz, .tgz, .tar, .zip, .7z</p>
        </div>
      </div>

      <!-- Submit -->
      <button type="submit" class="btn btn-primary btn-block btn-lg" :disabled="isUploading || !selectedFile">
        <span v-if="!isUploading">Upload &amp; Start UAC Analysis</span>
        <span v-else class="d-flex flex-col align-center w-full">
          <span class="mb-1 text-sm font-bold">Uploading... {{ uploadProgress }}%</span>
          <div class="progress-bar-container">
            <div class="progress-bar-fill" :style="{ width: uploadProgress + '%' }"></div>
          </div>
        </span>
      </button>

      <div v-if="statusMsg" class="status-banner" :class="'status-' + statusType">
        {{ statusMsg }}
      </div>
    </form>

    <!-- Floating Non-Overlapping Tooltip -->
    <Teleport to="body">
      <div
        v-if="tooltip.visible"
        class="floating-tooltip"
        :class="{ 'tooltip-above': tooltip.above }"
        :style="{ top: tooltip.top + 'px', left: tooltip.left + 'px' }"
        role="tooltip"
      >
        <div class="tooltip-header">
          <span class="tooltip-title">{{ tooltip.title }}</span>
          <span v-if="tooltip.badge" class="tooltip-badge">{{ tooltip.badge }}</span>
        </div>
        <p class="tooltip-body">{{ tooltip.text }}</p>
      </div>
    </Teleport>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted, watch } from 'vue'

const emit = defineEmits(['upload-success'])

const caseName = ref('')
const machineName = ref('')
const archiveType = ref('UAC')
const archivePassword = ref('')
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
  { name: 'bodyfile', description: 'Parses UAC bodyfile.txt into a chronologically sorted MACB timeline CSV.', type: 'pipeline', recommended: true },
  { name: 'uac_systeminfo', description: 'Parses Linux system metadata, env.txt, sysctl -a, /etc/passwd, and /etc/group.', type: 'pipeline', recommended: true },
  { name: 'uac_process', description: 'Parses running processes (ps) and executable file hashes.', type: 'pipeline', recommended: true },
  { name: 'uac_network', description: 'Parses active sockets (ss, lsof), network interfaces (ip addr), routes, ARP neighbors, firewall rules (iptables/nftables/ufw), and /etc/hosts.', type: 'pipeline', recommended: true },
  { name: 'uac_history', description: 'Parses shell histories, last/lastb/lastlog sessions, SSH authorized_keys/known_hosts, and user dotfiles (.lesshst, .viminfo, recently-used.xbel).', type: 'pipeline', recommended: true },
  { name: 'uac_logs', description: 'Parses forensic logs under /var/log (auth.log, syslog, kern.log, audit.log, dpkg, apt, wtmp/btmp, etc.).', type: 'pipeline', recommended: true },
  { name: 'uac_journald', description: 'Optionally parses binary systemd journal logs (/var/log/journal/*.journal) via journalctl (filtered for warnings/errors and security services).', type: 'pipeline', recommended: false },
  { name: 'uac_persistence', description: 'Parses Linux persistence mechanisms & kernel/rootkit indicators: systemd, cron/at, shell profiles, SSH/PAM/sudo, kernel modules/lsmod, eBPF, hidden PIDs, core_pattern, udev, ld.so.preload, XDG autostart, and hooks.', type: 'pipeline', recommended: true },
  { name: 'uac_packages', description: 'Parses dpkg, snap, pip packages and Docker containers/images.', type: 'pipeline', recommended: false },
  { name: 'uac_timeline', description: 'Builds a unified chronologically sorted timeline CSV from all timestamped UAC artifacts.', type: 'postprocessor', recommended: true },
  { name: 'uac_ai_export', description: 'Generates parsed/parsed_for_ia/ (normalized JSONL, host_summary.json, high_signal_timeline.jsonl) optimized for AI agents.', type: 'postprocessor', recommended: true },
  { name: 'siem_timeline', description: 'Exports the unified UAC timeline as *.timeline.csv so Vector ships it to lapp_<case>_<machine>_timeline.', type: 'export', recommended: false }
]

const formatName = (name) => {
  if (name === 'siem_timeline') return 'Send Timeline to SIEM'
  return name.replace(/^uac_/, '').replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase())
}

const UAC_META = {
  bodyfile: {
    label: 'Bodyfile (MACB Timeline)',
    badge: 'UAC · Recommended',
    description: 'Parses the UAC bodyfile.txt into a chronologically sorted MACB timeline CSV.'
  },
  uac_systeminfo: {
    label: 'System Info, Users & Sysctl',
    badge: 'UAC · Recommended',
    description: 'Extracts Linux system metadata, env.txt, sysctl -a, /etc/passwd, and /etc/group.'
  },
  uac_process: {
    label: 'Processes & Binaries',
    badge: 'UAC · Recommended',
    description: 'Parses running processes (ps) and executable binary hashes.'
  },
  uac_network: {
    label: 'Network (ss, lsof, ARP, Firewall)',
    badge: 'UAC · Recommended',
    description: 'Parses active sockets (ss, lsof), network interfaces (ip addr), routes, ARP neighbors, firewall rules (iptables/nftables/ufw), and /etc/hosts.'
  },
  uac_history: {
    label: 'User Activity, History & SSH',
    badge: 'UAC · Recommended',
    description: 'Parses shell histories (.bash_history, .zsh_history), last/lastb/lastlog, SSH authorized_keys & known_hosts, .lesshst, .viminfo, and recently-used.xbel.'
  },
  uac_logs: {
    label: 'Forensic /var/log Logs & Auditd',
    badge: 'UAC · Recommended',
    description: 'Parses forensic logs under /var/log (auth.log, syslog, kern.log, audit.log, dpkg, apt, wtmp/btmp, etc.).'
  },
  uac_journald: {
    label: 'Systemd Journal (.journal)',
    badge: 'UAC · Optional (Slow)',
    description: 'Parses binary /var/log/journal/*/*.journal files using journalctl, filtering warnings/errors and DFIR services (SSH, sudo, PAM, cron, containers, audit).'
  },
  uac_persistence: {
    label: 'Persistence & Kernel/eBPF',
    badge: 'UAC · Recommended',
    description: 'Inspects Linux persistence vectors and rootkit indicators: systemd, cron/at, shell profiles, SSH/PAM/sudo, hidden PIDs, eBPF programs, lsmod/tainted modules, core_pattern, udev, ld.so.preload, and hooks.'
  },
  uac_packages: {
    label: 'Packages & Containers',
    badge: 'UAC · Optional',
    description: 'Inventories installed dpkg, snap, and pip packages as well as Docker containers and images.'
  },
  uac_timeline: {
    label: 'Unified UAC Timeline (CSV)',
    badge: 'Post-processing',
    description: 'Merges and chronologically sorts all timestamped UAC artifacts into a unified timeline CSV.'
  },
  uac_ai_export: {
    label: 'AI-Optimized Export (parsed_for_ia)',
    badge: 'AI · Recommended',
    description: 'Generates normalized JSONL artifacts, high_signal_timeline.jsonl, host_summary.json, schema_catalog.json, and timeline_buckets.json inside parsed/parsed_for_ia/ for fast AI triage.'
  },
  siem_timeline: {
    label: 'Ship Timeline to SIEM',
    badge: 'SIEM · Vector',
    description: 'Exports the UAC timeline as *.timeline.csv for automatic Vector ingestion into lapp_<case>_<machine>_timeline.'
  }
}

const tooltip = reactive({
  visible: false,
  top: 0,
  left: 0,
  above: true,
  title: '',
  badge: '',
  text: ''
})

const getLabel = (name) => UAC_META[name]?.label || formatName(name)
const getDescription = (mod) => UAC_META[mod.name]?.description || mod.description || 'No description available.'

const showTooltip = (event, mod) => {
  const rowEl = event.currentTarget.closest('.module-item') || event.currentTarget
  const rect = rowEl.getBoundingClientRect()
  const tooltipWidth = 320
  const margin = 12
  let left = rect.left + rect.width / 2 - tooltipWidth / 2
  left = Math.max(margin, Math.min(left, window.innerWidth - tooltipWidth - margin))
  const placeAbove = rect.top > 180

  tooltip.title = getLabel(mod.name)
  tooltip.badge = UAC_META[mod.name]?.badge || mod.importance || ''
  tooltip.text = getDescription(mod)
  tooltip.left = left
  tooltip.top = placeAbove ? rect.top - 10 : rect.bottom + 10
  tooltip.above = placeAbove
  tooltip.visible = true
}

const hideTooltip = () => {
  tooltip.visible = false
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

  const artefactConfig = {}
  if (archivePassword.value) artefactConfig.archive_password = archivePassword.value

  const jsonData = {
    caseName: caseName.value,
    machineName: machineName.value,
    archiveType: archiveType.value,
    parser_config: parserConfig
  }
  if (Object.keys(artefactConfig).length > 0) {
    jsonData.artefact_config = artefactConfig
  }

  const formData = new FormData()
  formData.append('file', selectedFile.value)
  formData.append('json', JSON.stringify(jsonData))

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
          archivePassword.value = ''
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
.upload-form-container {
  border-radius: var(--radius-xl);
  padding: 2rem;
}

.form-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 1rem;
  flex-wrap: wrap;
  margin-bottom: 1.75rem;
  padding-bottom: 1.15rem;
  border-bottom: 1px solid var(--border-color);
}

.form-title {
  margin: 0;
  font-size: 1.35rem;
  font-weight: 700;
  color: var(--text-primary);
}

.form-subtitle {
  margin: 0.35rem 0 0 0;
  font-size: 0.875rem;
  color: var(--text-secondary);
}

.auto-badge {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.78rem;
  font-weight: 600;
  color: #6ee7b7;
  background: rgba(16, 185, 129, 0.14);
  border: 1px solid rgba(16, 185, 129, 0.3);
  padding: 0.35rem 0.8rem;
  border-radius: 999px;
}

.auto-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--success);
}

.form-row { display: flex; gap: 1.25rem; flex-wrap: wrap; }
.form-group { display: flex; flex-direction: column; gap: 0.45rem; min-width: 200px; }
.field-label { font-size: 0.76rem; font-weight: 700; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.05em; }
.label-opt { font-weight: 400; text-transform: none; opacity: 0.7; font-size: 0.72rem; }

.section-header { display: flex; justify-content: space-between; align-items: flex-end; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.1rem; }
.section-title { margin: 0; font-size: 0.85rem; font-weight: 700; color: #cbd5e1; text-transform: uppercase; letter-spacing: 0.05em; }
.section-hint { margin: 0.25rem 0 0 0; font-size: 0.8rem; color: var(--text-muted); }

.module-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1.25rem; }
.module-card { background: var(--bg-card); border: 1px solid var(--border-color); border-radius: var(--radius-lg); display: flex; flex-direction: column; }
.module-card-header { display: flex; justify-content: space-between; align-items: center; padding: 0.9rem 1.05rem; border-bottom: 1px solid var(--border-color); }
.module-category-title { margin: 0; font-size: 0.76rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: #e2e8f0; }
.module-list { padding: 0.75rem 0.9rem 1rem 0.9rem; display: flex; flex-direction: column; gap: 0.4rem; max-height: 310px; overflow-y: auto; }
.module-item { display: flex; align-items: center; justify-content: space-between; gap: 0.65rem; padding: 0.55rem 0.75rem; border-radius: var(--radius-md); border: 1px solid transparent; transition: var(--transition); }
.module-item:hover { background: rgba(30, 41, 59, 0.65); border-color: var(--border-color); }
.module-item.disabled-item { opacity: 0.42; }
.module-item.disabled-item label { cursor: not-allowed; }
.module-label-wrap { display: flex; align-items: center; gap: 0.45rem; min-width: 0; flex: 1; }
.module-label { margin: 0; font-size: 0.875rem; font-weight: 500; color: #e2e8f0; cursor: pointer; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.info-icon { flex-shrink: 0; width: 18px; height: 18px; border-radius: 50%; border: 1px solid rgba(148, 163, 184, 0.4); background: rgba(30, 41, 59, 0.75); color: var(--text-secondary); font-size: 0.68rem; font-weight: 700; line-height: 1; display: inline-flex; align-items: center; justify-content: center; cursor: help; padding: 0; transition: var(--transition); }
.module-item:hover .info-icon, .info-icon:focus { border-color: #818cf8; color: #e0e7ff; background: rgba(99, 102, 241, 0.28); outline: none; }

.drop-zone { border: 2px dashed rgba(148, 163, 184, 0.28); border-radius: var(--radius-lg); padding: 2rem 1.25rem; transition: var(--transition); cursor: pointer; background: rgba(15, 23, 42, 0.35); display: flex; justify-content: center; align-items: center; }
.drop-zone:hover, .drop-zone.is-dragover { border-color: var(--accent-color); background: rgba(99, 102, 241, 0.08); }
.drop-zone.has-file { border-style: solid; border-color: var(--success); background: rgba(16, 185, 129, 0.08); }
.upload-icon { font-size: 2rem; display: block; }
.drop-content p span { color: #818cf8; text-decoration: underline; }
.progress-bar-container { width: 100%; height: 6px; background: rgba(255, 255, 255, 0.2); border-radius: 4px; overflow: hidden; margin-top: 0.5rem; }
.progress-bar-fill { height: 100%; background: #ffffff; transition: width 0.2s ease; }
.status-banner { padding: 0.9rem 1rem; border-radius: var(--radius-lg); font-size: 0.875rem; font-weight: 600; }
.status-success { background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.25); color: #6ee7b7; }
.status-error { background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.25); color: #fca5a5; }
.status-info { background: rgba(99, 102, 241, 0.12); border: 1px solid rgba(99, 102, 241, 0.25); color: #c7d2fe; }
</style>
