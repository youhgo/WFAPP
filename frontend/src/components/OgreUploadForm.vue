<template>
  <div class="upload-form-container glass-panel">
    <div class="form-header">
      <div>
        <h2 class="form-title">New Windows Analysis</h2>
        <p class="form-subtitle">
          Archive extraction and the <strong>DFIR-Ogre</strong> engine run automatically in the background.
        </p>
      </div>
      <span class="auto-badge">
        <span class="auto-dot"></span>
        Ogre Engine Active
      </span>
    </div>

    <form @submit.prevent="handleUpload" class="d-flex flex-col gap-5">
      <!-- Archive Metadata -->
      <div class="form-row">
        <div class="form-group flex-1">
          <label class="field-label">Case Name</label>
          <input
            v-model="caseName"
            type="text"
            class="input-field"
            required
            placeholder="e.g. INC-2026-1244"
          />
        </div>

        <div class="form-group flex-1">
          <label class="field-label">Machine Name</label>
          <input
            v-model="machineName"
            type="text"
            class="input-field"
            required
            placeholder="e.g. DESKTOP-XYZ"
          />
        </div>

        <div class="form-group flex-1">
          <label class="field-label">Collection Type</label>
          <select v-model="archiveType" class="input-field">
            <option value="ORC">DFIR-ORC (.7z / .zip)</option>
            <option value="KAPE">KAPE / Raw Folder</option>
          </select>
        </div>

        <div class="form-group flex-1">
          <label class="field-label">Archive Password <span class="label-opt">(optional)</span></label>
          <input
            v-model="archivePassword"
            type="password"
            class="input-field"
            placeholder="Default: avproof"
          />
        </div>
      </div>

      <!-- Parser Selection -->
      <div class="module-config-section">
        <div class="section-header">
          <div>
            <h3 class="section-title">Parsers &amp; Exports Configuration</h3>
            <p class="section-hint">Hover over a module or the ⓘ icon to view its detailed description.</p>
          </div>
          <div class="global-actions">
            <button type="button" @click="applyRecommendedPreset" class="btn btn-secondary btn-sm">
              Recommended
            </button>
          </div>
        </div>

        <div class="module-grid">
          <div
            v-for="cat in visibleCategories"
            :key="cat.key"
            class="module-card"
          >
            <div class="module-card-header">
              <div class="card-title-group">
                <h4 class="module-category-title">{{ cat.title }}</h4>
                <span class="count-pill">{{ activeCount(cat.key) }}/{{ visibleCount(cat.key) }}</span>
              </div>
              <div class="module-actions">
                <button type="button" @click="selectAll(cat.key)" title="Enable all" class="btn btn-ghost btn-xs text-primary">All</button>
                <button type="button" @click="deselectAll(cat.key)" title="Disable all" class="btn btn-ghost btn-xs text-danger">None</button>
              </div>
            </div>

            <div class="module-list custom-scrollbar">
              <template v-for="mod in modulesByCategory[cat.key]" :key="mod.name">
                <div
                  v-show="isModuleVisible(mod.name)"
                  class="module-item"
                  :class="{
                    'disabled-item': isModuleDisabled(mod.name),
                    'active-item': selectedModules[mod.name] && !isModuleDisabled(mod.name)
                  }"
                  @mouseenter="showTooltip($event, mod)"
                  @mouseleave="hideTooltip"
                >
                  <div class="module-label-wrap">
                    <label :for="'mod-' + mod.name" class="module-label">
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
                    <input
                      type="checkbox"
                      :id="'mod-' + mod.name"
                      v-model="selectedModules[mod.name]"
                      :disabled="isModuleDisabled(mod.name)"
                    />
                    <span class="slider"></span>
                  </label>
                </div>
              </template>
            </div>
          </div>
        </div>
      </div>

      <!-- Archive Drop Zone -->
      <div
        class="drop-zone"
        :class="{ 'is-dragover': isDraggingFile, 'has-file': !!selectedFile }"
        @dragover.prevent="isDraggingFile = true"
        @dragleave.prevent="isDraggingFile = false"
        @drop.prevent="onFileDrop"
        @click="$refs.fileInput.click()"
      >
        <input type="file" ref="fileInput" @change="onFileChange" class="d-none" required accept=".zip,.7z,.rar,.gz,.tar" />
        <div class="drop-content text-center">
          <span class="upload-icon mb-2">📁</span>
          <p v-if="!selectedFile" class="m-0">
            Drag &amp; drop your archive here, or <span>click to browse</span>
          </p>
          <p v-else class="m-0 file-name text-primary font-bold">
            {{ selectedFile.name }}
            <span class="file-size text-muted text-sm font-normal">({{ formatBytes(selectedFile.size) }})</span>
          </p>
          <p class="m-0 mt-1 text-xs text-muted">Supported formats: .7z, .zip, .tar, .gz, .rar</p>
        </div>
      </div>

      <!-- Optional Custom YAML -->
      <div class="form-group">
        <div class="d-flex align-center justify-between mb-1">
          <label class="field-label m-0">
            Custom DFIR-Ogre YAML <span class="label-opt">(optional)</span>
          </label>
          <span v-if="yamlStatus === 'valid'" class="badge badge-success text-xs">✓ Valid YAML</span>
          <span v-if="yamlStatus === 'invalid'" class="badge badge-danger text-xs">✗ Invalid Format</span>
        </div>
        <div
          class="drop-zone mini-drop-zone"
          :class="{ 'is-dragover': isDraggingYaml, 'has-error': yamlStatus === 'invalid', 'has-success': yamlStatus === 'valid' }"
          @dragover.prevent="isDraggingYaml = true"
          @dragleave.prevent="isDraggingYaml = false"
          @drop.prevent="onYamlDrop"
          @click="$refs.yamlInput.click()"
        >
          <input type="file" ref="yamlInput" @change="onYamlChange" class="d-none" accept=".yaml,.yml" />
          <div class="drop-content text-center text-sm">
            <p v-if="!yamlFile" class="m-0 text-muted">Drop a custom .yaml configuration file to override the default Ogre config</p>
            <p v-else class="m-0 text-primary font-medium">{{ yamlFile.name }}</p>
          </div>
        </div>
        <p v-if="yamlError" class="text-xs mt-1 text-danger">{{ yamlError }}</p>
      </div>

      <!-- Submit Button -->
      <div class="action-row">
        <button
          type="submit"
          class="btn btn-primary btn-block btn-lg"
          :disabled="isUploading || !selectedFile || yamlStatus === 'invalid'"
        >
          <span v-if="!isUploading" class="d-flex align-center justify-center gap-2">
            Upload &amp; Start Analysis
          </span>
          <span v-else class="d-flex flex-col align-center w-full">
            <span class="mb-1 text-sm font-bold">{{ uploadLabel || `Uploading... ${uploadProgress}%` }}</span>
            <div class="progress-bar-container">
              <div class="progress-bar-fill" :style="{ width: uploadProgress + '%' }"></div>
            </div>
          </span>
        </button>
      </div>
    </form>

    <transition name="fade">
      <div v-if="statusMsg" :class="['status-alert mt-4', statusType]">
        <div class="d-flex align-center justify-center gap-2 font-medium">
          <span v-if="statusType === 'success'">✅</span>
          <span v-else-if="statusType === 'error'">❌</span>
          <span v-else>ℹ️</span>
          {{ statusMsg }}
        </div>
      </div>
    </transition>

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
import { ref, onMounted, reactive, watch } from 'vue'
import jsyaml from 'js-yaml'
import { uploadArchiveInChunks } from '../utils/chunkedUpload'

const emit = defineEmits(['upload-success'])

const caseName = ref('')
const machineName = ref('')
const archiveType = ref('ORC')
const archivePassword = ref('')

const selectedFile = ref(null)
const yamlFile = ref(null)
const yamlContent = ref(null)
const yamlError = ref('')
const yamlStatus = ref('none')

const isDraggingFile = ref(false)
const isDraggingYaml = ref(false)

const isUploading = ref(false)
const uploadProgress = ref(0)
const uploadLabel = ref('')
const statusMsg = ref('')
const statusType = ref('info')

const selectedModules = reactive({})
const modulesByCategory = reactive({
  preprocessor: [],
  pipeline: [],
  standalone: [],
  postprocessor: [],
  export: []
})

const tooltip = reactive({
  visible: false,
  top: 0,
  left: 0,
  above: true,
  title: '',
  badge: '',
  text: ''
})

const visibleCategories = [
  { key: 'preprocessor', title: '1. Pre-processing (Optional)' },
  { key: 'pipeline', title: '2. DFIR-Ogre Parsers' },
  { key: 'standalone', title: '3. Complementary Parsers' },
  { key: 'postprocessor', title: '4. Post-processing' },
  { key: 'export', title: '5. SIEM Exports' }
]

const MANDATORY_MODULES = ['extract', 'ogre_preprocessor', 'ogre_generic']
const EXPORT_MODULES = ['wazuh', 'elk']
const STANDALONE_MODULES = ['process', 'network', 'system_info', 'scripts', 'forensic_extras', 'iis_logs', 'text_logs']
const DEFAULT_DISABLED = ['restore', 'rename_from_orc', 'elk']

const MODULE_META = {
  restore: {
    label: 'Reconstruct Windows Folder Tree',
    badge: 'Optional · Slow',
    description: 'Rebuilds the full Windows directory hierarchy (C:\\Windows\\...) inside extracted/restaured/ instead of a flat folder. Useful for manual browsing, but slower on large archives.'
  },
  rename_from_orc: {
    label: 'Rename ORC Files via GetThis',
    badge: 'ORC only · Slow',
    description: 'Renames artifacts extracted by DFIR-ORC back to their original names using GetThis.csv mappings (disabled by default; fast regex renaming remains active automatically).'
  },
  ogre_evtx: {
    label: 'Windows Event Logs (EVTX)',
    badge: 'Ogre · Recommended',
    description: 'Converts windows_events.jsonl files produced by DFIR-Ogre into readable CSVs (Security, System, PowerShell, RDP, WMI, TaskScheduler, Defender, etc.).'
  },
  ogre_hive: {
    label: 'Registry Hives & Amcache',
    badge: 'Ogre · Recommended',
    description: 'Parses Registry hives extracted by DFIR-Ogre (SYSTEM, SOFTWARE, SAM, NTUSER, Amcache, AppCompatCache, Services, UserAssist, Shellbags, Autoruns) into CSVs.'
  },
  ogre_mft: {
    label: 'NTFS File System ($MFT)',
    badge: 'Ogre · Recommended',
    description: 'Parses $MFT records from DFIR-Ogre into a full MACB timeline CSV (4 entries per file: Created, Modified, Accessed, Changed).'
  },
  ogre_disk: {
    label: 'Disk, USN Journal & VSS',
    badge: 'Ogre · Recommended',
    description: 'Parses disk artifacts processed by DFIR-Ogre: NTFS $UsnJrnl (USNInfo), Volume Shadow Copies (VSS), and volume statistics.'
  },
  ogre_process: {
    label: 'Processes & Scheduled Tasks',
    badge: 'Ogre · Recommended',
    description: 'Extracts running processes and scheduled tasks structured by DFIR-Ogre into dedicated CSV files.'
  },
  ogre_lnk: {
    label: 'LNK Shortcuts & JumpLists',
    badge: 'Ogre · Recommended',
    description: 'Parses .lnk shortcuts and JumpLists analyzed by DFIR-Ogre (target paths, command-line arguments, timestamps).'
  },
  ogre_prefetch: {
    label: 'Prefetch Executions (.pf)',
    badge: 'Ogre · Recommended',
    description: 'Parses Windows Prefetch files processed by DFIR-Ogre to trace executed binaries and loaded file/DLL hints.'
  },
  ogre_srum: {
    label: 'Network & App Activity (SRUM)',
    badge: 'Ogre · Recommended',
    description: 'Parses the SRUDB.dat database extracted by DFIR-Ogre (per-application network usage, bandwidth, and execution history).'
  },
  ogre_webhistory: {
    label: 'Web Browser History',
    badge: 'Ogre · Recommended',
    description: 'Parses browsing history, downloads, and browser extensions for Chrome, Firefox, and Edge/IE extracted by DFIR-Ogre.'
  },
  ogre_systeminfo: {
    label: 'System Information (Ogre)',
    badge: 'Ogre · Recommended',
    description: 'Extracts and formats system metadata structured by DFIR-Ogre into CSV.'
  },
  process: {
    label: 'Processes & Autoruns (Raw)',
    badge: 'Complementary',
    description: 'Directly parses raw DFIR-ORC / Sysinternals outputs (Autoruns, ListDLLs, Handle, PsService, process listings) not handled by Ogre.'
  },
  forensic_extras: {
    label: 'Forensic Extras ($J, Defender, Tasks, PS)',
    badge: 'Complementary',
    description: 'Parses KAPE raw $Extend/$J (USN Journal), PowerShell ConsoleHost_history, Windows Defender MPLog/MPDetection, Scheduled Task XMLs, WMI EventConsumer.txt, and AD_computers.csv.'
  },
  network: {
    label: 'Network Connections & Config',
    badge: 'Complementary',
    description: 'Directly parses raw network artifacts (netstat, tcpvcon, ARP cache, DNS records, routing tables, BITS jobs).'
  },
  system_info: {
    label: 'SystemInfo & Hotfixes (Raw)',
    badge: 'Complementary',
    description: 'Directly parses raw Systeminfo output to extract OS version, build, uptime, domain, and installed patches.'
  },
  scripts: {
    label: 'Custom Scripts Outputs',
    badge: 'Complementary',
    description: 'Processes additional custom collector script outputs included in the archive.'
  },
  iis_logs: {
    label: 'IIS & Web Logs (u_ex*, HTTPERR)',
    badge: 'Complementary · Recommended',
    description: 'Parses Microsoft IIS W3C logs (u_ex*.log), HTTPERR, and iis.log (deduplicating ORC shortnames) into iis_access.csv, iis_suspicious.csv, iis_summary.csv, iis_httperr.csv, and iis_setup.csv.'
  },
  text_logs: {
    label: 'Windows TextLogs (SetupAPI, NetSetup, SCCM...)',
    badge: 'Complementary · Recommended',
    description: 'Parses Windows text logs from DFIR-ORC TextLogs/ and KAPE: setupapi (USB/drivers), NetSetup.LOG, scesetup.log, PFRO.log, pfirewall.log, netlogon.log, SCCM CMTrace, CBS.log, DHCP, and hosts.'
  },
  ogre_timeline: {
    label: 'Full Timeline (DFIR-Ogre)',
    badge: 'ORC only · Post-processing',
    description: 'Generates a complete chronological timeline using the native dfir-ogre timeline engine (DFIR-ORC collections only).'
  },
  create_timeline: {
    label: 'Unified Small Timeline (CSV)',
    badge: 'Post-processing',
    description: 'Merges all timestamped CSVs in parsed_for_human/ into a single chronologically sorted small_timeline.csv with an ArtifactType column.'
  },
  clean_duplicates: {
    label: 'CSV Deduplication',
    badge: 'Post-processing',
    description: 'Removes exact duplicate rows across generated CSV files to keep exports compact.'
  },
  ai_export: {
    label: 'AI-Optimized Export (parsed_for_ia)',
    badge: 'AI · Recommended',
    description: 'Generates normalized JSONL artifacts, high_signal_timeline.jsonl, host_summary.json, schema_catalog.json, and timeline_buckets.json inside parsed/parsed_for_ia/ for fast AI agent triage.'
  },
  wazuh: {
    label: 'Ship to Wazuh (Vector)',
    badge: 'SIEM',
    description: 'Normalizes parsed artifacts (EVTX, Registry, LNK, Prefetch, Network, Processes, etc.) into ECS JSONL in siemIngestion/ for Vector shipping to Wazuh.'
  },
  elk: {
    label: 'Ship to Elasticsearch (Vector)',
    badge: 'SIEM',
    description: 'Normalizes parsed artifacts into ECS JSONL (vector_export_elk.jsonl) for Elasticsearch / Kibana ingestion.'
  }
}

const formatName = (name) => {
  return name.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase())
}

const getLabel = (name) => {
  return MODULE_META[name]?.label || formatName(name)
}

const getDescription = (mod) => {
  return MODULE_META[mod.name]?.description || mod.description || 'No description available.'
}

const getBadge = (mod) => {
  if (MODULE_META[mod.name]?.badge) return MODULE_META[mod.name].badge
  return [mod.importance, mod.speed].filter(Boolean).join(' · ')
}

const showTooltip = (event, mod) => {
  const rowEl = event.currentTarget.closest('.module-item') || event.currentTarget
  const rect = rowEl.getBoundingClientRect()
  const tooltipWidth = 320
  const margin = 12
  let left = rect.left + rect.width / 2 - tooltipWidth / 2
  left = Math.max(margin, Math.min(left, window.innerWidth - tooltipWidth - margin))

  const placeAbove = rect.top > 180
  tooltip.title = getLabel(mod.name)
  tooltip.badge = getBadge(mod)
  tooltip.text = getDescription(mod)
  tooltip.left = left
  tooltip.top = placeAbove ? rect.top - 10 : rect.bottom + 10
  tooltip.above = placeAbove
  tooltip.visible = true
}

const hideTooltip = () => {
  tooltip.visible = false
}

const isModuleVisible = (moduleName) => {
  if (MANDATORY_MODULES.includes(moduleName)) return false
  return (
    moduleName.startsWith('ogre')
    || ['wazuh', 'elk', 'rename_from_orc', 'restore', 'create_timeline', 'clean_duplicates', 'ai_export'].includes(moduleName)
    || STANDALONE_MODULES.includes(moduleName)
  )
}

const isModuleDisabled = (moduleName) => {
  if (archiveType.value === 'KAPE' && (moduleName === 'rename_from_orc' || moduleName === 'ogre_timeline')) return true
  return false
}

const visibleCount = (category) => {
  return modulesByCategory[category].filter(m => isModuleVisible(m.name)).length
}

const activeCount = (category) => {
  return modulesByCategory[category].filter(m => isModuleVisible(m.name) && selectedModules[m.name] && !isModuleDisabled(m.name)).length
}

const selectAll = (category) => {
  modulesByCategory[category].forEach(mod => {
    if (isModuleVisible(mod.name) && !isModuleDisabled(mod.name)) {
      selectedModules[mod.name] = true
    }
  })
}

const deselectAll = (category) => {
  modulesByCategory[category].forEach(mod => {
    if (isModuleVisible(mod.name) && !isModuleDisabled(mod.name)) {
      selectedModules[mod.name] = false
    }
  })
}

const applyRecommendedPreset = () => {
  Object.values(modulesByCategory).flat().forEach(mod => {
    if (!isModuleVisible(mod.name)) return
    selectedModules[mod.name] = !DEFAULT_DISABLED.includes(mod.name) && !isModuleDisabled(mod.name)
  })
}

watch(archiveType, (newType) => {
  if (newType === 'KAPE') {
    selectedModules['rename_from_orc'] = false
    selectedModules['ogre_timeline'] = false
  } else if (newType === 'ORC') {
    selectedModules['ogre_timeline'] = true
  }
})

const sortPipelines = (pipelines) => {
  Object.keys(modulesByCategory).forEach(k => modulesByCategory[k] = [])

  pipelines.forEach(mod => {
    if (MANDATORY_MODULES.includes(mod.name)) {
      selectedModules[mod.name] = true
      return
    }

    selectedModules[mod.name] = !DEFAULT_DISABLED.includes(mod.name)

    if (EXPORT_MODULES.includes(mod.name)) {
      modulesByCategory.export.push(mod)
    } else if (STANDALONE_MODULES.includes(mod.name)) {
      modulesByCategory.standalone.push(mod)
    } else if (mod.type === 'preprocessor') {
      modulesByCategory.preprocessor.push(mod)
    } else if (mod.type === 'postprocessor') {
      modulesByCategory.postprocessor.push(mod)
    } else {
      modulesByCategory.pipeline.push(mod)
    }
  })
}

const fetchPipelines = async () => {
  try {
    const response = await fetch('/api/pipelines')
    const data = await response.json()
    if (data.status === 'OK' && data.pipelines) {
      sortPipelines(data.pipelines)
    } else {
      useFallbackPipelines()
    }
  } catch (err) {
    console.error('Failed to fetch pipelines:', err)
    useFallbackPipelines()
  }
}

const useFallbackPipelines = () => {
  const fallback = [
    { name: 'restore', type: 'preprocessor' },
    { name: 'rename_from_orc', type: 'preprocessor' },
    { name: 'ogre_evtx', type: 'pipeline' },
    { name: 'ogre_hive', type: 'pipeline' },
    { name: 'ogre_mft', type: 'pipeline' },
    { name: 'ogre_disk', type: 'pipeline' },
    { name: 'ogre_process', type: 'pipeline' },
    { name: 'ogre_lnk', type: 'pipeline' },
    { name: 'ogre_prefetch', type: 'pipeline' },
    { name: 'ogre_srum', type: 'pipeline' },
    { name: 'ogre_webhistory', type: 'pipeline' },
    { name: 'ogre_systeminfo', type: 'pipeline' },
    { name: 'process', type: 'pipeline' },
    { name: 'network', type: 'pipeline' },
    { name: 'system_info', type: 'pipeline' },
    { name: 'scripts', type: 'pipeline' },
    { name: 'forensic_extras', type: 'pipeline' },
    { name: 'ogre_timeline', type: 'postprocessor' },
    { name: 'create_timeline', type: 'postprocessor' },
    { name: 'clean_duplicates', type: 'postprocessor' },
    { name: 'ai_export', type: 'postprocessor' },
    { name: 'wazuh', type: 'postprocessor' },
    { name: 'elk', type: 'postprocessor' }
  ]
  sortPipelines(fallback)
}

onMounted(() => {
  fetchPipelines()
})

const formatBytes = (bytes, decimals = 2) => {
  if (bytes === 0) return '0 Bytes'
  const k = 1024
  const dm = decimals < 0 ? 0 : decimals
  const sizes = ['Bytes', 'KB', 'MB', 'GB', 'TB']
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i]
}

const handleFile = (file) => {
  if (!file) return
  selectedFile.value = file
}

const onFileChange = (e) => handleFile(e.target.files[0])
const onFileDrop = (e) => {
  isDraggingFile.value = false
  if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0])
}

const validateYaml = (file) => {
  if (!file) {
    yamlFile.value = null
    yamlContent.value = null
    yamlError.value = ''
    yamlStatus.value = 'none'
    return
  }

  const reader = new FileReader()
  reader.onload = (evt) => {
    try {
      const content = evt.target.result
      jsyaml.load(content)
      yamlContent.value = content
      yamlError.value = ''
      yamlFile.value = file
      yamlStatus.value = 'valid'
    } catch (err) {
      yamlError.value = 'Invalid YAML format: ' + err.message
      yamlContent.value = null
      yamlFile.value = file
      yamlStatus.value = 'invalid'
    }
  }
  reader.readAsText(file)
}

const onYamlChange = (e) => validateYaml(e.target.files[0])
const onYamlDrop = (e) => {
  isDraggingYaml.value = false
  if (e.dataTransfer.files.length) validateYaml(e.dataTransfer.files[0])
}

const handleUpload = async () => {
  if (!selectedFile.value) return

  isUploading.value = true
  statusMsg.value = 'Uploading archive in chunks...'
  statusType.value = 'info'
  uploadProgress.value = 0
  uploadLabel.value = 'Preparing upload...'

  const parserConfig = {}
  for (const [key, val] of Object.entries(selectedModules)) {
    if (isModuleVisible(key) && !isModuleDisabled(key)) {
      parserConfig[key] = val ? 1 : 0
    } else {
      parserConfig[key] = 0
    }
  }
  MANDATORY_MODULES.forEach(m => {
    parserConfig[m] = 1
  })

  const artefactConfig = {}
  if (yamlContent.value) artefactConfig.custom_ogre_yaml_content = yamlContent.value
  if (archivePassword.value) artefactConfig.archive_password = archivePassword.value

  const jsonData = {
    caseName: caseName.value,
    machineName: machineName.value,
    archiveType: archiveType.value,
    parser_config: parserConfig,
    artefact_config: artefactConfig
  }

  try {
    await uploadArchiveInChunks({
      file: selectedFile.value,
      mode: 'ogre',
      jsonData,
      onProgress: ({ percent, label }) => {
        uploadProgress.value = percent
        uploadLabel.value = label
        statusMsg.value = label
      }
    })

    isUploading.value = false
    uploadLabel.value = ''
    statusMsg.value = 'Task successfully submitted!'
    statusType.value = 'success'
    emit('upload-success')

    setTimeout(() => {
      caseName.value = ''
      machineName.value = ''
      archivePassword.value = ''
      selectedFile.value = null
      yamlFile.value = null
      yamlContent.value = null
      yamlStatus.value = 'none'
      statusMsg.value = ''
    }, 3000)
  } catch (err) {
    isUploading.value = false
    uploadLabel.value = ''
    if (err.status === 401) {
      window.location.href = '/login_page'
      return
    }
    statusMsg.value = `Upload failed: ${err.message}`
    statusType.value = 'error'
  }
}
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

.form-row {
  display: flex;
  gap: 1.25rem;
  flex-wrap: wrap;
}

.form-group {
  display: flex;
  flex-direction: column;
  gap: 0.45rem;
}

.flex-1 {
  flex: 1 1 200px;
}

.field-label {
  font-size: 0.76rem;
  font-weight: 700;
  color: var(--text-secondary);
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

.label-opt {
  text-transform: none;
  font-weight: 500;
  color: var(--text-muted);
}

/* Modules Section */
.section-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  gap: 1rem;
  flex-wrap: wrap;
  margin-bottom: 1.1rem;
}

.section-title {
  margin: 0;
  font-size: 0.85rem;
  font-weight: 700;
  color: #cbd5e1;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

.section-hint {
  margin: 0.25rem 0 0 0;
  font-size: 0.8rem;
  color: var(--text-muted);
}

.module-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 1.25rem;
}

.module-card {
  background: var(--bg-card);
  border: 1px solid var(--border-color);
  border-radius: var(--radius-lg);
  display: flex;
  flex-direction: column;
}

.module-card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 0.9rem 1.05rem;
  border-bottom: 1px solid var(--border-color);
  gap: 0.5rem;
}

.card-title-group {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  min-width: 0;
}

.module-category-title {
  font-size: 0.76rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  margin: 0;
  color: #e2e8f0;
}

.count-pill {
  font-size: 0.7rem;
  font-weight: 700;
  color: var(--text-secondary);
  background: rgba(30, 41, 59, 0.9);
  border: 1px solid var(--border-color);
  padding: 0.1rem 0.5rem;
  border-radius: 999px;
  white-space: nowrap;
}

.module-actions {
  display: flex;
  gap: 0.2rem;
}

.module-list {
  padding: 0.75rem 0.9rem 1rem 0.9rem;
  max-height: 310px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 0.4rem;
}

.module-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.65rem;
  padding: 0.55rem 0.75rem;
  border-radius: var(--radius-md);
  border: 1px solid transparent;
  transition: var(--transition);
}

.module-item:hover {
  background: rgba(30, 41, 59, 0.65);
  border-color: var(--border-color);
}

.module-item.active-item {
  background: rgba(16, 185, 129, 0.06);
}

.module-item.disabled-item {
  opacity: 0.42;
}

.module-label-wrap {
  display: flex;
  align-items: center;
  gap: 0.45rem;
  min-width: 0;
  flex: 1;
}

.module-label {
  margin: 0;
  font-size: 0.875rem;
  font-weight: 500;
  color: #e2e8f0;
  cursor: pointer;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.module-item.disabled-item .module-label {
  cursor: not-allowed;
}

.info-icon {
  flex-shrink: 0;
  width: 18px;
  height: 18px;
  border-radius: 50%;
  border: 1px solid rgba(148, 163, 184, 0.4);
  background: rgba(30, 41, 59, 0.75);
  color: var(--text-secondary);
  font-size: 0.68rem;
  font-weight: 700;
  line-height: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: help;
  padding: 0;
  transition: var(--transition);
}

.module-item:hover .info-icon,
.info-icon:focus {
  border-color: #818cf8;
  color: #e0e7ff;
  background: rgba(99, 102, 241, 0.28);
  outline: none;
}

/* Drop Zone */
.drop-zone {
  border: 2px dashed rgba(148, 163, 184, 0.28);
  border-radius: var(--radius-lg);
  padding: 2rem 1.25rem;
  transition: var(--transition);
  cursor: pointer;
  background: rgba(15, 23, 42, 0.35);
  display: flex;
  justify-content: center;
  align-items: center;
}

.drop-zone:hover, .drop-zone.is-dragover {
  border-color: var(--accent-color);
  background: rgba(99, 102, 241, 0.08);
}

.drop-zone.has-file {
  border-style: solid;
  border-color: var(--success);
  background: rgba(16, 185, 129, 0.08);
}

.mini-drop-zone {
  padding: 1rem 1.25rem;
  border-radius: var(--radius-md);
}

.mini-drop-zone.has-error {
  border-color: var(--danger);
  background: rgba(239, 68, 68, 0.06);
}

.mini-drop-zone.has-success {
  border-color: var(--success);
  background: rgba(16, 185, 129, 0.06);
}

.upload-icon {
  font-size: 2rem;
  display: block;
}

.drop-content p span {
  color: #818cf8;
  text-decoration: underline;
}

.progress-bar-container {
  width: 100%;
  height: 6px;
  background: rgba(255, 255, 255, 0.2);
  border-radius: 4px;
  overflow: hidden;
  margin-top: 0.5rem;
}

.progress-bar-fill {
  height: 100%;
  background: #ffffff;
  transition: width 0.2s ease;
}

.status-alert {
  padding: 0.9rem 1rem;
  border-radius: var(--radius-lg);
}
.status-alert.info { background: rgba(99, 102, 241, 0.12); border: 1px solid rgba(99, 102, 241, 0.25); color: #c7d2fe; }
.status-alert.success { background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.25); color: #a7f3d0; }
.status-alert.error { background: rgba(239, 68, 68, 0.12); border: 1px solid rgba(239, 68, 68, 0.25); color: #fecaca; }

.fade-enter-active, .fade-leave-active {
  transition: opacity 0.25s ease;
}
.fade-enter-from, .fade-leave-to {
  opacity: 0;
}
</style>
