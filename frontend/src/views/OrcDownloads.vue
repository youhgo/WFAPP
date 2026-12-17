<template>
  <div class="container animate-fade-in orc-downloads-page">
    <!-- Header -->
    <header class="page-header mb-4">
      <div class="d-flex align-center justify-between flex-wrap gap-2">
        <div>
          <h1 class="text-2xl font-bold m-0 d-flex align-center gap-2">
            <svg class="header-icon text-indigo-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
            </svg>
            DFIR Collectors &amp; Binaries (ORC / UAC)
          </h1>
          <p class="text-muted mt-1">
            Download pre-packaged DFIR-ORC (Windows x64) and UAC (Linux / Unix) collectors tailored to your incident response workflows.
          </p>
        </div>
        <div class="d-flex align-center gap-2">
          <button @click="fetchBinariesInfo" class="btn btn-secondary btn-sm" title="Check availability">
            <svg class="w-4 h-4 mr-1" :class="{ 'animate-spin': isLoading }" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
            </svg>
            Refresh
          </button>
        </div>
      </div>
    </header>

    <!-- Global Toast Alert -->
    <transition name="fade">
      <div v-if="toast.show" :class="['toast-alert', `toast-${toast.type}`]">
        <svg v-if="toast.type === 'success'" class="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7" />
        </svg>
        <svg v-else-if="toast.type === 'error'" class="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
        </svg>
        <svg v-else class="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
        </svg>
        <span class="flex-1">{{ toast.message }}</span>
        <button @click="toast.show = false" class="close-toast-btn">✕</button>
      </div>
    </transition>

    <!-- Binaries Grid -->
    <div class="binaries-grid mb-6">
      <!-- 1. Classic Config -->
      <div class="glass-panel binary-card d-flex flex-col">
        <div class="card-top p-4 flex-1">
          <div class="d-flex justify-between align-start mb-3">
            <div class="binary-icon-box icon-classic">
              <svg class="w-6 h-6 text-indigo-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
              </svg>
            </div>
            <span class="badge badge-indigo">Standard</span>
          </div>

          <h3 class="text-xl font-bold text-white mb-1">DFIR-ORC Classic</h3>
          <p class="text-xs font-mono text-indigo-300 mb-3">DFIR-Orc.exe</p>
          <p class="text-sm text-slate-300 mb-4 leading-relaxed">
            Full standard configuration for online systems. Collects all critical Windows operating system forensic artifacts.
          </p>

          <!-- Feature Tags -->
          <div class="tags-container mb-4">
            <span class="tag-pill">$MFT</span>
            <span class="tag-pill">EVTX Logs</span>
            <span class="tag-pill">SAM/SYS Hives</span>
            <span class="tag-pill">Autoruns</span>
            <span class="tag-pill">Browsers</span>
          </div>
        </div>

        <div class="card-bottom p-4 border-t bg-slate-900/40">
          <div class="d-flex justify-between align-center text-xs text-muted mb-3">
            <span>Size: <strong class="text-white">{{ getBinarySize('classic', '8.14 MB') }}</strong></span>
            <span>Arch: <strong class="text-white">x64 (PE)</strong></span>
          </div>
          <button 
            @click="downloadBinary('/api/download/dfir-orc-full', 'DFIR-Orc.exe', 'classic')" 
            class="btn btn-primary w-full"
            :disabled="downloadingId === 'classic'"
          >
            <svg v-if="downloadingId !== 'classic'" class="w-4 h-4 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
            </svg>
            <svg v-else class="w-4 h-4 mr-2 animate-spin" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
            </svg>
            {{ downloadingId === 'classic' ? 'Downloading...' : 'Download (.exe)' }}
          </button>
        </div>
      </div>

      <!-- 2. Offline Mode -->
      <div class="glass-panel binary-card d-flex flex-col">
        <div class="card-top p-4 flex-1">
          <div class="d-flex justify-between align-start mb-3">
            <div class="binary-icon-box icon-offline">
              <svg class="w-6 h-6 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636" />
              </svg>
            </div>
            <span class="badge badge-emerald">Air-Gapped</span>
          </div>

          <h3 class="text-xl font-bold text-white mb-1">DFIR-ORC Offline</h3>
          <p class="text-xs font-mono text-emerald-300 mb-3">DFIR-Orc_offline.exe</p>
          <p class="text-sm text-slate-300 mb-4 leading-relaxed">
            Profile tailored for isolated or air-gapped hosts. Automatically saves the resulting archive locally on removable media or the target disk.
          </p>

          <!-- Feature Tags -->
          <div class="tags-container mb-4">
            <span class="tag-pill">Local Storage</span>
            <span class="tag-pill">No Network</span>
            <span class="tag-pill">USB / Removable</span>
            <span class="tag-pill">Isolated / OT</span>
          </div>
        </div>

        <div class="card-bottom p-4 border-t bg-slate-900/40">
          <div class="d-flex justify-between align-center text-xs text-muted mb-3">
            <span>Size: <strong class="text-white">{{ getBinarySize('offline', '8.13 MB') }}</strong></span>
            <span>Arch: <strong class="text-white">x64 (PE)</strong></span>
          </div>
          <button 
            @click="downloadBinary('/api/download/dfir-orc-offlinemode', 'DFIR-Orc_offline.exe', 'offline')" 
            class="btn btn-emerald w-full"
            :disabled="downloadingId === 'offline'"
          >
            <svg v-if="downloadingId !== 'offline'" class="w-4 h-4 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
            </svg>
            <svg v-else class="w-4 h-4 mr-2 animate-spin" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
            </svg>
            {{ downloadingId === 'offline' ? 'Downloading...' : 'Download (.exe)' }}
          </button>
        </div>
      </div>

      <!-- 3. WMemory -->
      <div class="glass-panel binary-card d-flex flex-col">
        <div class="card-top p-4 flex-1">
          <div class="d-flex justify-between align-start mb-3">
            <div class="binary-icon-box icon-wmem">
              <svg class="w-6 h-6 text-purple-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 3v2m6-2v2M9 19v2m6-2v2M5 9H3m2 6H3m18-6h-2m2 6h-2M12 6V3m0 18v-3" />
              </svg>
            </div>
            <span class="badge badge-purple">RAM Live</span>
          </div>

          <h3 class="text-xl font-bold text-white mb-1">DFIR-ORC WMemory</h3>
          <p class="text-xs font-mono text-purple-300 mb-3">DFIR-Orc_wmem.exe</p>
          <p class="text-sm text-slate-300 mb-4 leading-relaxed">
            Includes full live physical memory (RAM) acquisition alongside vital OS forensic artifacts for deep investigation.
          </p>

          <!-- Feature Tags -->
          <div class="tags-container mb-4">
            <span class="tag-pill">RAM Memory Dump</span>
            <span class="tag-pill">WinPmem</span>
            <span class="tag-pill">Live Triage</span>
            <span class="tag-pill">Volatile Processes</span>
          </div>
        </div>

        <div class="card-bottom p-4 border-t bg-slate-900/40">
          <div class="d-flex justify-between align-center text-xs text-muted mb-3">
            <span>Size: <strong class="text-white">{{ getBinarySize('wmem', '8.14 MB') }}</strong></span>
            <span>Arch: <strong class="text-white">x64 (PE)</strong></span>
          </div>
          <button 
            @click="downloadBinary('/api/download/dfir-orc-wmem', 'DFIR-Orc_wmem.exe', 'wmem')" 
            class="btn btn-purple w-full"
            :disabled="downloadingId === 'wmem'"
          >
            <svg v-if="downloadingId !== 'wmem'" class="w-4 h-4 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
            </svg>
            <svg v-else class="w-4 h-4 mr-2 animate-spin" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
            </svg>
            {{ downloadingId === 'wmem' ? 'Downloading...' : 'Download (.exe)' }}
          </button>
        </div>
      </div>

      <!-- 4. UAC (Linux / Unix) -->
      <div class="glass-panel binary-card d-flex flex-col">
        <div class="card-top p-4 flex-1">
          <div class="d-flex justify-between align-start mb-3">
            <div class="binary-icon-box icon-classic">
              <svg class="w-6 h-6 text-amber-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z" />
              </svg>
            </div>
            <span class="badge badge-indigo">Linux / Unix</span>
          </div>

          <h3 class="text-xl font-bold text-white mb-1">UAC Collector</h3>
          <p class="text-xs font-mono text-indigo-300 mb-3">uac.zip</p>
          <p class="text-sm text-slate-300 mb-4 leading-relaxed">
            Unix-like Artifacts Collector (UAC) for agentless live forensic collection on Linux, macOS, ESXi, and Unix systems.
          </p>

          <!-- Feature Tags -->
          <div class="tags-container mb-4">
            <span class="tag-pill">Bodyfile</span>
            <span class="tag-pill">Live Response</span>
            <span class="tag-pill">/var/log</span>
            <span class="tag-pill">Persistence</span>
            <span class="tag-pill">Shell History</span>
          </div>
        </div>

        <div class="card-bottom p-4 border-t bg-slate-900/40">
          <div class="d-flex justify-between align-center text-xs text-muted mb-3">
            <span>Size: <strong class="text-white">{{ getBinarySize('uac', '72.25 MB') }}</strong></span>
            <span>OS: <strong class="text-white">Linux / Unix</strong></span>
          </div>
          <button
            @click="downloadBinary('/api/download/uac', 'uac.zip', 'uac')"
            class="btn btn-primary w-full"
            :disabled="downloadingId === 'uac'"
          >
            <svg v-if="downloadingId !== 'uac'" class="w-4 h-4 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
            </svg>
            <svg v-else class="w-4 h-4 mr-2 animate-spin" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
            </svg>
            {{ downloadingId === 'uac' ? 'Downloading...' : 'Download (.zip)' }}
          </button>
        </div>
      </div>
    </div>

    <!-- Deployment & Instructions Guide -->
    <div class="glass-panel p-4 deployment-guide">
      <div class="d-flex align-center justify-between mb-3 pb-2 border-b flex-wrap gap-2">
        <h2 class="text-lg font-bold m-0 d-flex align-center gap-2">
          <svg class="w-5 h-5 text-indigo-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z" />
          </svg>
          Deployment Guide &amp; Quick Commands
        </h2>
        <div class="tabs-nav d-flex gap-1">
          <button 
            @click="activeDocTab = 'cmd'" 
            :class="['tab-pill', activeDocTab === 'cmd' ? 'active' : '']"
          >
            PowerShell / CMD
          </button>
          <button 
            @click="activeDocTab = 'bulk'" 
            :class="['tab-pill', activeDocTab === 'bulk' ? 'active' : '']"
          >
            Bulk Ingestion
          </button>
          <button 
            @click="activeDocTab = 'tips'" 
            :class="['tab-pill', activeDocTab === 'tips' ? 'active' : '']"
          >
            Best Practices
          </button>
        </div>
      </div>

      <!-- Tab 1: Commands -->
      <div v-if="activeDocTab === 'cmd'" class="tab-content animate-fade-in">
        <p class="text-sm text-slate-300 mb-3">
          Run the binary in an elevated command prompt (Administrator or <code>NT AUTHORITY\SYSTEM</code>):
        </p>

        <div class="code-box mb-3">
          <div class="text-muted mb-1"># 1. Standard execution (Classic)</div>
          <span class="text-emerald-400">.\DFIR-Orc.exe</span> /config=config\WolfLauncher.xml /out=C:\Temp\output.7z<br /><br />
          <div class="text-muted mb-1"># 2. Standalone offline execution</div>
          <span class="text-emerald-400">.\DFIR-Orc_offline.exe</span><br /><br />
          <div class="text-muted mb-1"># 3. Execution with memory acquisition</div>
          <span class="text-emerald-400">.\DFIR-Orc_wmem.exe</span>
        </div>
      </div>

      <!-- Tab 2: Bulk -->
      <div v-if="activeDocTab === 'bulk'" class="tab-content animate-fade-in">
        <p class="text-sm text-slate-300 mb-3">
          Once archives are collected from your endpoints, you can ingest them into WFAPP using two methods:
        </p>
        <ul class="text-sm text-slate-300 space-y-2 list-disc pl-5">
          <li><strong>Web Upload:</strong> Upload the archive directly from the <em>Dashboard</em> tab.</li>
          <li>
            <strong>Bulk Ingestion:</strong> Copy archives directly into the shared <code>bulk_ingest/</code> folder on the server.
            The <code>wapp_watcher</code> service automatically detects new archives, verifies file stability, and triggers parsing in the background.
          </li>
        </ul>
      </div>

      <!-- Tab 3: Tips -->
      <div v-if="activeDocTab === 'tips'" class="tab-content animate-fade-in">
        <div class="grid-tips">
          <div class="tip-card p-3 rounded-lg border">
            <h4 class="text-sm font-bold text-white mb-1">Administrator Privileges</h4>
            <p class="text-xs text-muted">
              Raw $MFT access and kernel-locked SAM hives require <code>SeBackupPrivilege</code> (run as Administrator or SYSTEM).
            </p>
          </div>
          <div class="tip-card p-3 rounded-lg border">
            <h4 class="text-sm font-bold text-white mb-1">EDR / Antivirus Exclusions</h4>
            <p class="text-xs text-muted">
              Some EDR agents block low-level access to <code>\\.\PhysicalDrive0</code> or the WinPmem driver. Add a temporary hash exclusion if needed.
            </p>
          </div>
          <div class="tip-card p-3 rounded-lg border">
            <h4 class="text-sm font-bold text-white mb-1">Disk Space</h4>
            <p class="text-xs text-muted">
              For the <em>WMemory</em> profile, ensure available free disk space on the target is at least equal to installed physical RAM.
            </p>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'

const isLoading = ref(false)
const downloadingId = ref(null)
const binariesInfo = ref([])
const activeDocTab = ref('cmd')

const toast = ref({
  show: false,
  message: '',
  type: 'info'
})

let toastTimeout = null
const showToast = (message, type = 'info') => {
  if (toastTimeout) clearTimeout(toastTimeout)
  toast.value = { show: true, message, type }
  toastTimeout = setTimeout(() => {
    toast.value.show = false
  }, 4500)
}

const fetchBinariesInfo = async () => {
  isLoading.value = true
  try {
    const res = await fetch('/api/binaries/info')
    if (res.ok) {
      binariesInfo.value = await res.json()
    }
  } catch (e) {
    console.error('Failed to load binaries info', e)
  } finally {
    isLoading.value = false
  }
}

const getBinarySize = (id, fallback) => {
  const item = binariesInfo.value.find(b => b.id === id)
  if (item && item.exists && item.size_mb) {
    return `${item.size_mb} MB`
  }
  return fallback
}

// Download handler with progress trigger
const downloadBinary = async (url, filename, id) => {
  downloadingId.value = id
  showToast(`Preparing download for ${filename}...`, 'info')

  try {
    const response = await fetch(url)
    if (!response.ok) {
      throw new Error(`Server error (${response.status})`)
    }

    const blob = await response.blob()
    const downloadUrl = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.style.display = 'none'
    a.href = downloadUrl
    a.download = filename
    document.body.appendChild(a)
    a.click()

    window.URL.revokeObjectURL(downloadUrl)
    a.remove()
    showToast(`${filename} downloaded successfully!`, 'success')
  } catch (error) {
    showToast(`Download failed: ${error.message}`, 'error')
  } finally {
    downloadingId.value = null
  }
}

onMounted(() => {
  fetchBinariesInfo()
})
</script>

<style scoped>
.header-icon {
  width: 28px;
  height: 28px;
}

.binaries-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 1.5rem;
}

@media (min-width: 768px) {
  .binaries-grid {
    grid-template-columns: repeat(2, 1fr);
  }
}

@media (min-width: 1120px) {
  .binaries-grid {
    grid-template-columns: repeat(3, 1fr);
  }
}

.binary-card {
  transition: transform 0.25s ease, box-shadow 0.25s ease;
  overflow: hidden;
}

.binary-card:hover {
  transform: translateY(-3px);
  box-shadow: 0 12px 28px rgba(0, 0, 0, 0.4);
}

.binary-icon-box {
  width: 48px;
  height: 48px;
  border-radius: var(--radius-md);
  display: flex;
  align-items: center;
  justify-content: center;
}

.icon-classic {
  background: rgba(99, 102, 241, 0.15);
  border: 1px solid rgba(99, 102, 241, 0.3);
}

.icon-offline {
  background: rgba(16, 185, 129, 0.15);
  border: 1px solid rgba(16, 185, 129, 0.3);
}

.icon-wmem {
  background: rgba(168, 85, 247, 0.15);
  border: 1px solid rgba(168, 85, 247, 0.3);
}

.btn-emerald {
  background-color: #059669;
  color: white;
  box-shadow: 0 4px 14px 0 rgba(16, 185, 129, 0.35);
}

.btn-emerald:hover {
  background-color: #047857;
  transform: translateY(-1px);
}

.btn-purple {
  background-color: #7c3aed;
  color: white;
  box-shadow: 0 4px 14px 0 rgba(124, 58, 237, 0.35);
}

.btn-purple:hover {
  background-color: #6d28d9;
  transform: translateY(-1px);
}

.tags-container {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
}

.tag-pill {
  font-size: 0.7rem;
  font-weight: 500;
  padding: 0.2rem 0.5rem;
  background: rgba(255, 255, 255, 0.05);
  border: 1px solid rgba(255, 255, 255, 0.08);
  border-radius: 4px;
  color: #94a3b8;
}

.tabs-nav {
  background: rgba(15, 23, 42, 0.6);
  padding: 0.25rem;
  border-radius: var(--radius-md);
  border: 1px solid rgba(255, 255, 255, 0.08);
}

.tab-pill {
  background: none;
  border: none;
  padding: 0.35rem 0.75rem;
  font-size: 0.8rem;
  font-weight: 500;
  color: #94a3b8;
  border-radius: 6px;
  cursor: pointer;
  transition: all 0.2s;
}

.tab-pill.active {
  background: var(--accent-color);
  color: white;
  box-shadow: 0 2px 8px rgba(99, 102, 241, 0.4);
}

.grid-tips {
  display: grid;
  grid-template-columns: 1fr;
  gap: 1rem;
}

@media (min-width: 768px) {
  .grid-tips {
    grid-template-columns: repeat(3, 1fr);
  }
}

.tip-card {
  background: rgba(15, 23, 42, 0.5);
  border-color: rgba(255, 255, 255, 0.08);
}

.border-b {
  border-bottom: 1px solid rgba(255, 255, 255, 0.08);
}

.border-t {
  border-top: 1px solid rgba(255, 255, 255, 0.08);
}

.close-toast-btn {
  background: none;
  border: none;
  color: currentColor;
  opacity: 0.7;
  cursor: pointer;
  padding: 0.2rem 0.4rem;
}
.close-toast-btn:hover {
  opacity: 1;
}

.w-4 { width: 1rem; }
.h-4 { height: 1rem; }
.w-5 { width: 1.25rem; }
.h-5 { height: 1.25rem; }
.w-6 { width: 1.5rem; }
.h-6 { height: 1.5rem; }
</style>
