<template>
  <div class="container animate-fade-in api-docs-page">
    <!-- Header -->
    <header class="page-header mb-4">
      <div class="d-flex align-center justify-between flex-wrap gap-3">
        <div>
          <h1 class="text-2xl font-bold m-0 d-flex align-center gap-2">
            <svg class="header-icon text-indigo-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4" />
            </svg>
            API Documentation
          </h1>
          <p class="text-muted mt-1 text-sm">
            Reference guide for automating Windows (DFIR-ORC / KAPE) and Linux (UAC) forensic ingestion, monitoring, and administration.
          </p>
        </div>

        <div class="d-flex align-center gap-2 flex-wrap">
          <router-link to="/users" class="btn btn-secondary btn-sm">
            Manage API Key
          </router-link>
        </div>
      </div>
    </header>

    <!-- Auth & Quick Setup Banner -->
    <section class="glass-panel p-4 mb-4">
      <div class="auth-grid">
        <div>
          <h2 class="text-lg font-bold mb-1">Authentication</h2>
          <p class="text-sm text-muted mb-2">
            All protected endpoints accept either an active session cookie or an API key passed via HTTP headers:
          </p>
          <div class="d-flex gap-2 flex-wrap mb-2">
            <code>X-API-Key: {{ displayKey }}</code>
            <code>Authorization: Bearer {{ displayKey }}</code>
          </div>
          <p class="text-xs text-muted">
            Base URL: <code>{{ baseUrl }}</code>
          </p>
        </div>

        <div class="preset-box">
          <div class="d-flex justify-between align-center mb-2">
            <span class="text-xs font-bold uppercase tracking-wider text-indigo-300">Live Payload Generator</span>
            <button @click="copyText(generatedCurl, 'quick')" class="btn btn-secondary btn-xs">
              {{ copiedId === 'quick' ? '✓ Copied' : 'Copy cURL' }}
            </button>
          </div>
          <div class="d-flex gap-1 mb-2">
            <button
              type="button"
              @click="quickMode = 'ogre_orc'"
              :class="['btn btn-xs flex-1', quickMode === 'ogre_orc' ? 'btn-primary' : 'btn-secondary']"
            >
              Windows ORC
            </button>
            <button
              type="button"
              @click="quickMode = 'ogre_kape'"
              :class="['btn btn-xs flex-1', quickMode === 'ogre_kape' ? 'btn-primary' : 'btn-secondary']"
            >
              Windows KAPE
            </button>
            <button
              type="button"
              @click="quickMode = 'uac'"
              :class="['btn btn-xs flex-1', quickMode === 'uac' ? 'btn-primary' : 'btn-secondary']"
            >
              Linux UAC
            </button>
          </div>
          <pre class="code-box text-xs m-0">{{ generatedCurl }}</pre>
        </div>
      </div>
    </section>

    <!-- Search & Category Filter -->
    <section class="filter-bar glass-panel p-3 mb-4">
      <div class="d-flex align-center justify-between flex-wrap gap-2">
        <div class="d-flex align-center gap-1 flex-wrap">
          <button
            v-for="cat in categories"
            :key="cat"
            type="button"
            @click="selectedCategory = cat"
            :class="['btn btn-sm', selectedCategory === cat ? 'btn-primary' : 'btn-ghost']"
          >
            {{ cat }}
          </button>
        </div>

        <div class="search-wrap">
          <input
            v-model="searchQuery"
            type="text"
            class="input-field search-input"
            placeholder="Search endpoints (e.g. parse_ogre, tasks, download)..."
          />
        </div>
      </div>
    </section>

    <!-- Endpoints List -->
    <div class="endpoints-list d-flex flex-col gap-3">
      <div v-if="filteredEndpoints.length === 0" class="glass-panel p-4 text-center text-muted text-sm">
        No endpoints match your current filter.
      </div>

      <article
        v-for="ep in filteredEndpoints"
        :key="ep.id"
        class="glass-panel endpoint-card"
      >
        <div class="endpoint-header" @click="toggleEndpoint(ep.id)">
          <div class="d-flex align-center gap-2 flex-wrap" style="min-width: 0; flex: 1;">
            <span :class="['method-badge', methodClass(ep.method)]">{{ ep.method }}</span>
            <code class="endpoint-path">{{ ep.path }}</code>
            <span v-if="ep.auth" class="badge badge-slate">{{ ep.auth }}</span>
          </div>
          <div class="d-flex align-center gap-2">
            <span class="endpoint-summary text-sm text-muted">{{ ep.summary }}</span>
            <span class="chevron text-muted">{{ expanded[ep.id] ? '▾' : '▸' }}</span>
          </div>
        </div>

        <div v-if="expanded[ep.id]" class="endpoint-body">
          <p class="text-sm text-slate-300 mb-3">{{ ep.description }}</p>

          <div v-if="ep.params && ep.params.length" class="mb-3">
            <h4 class="detail-heading">Parameters / Payload</h4>
            <div class="table-wrap">
              <table class="custom-table">
                <thead>
                  <tr>
                    <th>Field</th>
                    <th>Location</th>
                    <th>Type</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="p in ep.params" :key="p.name">
                    <td><code>{{ p.name }}</code></td>
                    <td class="text-xs text-muted">{{ p.in }}</td>
                    <td class="text-xs text-indigo-300">{{ p.type }}</td>
                    <td class="text-xs text-slate-300">{{ p.desc }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <div class="detail-grid">
            <div>
              <div class="d-flex justify-between align-center mb-1">
                <h4 class="detail-heading m-0">Example Request</h4>
                <button @click="copyText(ep.example(baseUrl, displayKey), ep.id)" class="btn btn-secondary btn-xs">
                  {{ copiedId === ep.id ? '✓ Copied' : 'Copy' }}
                </button>
              </div>
              <pre class="code-box text-xs">{{ ep.example(baseUrl, displayKey) }}</pre>
            </div>

            <div>
              <h4 class="detail-heading">Example Response</h4>
              <pre class="code-box text-xs response-box">{{ ep.response }}</pre>
            </div>
          </div>
        </div>
      </article>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { user as authUser } from '../auth'

const baseUrl = window.location.origin
const apiKey = ref('')
const copiedId = ref(null)
const quickMode = ref('ogre_orc')
const selectedCategory = ref('All')
const searchQuery = ref('')
const expanded = reactive({
  parse_ogre: true,
  parse_uac: true
})

const displayKey = computed(() => apiKey.value || authUser.value?.api_key || '<YOUR_API_KEY>')

const generatedCurl = computed(() => {
  if (quickMode.value === 'ogre_orc') {
    return `curl -k -X POST ${baseUrl}/api/parse/parse_ogre \\
  -H "X-API-Key: ${displayKey.value}" \\
  -F "file=@DFIR-ORC_Host.7z" \\
  -F 'json={"caseName":"INC-2026-01","machineName":"HOST01","archiveType":"ORC"}'`
  }
  if (quickMode.value === 'ogre_kape') {
    return `curl -k -X POST ${baseUrl}/api/parse/parse_ogre \\
  -H "X-API-Key: ${displayKey.value}" \\
  -F "file=@kape_collection.zip" \\
  -F 'json={"caseName":"INC-2026-01","machineName":"HOST01","archiveType":"KAPE","artefact_config":{"archive_password":"avproof"}}'`
  }
  return `curl -k -X POST ${baseUrl}/api/parse/parse_uac \\
  -H "X-API-Key: ${displayKey.value}" \\
  -F "file=@uac-linux01-linux.tar.gz" \\
  -F 'json={"caseName":"INC-2026-01","machineName":"linux01","archiveType":"UAC"}'`
})

const categories = [
  'All',
  'Ingestion & Parsing',
  'Tasks & Monitoring',
  'Plugins & Config',
  'Collectors',
  'Users & Auth'
]

const endpoints = [
  {
    id: 'parse_ogre',
    category: 'Ingestion & Parsing',
    method: 'POST',
    path: '/api/parse/parse_ogre',
    auth: 'API Key / Session',
    summary: 'Submit a Windows archive (ORC or KAPE) for DFIR-Ogre parsing',
    description: 'Uploads a Windows forensic archive (.7z, .zip, .tar, .gz, .rar) and queues a Celery parsing task using DFIR-Ogre and optional complementary/SIEM modules.',
    params: [
      { name: 'file', in: 'multipart/form-data', type: 'File (required)', desc: 'Forensic archive (.7z, .zip, .tar, .gz, .tgz, .xz, .bz2).' },
      { name: 'json', in: 'multipart/form-data', type: 'JSON string (required)', desc: 'Metadata and parser options: caseName, machineName, archiveType ("ORC" | "KAPE"), parser_config, artefact_config.' },
      { name: 'artefact_config.archive_password', in: 'json object', type: 'string (optional)', desc: 'Archive decryption password (defaults to "avproof").' },
      { name: 'artefact_config.custom_ogre_yaml_content', in: 'json object', type: 'string (optional)', desc: 'Custom DFIR-Ogre YAML string overriding default mapping.' }
    ],
    example: (url, key) => `curl -k -X POST ${url}/api/parse/parse_ogre \\
  -H "X-API-Key: ${key}" \\
  -F "file=@DFIR-ORC_DESKTOP.7z" \\
  -F 'json={"caseName":"INC-01","machineName":"DESKTOP","archiveType":"ORC","parser_config":{"ogre_evtx":1,"ogre_hive":1,"ogre_mft":1,"wazuh":1}}'`,
    response: `{
  "message": "Your analysis request has been sent to the queue",
  "taskId": "ca843b04-7ea7-4abb-a590-fbac187aa93b",
  "statusUrl": "https://wapp.localhost/api/get_task_status/ca843b04-7ea7-4abb-a590-fbac187aa93b",
  "runLogUrl": "https://wapp.localhost/api/running_log/ca843b04-7ea7-4abb-a590-fbac187aa93b"
}`
  },
  {
    id: 'parse_uac',
    category: 'Ingestion & Parsing',
    method: 'POST',
    path: '/api/parse/parse_uac',
    auth: 'API Key / Session',
    summary: 'Submit a Linux / Unix UAC archive for parsing',
    description: 'Uploads a UAC collection (.tar.gz, .tgz, .tar, .zip, .7z) and queues Linux parsing (bodyfile, systeminfo, logs, persistence, unified timeline, and Vector SIEM export).',
    params: [
      { name: 'file', in: 'multipart/form-data', type: 'File (required)', desc: 'UAC archive (.tar.gz, .tgz, .tar, .zip, .7z).' },
      { name: 'json', in: 'multipart/form-data', type: 'JSON string (required)', desc: 'Object containing caseName, machineName, archiveType ("UAC"), optional parser_config (bodyfile, uac_logs, uac_persistence, uac_timeline, siem_timeline...), and optional artefact_config.' },
      { name: 'artefact_config.archive_password', in: 'json object', type: 'string (optional)', desc: 'Decryption password for password-protected .zip / .7z archives.' }
    ],
    example: (url, key) => `curl -k -X POST ${url}/api/parse/parse_uac \\
  -H "X-API-Key: ${key}" \\
  -F "file=@uac-server01-linux.tar.gz" \\
  -F 'json={"caseName":"INC-02","machineName":"server01","archiveType":"UAC","parser_config":{"uac_timeline":1,"siem_timeline":1}}'`,
    response: `{
  "message": "Your analysis request has been sent to the queue",
  "taskId": "9f21a8e0-1b2c-4d3e-9a0b-1234567890ab",
  "statusUrl": "https://wapp.localhost/api/get_task_status/9f21a8e0-1b2c-4d3e-9a0b-1234567890ab",
  "runLogUrl": "https://wapp.localhost/api/running_log/9f21a8e0-1b2c-4d3e-9a0b-1234567890ab"
}`
  },
  {
    id: 'upload_orc_bits',
    category: 'Ingestion & Parsing',
    method: 'BITS_POST',
    path: '/api/parse/upload_orc_bits',
    auth: 'BITS Protocol',
    summary: 'Direct BITS upload endpoint for DFIR-ORC agents',
    description: 'Minimal BITS server supporting Ping, Create-Session, Fragment, Close-Session, and Cancel-Session packets. Automatically queues an ORC analysis upon Close-Session.',
    params: [
      { name: 'BITS-Packet-Type', in: 'header', type: 'string (required)', desc: 'Ping | Create-Session | Fragment | Close-Session | Cancel-Session' },
      { name: 'BITS-Session-Id', in: 'header', type: 'UUID', desc: 'Session identifier returned by Create-Session.' },
      { name: 'caseName / machineName', in: 'query', type: 'string (optional)', desc: 'Used on Close-Session to tag the queued job.' }
    ],
    example: (url) => `curl -k -X BITS_POST "${url}/api/parse/upload_orc_bits" \\
  -H "BITS-Packet-Type: Ping"`,
    response: `HTTP/1.1 200 OK
BITS-Packet-Type: Ack
BITS-Supported-Protocols: 1.5`
  },
  {
    id: 'get_running_tasks',
    category: 'Tasks & Monitoring',
    method: 'GET',
    path: '/api/get_running_tasks',
    auth: 'API Key / Session',
    summary: 'List active and reserved Celery tasks',
    description: 'Inspects Celery workers and returns active/reserved tasks along with resolved status and archive filenames.',
    params: [],
    example: (url, key) => `curl -k -H "X-API-Key: ${key}" ${url}/api/get_running_tasks`,
    response: `{
  "active": {
    "celery@worker": [
      { "id": "ca843b04-...", "status": "STARTED", "archive_name": "DFIR-ORC.7z" }
    ]
  },
  "killedTasks": []
}`
  },
  {
    id: 'get_task_status',
    category: 'Tasks & Monitoring',
    method: 'GET',
    path: '/api/get_task_status/<task_id>',
    auth: 'API Key / Session',
    summary: 'Get Celery state and result for a specific task',
    description: 'Queries Celery AsyncResult for the given task UUID.',
    params: [{ name: 'task_id', in: 'path', type: 'string (required)', desc: 'Celery task UUID returned at submission.' }],
    example: (url, key) => `curl -k -H "X-API-Key: ${key}" ${url}/api/get_task_status/ca843b04-7ea7-4abb-a590-fbac187aa93b`,
    response: `{
  "task_id": "ca843b04-7ea7-4abb-a590-fbac187aa93b",
  "task_status": "SUCCESS",
  "task_result": { "status": "OK" }
}`
  },
  {
    id: 'running_log',
    category: 'Tasks & Monitoring',
    method: 'GET',
    path: '/api/running_log/<task_id>',
    auth: 'API Key / Session',
    summary: 'Fetch plain-text execution logs for a task',
    description: 'Returns the live execution log file (<task_id>_running.log) as text/plain.',
    params: [{ name: 'task_id', in: 'path', type: 'string (required)', desc: 'Celery task UUID.' }],
    example: (url, key) => `curl -k -H "X-API-Key: ${key}" ${url}/api/running_log/ca843b04-7ea7-4abb-a590-fbac187aa93b`,
    response: `2026-12-17 13:10:02 | INFO | >[START] [EXTRACTING] archives
2026-12-17 13:10:15 | INFO | >[START] [OGRE] Launching DFIR-Ogre (folder mode)`
  },
  {
    id: 'stop_task',
    category: 'Tasks & Monitoring',
    method: 'POST',
    path: '/api/stop_task/<task_id>',
    auth: 'API Key / Session',
    summary: 'Terminate a running Celery task',
    description: 'Revokes and terminates the running task with SIGKILL.',
    params: [{ name: 'task_id', in: 'path', type: 'string (required)', desc: 'Celery task UUID to terminate.' }],
    example: (url, key) => `curl -k -X POST -H "X-API-Key: ${key}" ${url}/api/stop_task/ca843b04-7ea7-4abb-a590-fbac187aa93b`,
    response: `{
  "message": "Task ca843b04-7ea7-4abb-a590-fbac187aa93b killed.",
  "status": "OK"
}`
  },
  {
    id: 'get_worker_details',
    category: 'Tasks & Monitoring',
    method: 'GET',
    path: '/api/get_worker_details',
    auth: 'API Key / Session',
    summary: 'Inspect Celery worker statistics',
    description: 'Returns raw Celery worker inspection statistics.',
    params: [],
    example: (url, key) => `curl -k -H "X-API-Key: ${key}" ${url}/api/get_worker_details`,
    response: `{ "celery@worker": { "pool": { "max-concurrency": 8 } } }`
  },
  {
    id: 'get_pipelines',
    category: 'Plugins & Config',
    method: 'GET',
    path: '/api/pipelines',
    auth: 'API Key / Session',
    summary: 'List all available Windows & Linux parsers and processors',
    description: 'Dynamically scans WAPP_MODULE and LAPP_MODULE plugins (excluding hidden mandatory steps) and returns name, description, os, type, importance, and speed.',
    params: [],
    example: (url, key) => `curl -k -H "X-API-Key: ${key}" ${url}/api/pipelines`,
    response: `{
  "status": "OK",
  "pipelines": [
    { "name": "ogre_evtx", "os": "windows", "type": "pipeline", "recommended": true },
    { "name": "uac_persistence", "os": "linux", "type": "pipeline", "recommended": true }
  ]
}`
  },
  {
    id: 'ogre_yaml_plugins',
    category: 'Plugins & Config',
    method: 'GET',
    path: '/api/ogre_yaml_plugins',
    auth: 'API Key / Session',
    summary: 'Read or update DFIR-Ogre YAML plugin mapping',
    description: 'GET returns the configured mapping entries from ogre.yaml; POST updates enabled/disabled state for a plugin.',
    params: [
      { name: 'plugin / enabled', in: 'JSON body (POST)', type: 'string / boolean', desc: 'Target Ogre mapping label and desired enabled state.' }
    ],
    example: (url, key) => `curl -k -H "X-API-Key: ${key}" ${url}/api/ogre_yaml_plugins`,
    response: `{
  "status": "OK",
  "plugins": [ { "name": "windows_events", "enabled": true } ]
}`
  },
  {
    id: 'binaries_info',
    category: 'Collectors',
    method: 'GET',
    path: '/api/binaries/info',
    auth: 'API Key / Session',
    summary: 'Get availability and sizes of packaged collectors',
    description: 'Returns metadata for DFIR-Orc.exe, DFIR-Orc_offline.exe, DFIR-Orc_wmem.exe, and uac.zip.',
    params: [],
    example: (url, key) => `curl -k -H "X-API-Key: ${key}" ${url}/api/binaries/info`,
    response: `[
  { "id": "classic", "exists": true, "size_mb": 8.14 },
  { "id": "uac", "exists": true, "size_mb": 72.25 }
]`
  },
  {
    id: 'download_collectors',
    category: 'Collectors',
    method: 'GET',
    path: '/api/download/{dfir-orc-full | dfir-orc-offlinemode | dfir-orc-wmem | uac}',
    auth: 'API Key / Session',
    summary: 'Download a pre-packaged DFIR-ORC or UAC collector',
    description: 'Streams the requested Windows DFIR-ORC executable or Linux UAC zip archive.',
    params: [],
    example: (url, key) => `curl -k -H "X-API-Key: ${key}" -O -J ${url}/api/download/uac`,
    response: `Binary file stream (Content-Disposition: attachment)`
  },
  {
    id: 'auth_me',
    category: 'Users & Auth',
    method: 'GET',
    path: '/api/me',
    auth: 'API Key / Session',
    summary: 'Get current authenticated user profile',
    description: 'Returns id, username, is_admin, and api_key for the authenticated user.',
    params: [],
    example: (url, key) => `curl -k -H "X-API-Key: ${key}" ${url}/api/me`,
    response: `{ "id": 1, "username": "admin", "is_admin": true, "api_key": "..." }`
  },
  {
    id: 'manage_api_key',
    category: 'Users & Auth',
    method: 'POST',
    path: '/api/me/api_key',
    auth: 'API Key / Session',
    summary: 'Generate or revoke your personal API key',
    description: 'Pass {"action": "generate"} to create/rotate a UUID API key, or {"action": "revoke"} to remove it.',
    params: [{ name: 'action', in: 'JSON body', type: 'string (required)', desc: '"generate" or "revoke"' }],
    example: (url, key) => `curl -k -X POST -H "X-API-Key: ${key}" -H "Content-Type: application/json" \\
  -d '{"action":"generate"}' ${url}/api/me/api_key`,
    response: `{ "message": "API key updated successfully", "api_key": "uuid-..." }`
  },
  {
    id: 'users_admin',
    category: 'Users & Auth',
    method: 'GET',
    path: '/api/users (GET) | /api/register (POST) | /api/users/<id> (PUT/DELETE)',
    auth: 'Admin Only',
    summary: 'Administer user accounts and roles',
    description: 'Allows administrators to list users, create new accounts, toggle admin privileges, manage API keys, or delete accounts.',
    params: [
      { name: 'username / password', in: 'JSON body', type: 'string', desc: 'User credentials.' },
      { name: 'is_admin', in: 'JSON body (PUT)', type: 'boolean', desc: 'Grant or revoke administrator role.' }
    ],
    example: (url, key) => `curl -k -H "X-API-Key: ${key}" ${url}/api/users`,
    response: `[ { "id": 1, "username": "admin", "is_admin": true, "api_key": "..." } ]`
  }
]

const filteredEndpoints = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return endpoints.filter(ep => {
    const matchCat = selectedCategory.value === 'All' || ep.category === selectedCategory.value
    const matchQuery = !q
      || ep.path.toLowerCase().includes(q)
      || ep.summary.toLowerCase().includes(q)
      || ep.description.toLowerCase().includes(q)
      || ep.method.toLowerCase().includes(q)
    return matchCat && matchQuery
  })
})

const toggleEndpoint = (id) => {
  expanded[id] = !expanded[id]
}

const methodClass = (method) => {
  if (method === 'GET') return 'method-get'
  if (method === 'POST') return 'method-post'
  if (method === 'PUT') return 'method-put'
  if (method === 'DELETE') return 'method-delete'
  return 'method-bits'
}

const copyText = async (text, id) => {
  try {
    await navigator.clipboard.writeText(text)
    copiedId.value = id
    setTimeout(() => {
      if (copiedId.value === id) copiedId.value = null
    }, 2000)
  } catch (e) {
    console.error('Copy failed:', e)
  }
}

onMounted(async () => {
  try {
    const res = await fetch('/api/me')
    if (res.ok) {
      const data = await res.json()
      apiKey.value = data.api_key || ''
    }
  } catch {}
})
</script>

<style scoped>
.header-icon {
  width: 28px;
  height: 28px;
}

.auth-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 1.5rem;
}

@media (min-width: 960px) {
  .auth-grid {
    grid-template-columns: minmax(0, 1fr) minmax(0, 1.25fr);
    align-items: start;
  }
}

.auth-grid > * {
  min-width: 0;
}

.preset-box {
  background: rgba(15, 23, 42, 0.55);
  border: 1px solid var(--border-color);
  border-radius: var(--radius-lg);
  padding: 1rem;
}

.search-wrap {
  min-width: 260px;
  flex: 0 1 340px;
}

.search-input {
  padding: 0.48rem 0.85rem;
  font-size: 0.85rem;
}

.endpoint-card {
  overflow: hidden;
  transition: var(--transition);
}

.endpoint-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  padding: 1rem 1.25rem;
  cursor: pointer;
  flex-wrap: wrap;
}

.endpoint-header:hover {
  background: rgba(148, 163, 184, 0.06);
}

.endpoint-path {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.9rem;
  font-weight: 600;
  color: #e2e8f0;
  background: rgba(15, 23, 42, 0.65);
  padding: 0.2rem 0.55rem;
  border-radius: 6px;
  border: 1px solid var(--border-color);
}

.method-badge {
  font-size: 0.72rem;
  font-weight: 700;
  padding: 0.24rem 0.6rem;
  border-radius: 6px;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  min-width: 58px;
  text-align: center;
}

.method-get { background: rgba(16, 185, 129, 0.18); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.35); }
.method-post { background: rgba(99, 102, 241, 0.2); color: #a5b4fc; border: 1px solid rgba(99, 102, 241, 0.4); }
.method-put { background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.35); }
.method-delete { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.35); }
.method-bits { background: rgba(168, 85, 247, 0.18); color: #d8b4fe; border: 1px solid rgba(168, 85, 247, 0.35); }

.endpoint-body {
  padding: 1.15rem 1.25rem 1.35rem 1.25rem;
  border-top: 1px solid var(--border-color);
  background: rgba(15, 23, 42, 0.35);
}

.detail-heading {
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-secondary);
  margin-bottom: 0.5rem;
}

.detail-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 1rem;
}

@media (min-width: 960px) {
  .detail-grid {
    grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr);
  }
}

.detail-grid > * {
  min-width: 0;
}

.api-docs-page .code-box {
  white-space: pre-wrap;
  word-break: break-word;
  overflow-wrap: anywhere;
  max-width: 100%;
}

.table-wrap {
  overflow-x: auto;
  border: 1px solid var(--border-color);
  border-radius: var(--radius-md);
}

.response-box {
  color: #6ee7b7;
}
</style>
