<template>
  <div class="ai-panel glass-panel p-4">
    <div class="d-flex justify-between align-center mb-4">
      <div>
        <h2 class="text-2xl font-bold m-0">DFIR AI Multi-Agent Analyst</h2>
        <p class="text-xs text-muted mt-1">
          Automated multi-agent investigation &amp; interactive DFIR chat over parsed Linux/Windows artifacts.
        </p>
      </div>
      <button type="button" @click="fetchCases" class="btn btn-secondary btn-sm" title="Refresh parsed cases">↻ Refresh</button>
    </div>

    <div v-if="!llmConfigured" class="status-banner status-info mb-4">
      LLM not configured: set <code>LLM_BASE_URL</code> and <code>LLM_MODEL</code> in <code>.env</code>, then restart <code>wapp_ai</code> and <code>wapp_api</code> to enable AI analysis.
    </div>

    <div class="form-row mb-4">
      <div class="form-group flex-1">
        <label class="text-sm font-bold text-muted uppercase tracking-wider">Case</label>
        <select v-model="selectedCase" @change="onCaseChange" class="input-field w-full">
          <option value="" disabled>Select a parsed case...</option>
          <option v-for="c in cases" :key="c.caseName" :value="c.caseName">{{ c.caseName }}</option>
        </select>
      </div>

      <div class="form-group flex-1">
        <label class="text-sm font-bold text-muted uppercase tracking-wider">Machine</label>
        <select v-model="selectedMachine" @change="onMachineChange" class="input-field w-full" :disabled="!selectedCase">
          <option value="" disabled>Select a machine...</option>
          <option v-for="m in availableMachines" :key="m.machineFolder" :value="m.machineFolder">
            {{ m.machineFolder }} {{ m.hasReport ? '✓' : '' }}
          </option>
        </select>
      </div>
    </div>

    <!-- Mode Switch: Report vs Interactive Chat -->
    <div class="mode-tabs mb-4">
      <button type="button" @click="subTab = 'chat'" class="mode-tab" :class="{ active: subTab === 'chat' }">
        💬 Interactive DFIR Chat
      </button>
      <button type="button" @click="subTab = 'report'" class="mode-tab" :class="{ active: subTab === 'report' }">
        📋 Full Multi-Agent Report
      </button>
    </div>

    <!-- INTERACTIVE CHAT MODE -->
    <div v-if="subTab === 'chat'" class="chat-section">
      <div class="chat-messages custom-scrollbar" ref="chatBox">
        <div v-if="chatMessages.length === 0" class="chat-empty">
          <p class="m-0 font-semibold">Ask any DFIR question about this machine.</p>
          <p class="m-0 text-xs text-muted mt-1">
            Examples: "What suspicious persistence mechanisms did you find?", "Search IP 10.129.242.110 across logs", "Summarize PowerShell console history".
          </p>
        </div>

        <div
          v-for="(m, idx) in chatMessages"
          :key="idx"
          class="chat-bubble"
          :class="m.role === 'user' ? 'bubble-user' : 'bubble-ai'"
        >
          <div class="bubble-meta">
            <span>{{ m.role === 'user' ? 'Analyst' : 'DFIR AI' }}</span>
            <span v-if="m.tools_used && m.tools_used.length" class="tools-badge">
              Tools: {{ m.tools_used.join(', ') }}
            </span>
          </div>
          <pre class="bubble-text">{{ m.content }}</pre>
        </div>

        <div v-if="isChatting" class="chat-bubble bubble-ai">
          <div class="bubble-meta"><span>DFIR AI</span></div>
          <span class="text-xs text-muted">Querying DuckDB &amp; analyzing artifacts...</span>
        </div>
      </div>

      <div class="chat-input-row mt-3">
        <textarea
          v-model="chatInput"
          rows="2"
          class="input-field flex-1"
          placeholder="Ask a question about this case... (Enter to send, Shift+Enter for newline)"
          :disabled="!llmConfigured || !selectedCase || !selectedMachine || isChatting"
          @keydown.enter.exact.prevent="sendChat"
        ></textarea>
        <div class="d-flex flex-col gap-2">
          <button
            type="button"
            @click="sendChat"
            class="btn btn-primary"
            :disabled="!llmConfigured || !selectedCase || !selectedMachine || isChatting || !chatInput.trim()"
          >
            Send
          </button>
          <button
            type="button"
            @click="chatMessages = []"
            class="btn btn-secondary btn-sm"
            :disabled="chatMessages.length === 0"
          >
            Clear
          </button>
        </div>
      </div>
    </div>

    <!-- FULL MULTI-AGENT REPORT MODE -->
    <div v-else>
      <div class="form-group mb-4">
        <label class="text-sm font-bold text-muted uppercase tracking-wider">Analyst Focus / Hypothesis (Optional)</label>
        <textarea
          v-model="analystPrompt"
          rows="2"
          class="input-field w-full"
          placeholder="e.g. Check for SSH brute-force, suspicious cron/systemd persistence, or activity around 2025-06-26..."
        ></textarea>
      </div>

      <div class="d-flex gap-2 mb-4">
        <button
          type="button"
          @click="startAnalysis"
          class="btn btn-primary flex-1 py-3 font-bold"
          :disabled="!llmConfigured || isRunning || !selectedCase || !selectedMachine"
        >
          {{ isRunning ? 'Multi-Agent Investigation Running...' : 'Launch Multi-Agent DFIR Analysis' }}
        </button>
        <button
          v-if="reportContent"
          type="button"
          @click="downloadReport"
          class="btn btn-secondary py-3"
        >
          Download .md
        </button>
      </div>

      <div v-if="statusMsg" class="status-banner mb-4" :class="'status-' + statusType">
        {{ statusMsg }}
      </div>

      <div v-if="reportContent" class="report-box custom-scrollbar">
        <pre class="report-pre">{{ reportContent }}</pre>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, nextTick, onMounted, onUnmounted } from 'vue'

const cases = ref([])
const llmConfigured = ref(true)
const selectedCase = ref('')
const selectedMachine = ref('')
const subTab = ref('chat')

const analystPrompt = ref('')
const isRunning = ref(false)
const statusMsg = ref('')
const statusType = ref('info')
const reportContent = ref('')

const chatMessages = ref([])
const chatInput = ref('')
const isChatting = ref(false)
const chatBox = ref(null)

let reportPollTimer = null
let chatPollTimer = null

const availableMachines = computed(() => {
  const found = cases.value.find(c => c.caseName === selectedCase.value)
  return found ? found.machines : []
})

const fetchCases = async () => {
  try {
    const resp = await fetch('/api/ai/cases')
    const data = await resp.json()
    if (data.status === 'OK') {
      llmConfigured.value = data.llm_configured !== false
      cases.value = data.cases || []
      if (cases.value.length > 0 && !selectedCase.value) {
        selectedCase.value = cases.value[0].caseName
        onCaseChange()
      }
    }
  } catch (err) {
    console.error('Failed to fetch AI cases:', err)
  }
}

const onCaseChange = () => {
  const machines = availableMachines.value
  selectedMachine.value = machines.length > 0 ? machines[0].machineFolder : ''
  onMachineChange()
}

const onMachineChange = () => {
  chatMessages.value = []
  loadExistingReport()
}

const loadExistingReport = async () => {
  reportContent.value = ''
  statusMsg.value = ''
  if (!selectedCase.value || !selectedMachine.value) return
  try {
    const url = `/api/ai/report?caseName=${encodeURIComponent(selectedCase.value)}&machineFolder=${encodeURIComponent(selectedMachine.value)}`
    const resp = await fetch(url)
    if (resp.ok) {
      const data = await resp.json()
      if (data.ready && data.report) {
        reportContent.value = data.report
        statusMsg.value = 'Loaded existing AI DFIR report.'
        statusType.value = 'success'
      }
    }
  } catch {}
}

const scrollToBottom = async () => {
  await nextTick()
  if (chatBox.value) {
    chatBox.value.scrollTop = chatBox.value.scrollHeight
  }
}

const sendChat = async () => {
  const text = chatInput.value.trim()
  if (!text || !selectedCase.value || !selectedMachine.value || isChatting.value) return

  const historyPayload = chatMessages.value.map(m => ({ role: m.role, content: m.content }))
  chatMessages.value.push({ role: 'user', content: text })
  chatInput.value = ''
  isChatting.value = true
  scrollToBottom()

  try {
    const resp = await fetch('/api/ai/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        caseName: selectedCase.value,
        machineFolder: selectedMachine.value,
        message: text,
        history: historyPayload,
      }),
    })
    const data = await resp.json()
    if (!resp.ok) {
      throw new Error(data.error || 'Chat request failed')
    }
    pollChat(data.taskId)
  } catch (err) {
    isChatting.value = false
    chatMessages.value.push({ role: 'assistant', content: `Error: ${err.message}` })
    scrollToBottom()
  }
}

const pollChat = (taskId) => {
  if (chatPollTimer) clearInterval(chatPollTimer)
  let errorCount = 0
  chatPollTimer = setInterval(async () => {
    try {
      const resp = await fetch(`/api/ai/chat?taskId=${encodeURIComponent(taskId)}`)
      const data = await resp.json()
      errorCount = 0
      if (data.ready) {
        clearInterval(chatPollTimer)
        chatPollTimer = null
        isChatting.value = false
        if (data.status === 'finished') {
          chatMessages.value.push({
            role: 'assistant',
            content: data.reply || '(No response)',
            tools_used: data.tools_used || [],
          })
        } else {
          chatMessages.value.push({
            role: 'assistant',
            content: `Error: ${data.error || 'AI chat failed'}`,
          })
        }
        scrollToBottom()
      }
    } catch {
      errorCount += 1
      if (errorCount >= 10) {
        clearInterval(chatPollTimer)
        chatPollTimer = null
        isChatting.value = false
        chatMessages.value.push({
          role: 'assistant',
          content: 'Error: lost connection while polling AI response.',
        })
        scrollToBottom()
      }
    }
  }, 1500)
}

const startAnalysis = async () => {
  if (!selectedCase.value || !selectedMachine.value) return
  isRunning.value = true
  statusMsg.value = 'Dispatching multi-agent DFIR investigation...'
  statusType.value = 'info'

  try {
    const resp = await fetch('/api/ai/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        caseName: selectedCase.value,
        machineFolder: selectedMachine.value,
        analystPrompt: analystPrompt.value,
      }),
    })
    const data = await resp.json()
    if (!resp.ok) {
      throw new Error(data.error || 'Failed to start AI analysis')
    }
    pollReport(data.taskId)
  } catch (err) {
    isRunning.value = false
    statusMsg.value = err.message
    statusType.value = 'error'
  }
}

const pollReport = (taskId) => {
  if (reportPollTimer) clearInterval(reportPollTimer)
  let errorCount = 0
  reportPollTimer = setInterval(async () => {
    try {
      const resp = await fetch(`/api/ai/report?taskId=${encodeURIComponent(taskId)}`)
      const data = await resp.json()
      errorCount = 0
      if (data.ready) {
        clearInterval(reportPollTimer)
        reportPollTimer = null
        isRunning.value = false
        if (data.status === 'finished') {
          reportContent.value = data.report
          statusMsg.value = 'AI DFIR investigation complete.'
          statusType.value = 'success'
          fetchCases()
        } else {
          statusMsg.value = data.error || 'AI analysis failed.'
          statusType.value = 'error'
        }
      }
    } catch {
      errorCount += 1
      if (errorCount >= 10) {
        clearInterval(reportPollTimer)
        reportPollTimer = null
        isRunning.value = false
        statusMsg.value = 'Lost connection while polling AI report.'
        statusType.value = 'error'
      }
    }
  }, 3000)
}

const downloadReport = () => {
  const blob = new Blob([reportContent.value], { type: 'text/markdown;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `${selectedMachine.value || 'dfir'}_ai_report.md`
  a.click()
  URL.revokeObjectURL(url)
}

onMounted(fetchCases)
onUnmounted(() => {
  if (reportPollTimer) clearInterval(reportPollTimer)
  if (chatPollTimer) clearInterval(chatPollTimer)
})
</script>

<style scoped>
.ai-panel { padding: 1.75rem; }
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
}
.input-field:focus { border-color: #818cf8; }
.mode-tabs { display: flex; gap: 0.5rem; background: rgba(15, 23, 42, 0.5); padding: 0.35rem; border-radius: 0.6rem; }
.mode-tab {
  flex: 1; padding: 0.55rem 0.75rem; border: none; border-radius: 0.45rem;
  background: transparent; color: #94a3b8; font-weight: 600; cursor: pointer; transition: all 0.2s;
}
.mode-tab.active { background: #4f46e5; color: #fff; }
.chat-messages {
  background: rgba(15, 23, 42, 0.7);
  border: 1px solid rgba(71, 85, 105, 0.5);
  border-radius: 0.75rem;
  padding: 1rem;
  height: 380px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
}
.chat-empty { margin: auto; text-align: center; color: #94a3b8; max-width: 440px; }
.chat-bubble { padding: 0.75rem 1rem; border-radius: 0.75rem; max-width: 90%; }
.bubble-user { align-self: flex-end; background: rgba(79, 70, 229, 0.35); border: 1px solid rgba(129, 140, 248, 0.4); }
.bubble-ai { align-self: flex-start; background: rgba(30, 41, 59, 0.85); border: 1px solid rgba(71, 85, 105, 0.5); }
.bubble-meta { display: flex; justify-content: space-between; gap: 0.75rem; font-size: 0.7rem; font-weight: 700; color: #94a3b8; margin-bottom: 0.3rem; }
.tools-badge { color: #34d399; font-weight: 600; }
.bubble-text { white-space: pre-wrap; word-break: break-word; font-family: inherit; font-size: 0.9rem; line-height: 1.5; margin: 0; color: #e2e8f0; }
.chat-input-row { display: flex; gap: 0.75rem; align-items: stretch; }
.status-banner { padding: 0.85rem 1rem; border-radius: 0.5rem; font-size: 0.875rem; font-weight: 600; }
.status-success { background: rgba(16, 185, 129, 0.15); color: #34d399; }
.status-error { background: rgba(239, 68, 68, 0.15); color: #f87171; }
.status-info { background: rgba(99, 102, 241, 0.15); color: #a5b4fc; }
.report-box {
  background: rgba(15, 23, 42, 0.75);
  border: 1px solid rgba(71, 85, 105, 0.5);
  border-radius: 0.75rem;
  padding: 1.25rem;
  max-height: 520px;
  overflow-y: auto;
}
.report-pre { white-space: pre-wrap; word-break: break-word; font-family: inherit; font-size: 0.9rem; line-height: 1.55; margin: 0; color: #e2e8f0; }
</style>
