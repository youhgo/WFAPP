<template>
  <div class="container animate-fade-in">
    <header class="dashboard-header mb-4 d-flex justify-between align-center flex-wrap gap-3">
      <div>
        <h1 class="dashboard-title m-0">DFIR Dashboard</h1>
        <p class="text-muted mt-1 text-sm">Upload and analyze forensic collections through the WFAPP engine.</p>
      </div>
      <div class="d-flex align-center gap-2 flex-wrap">
        <router-link to="/downloads" class="btn btn-secondary btn-sm">
          <svg class="w-4 h-4 text-indigo-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
          </svg>
          Collectors (ORC / UAC)
        </router-link>
        <router-link to="/users" class="btn btn-secondary btn-sm">
          <svg class="w-4 h-4 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" />
          </svg>
          API Key &amp; Profile
        </router-link>
      </div>
    </header>

    <div class="dashboard-grid">
      <!-- Section Upload & Configuration -->
      <section class="d-flex flex-col gap-3">
        <!-- Sélecteur de plateforme -->
        <div class="glass-panel tab-switcher">
          <button
            type="button"
            @click="activeTab = 'ogre'"
            class="tab-btn"
            :class="{ active: activeTab === 'ogre' }"
          >
            Windows (DFIR-ORC / KAPE)
          </button>
          <button
            type="button"
            @click="activeTab = 'linux'"
            class="tab-btn"
            :class="{ active: activeTab === 'linux' }"
          >
            Linux (UAC)
          </button>
          <button
            type="button"
            @click="activeTab = 'ai'"
            class="tab-btn"
            :class="{ active: activeTab === 'ai' }"
          >
            AI Analyst (DFIR)
          </button>
        </div>

        <!-- Formulaire actif -->
        <transition name="fade" mode="out-in">
          <OgreUploadForm v-if="activeTab === 'ogre'" @upload-success="refreshTasks" />
          <LinuxUploadForm v-else-if="activeTab === 'linux'" @upload-success="refreshTasks" />
          <AiAnalysisPanel v-else />
        </transition>
      </section>

      <!-- Section Tâches en cours -->
      <aside class="glass-panel tasks-panel">
        <div class="tasks-panel-header">
          <h2 class="tasks-panel-title">Running Tasks</h2>
          <button @click="refreshTasks" class="btn btn-secondary btn-sm" title="Refresh task list">
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
            </svg>
            Refresh
          </button>
        </div>

        <RunningTasks ref="tasksRef" />
      </aside>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import OgreUploadForm from '../components/OgreUploadForm.vue'
import LinuxUploadForm from '../components/LinuxUploadForm.vue'
import AiAnalysisPanel from '../components/AiAnalysisPanel.vue'
import RunningTasks from '../components/RunningTasks.vue'

const tasksRef = ref(null)
const activeTab = ref('ogre')

const refreshTasks = () => {
  if (tasksRef.value) {
    tasksRef.value.fetchTasks()
  }
}
</script>

<style scoped>
.dashboard-title {
  font-size: 1.75rem;
  font-weight: 700;
  color: #f8fafc;
}

.dashboard-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 2rem;
  align-items: start;
}

@media (min-width: 1100px) {
  .dashboard-grid {
    grid-template-columns: minmax(0, 1.65fr) minmax(360px, 1fr);
  }
}

.tab-switcher {
  display: flex;
  gap: 0.5rem;
  padding: 0.45rem;
  border-radius: var(--radius-lg);
}

.tab-btn {
  flex: 1;
  padding: 0.7rem 1rem;
  border-radius: var(--radius-md);
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-secondary);
  font-family: inherit;
  font-size: 0.92rem;
  font-weight: 600;
  cursor: pointer;
  transition: var(--transition);
}

.tab-btn:hover:not(.active) {
  color: #f8fafc;
  background: rgba(148, 163, 184, 0.1);
}

.tab-btn.active {
  color: #ffffff;
  background: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%);
  border-color: rgba(129, 140, 248, 0.4);
  box-shadow: 0 4px 14px rgba(99, 102, 241, 0.32);
}

.tasks-panel {
  padding: 1.5rem;
}

.tasks-panel-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  padding-bottom: 1rem;
  margin-bottom: 1.25rem;
  border-bottom: 1px solid var(--border-color);
}

.tasks-panel-title {
  margin: 0;
  font-size: 1.15rem;
  font-weight: 600;
}
</style>
