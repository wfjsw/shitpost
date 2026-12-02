<script setup lang="ts">
import { computed, reactive, ref, type Component } from 'vue'
import { RouterLink, RouterView } from 'vue-router'
import {
  ChevronRight,
  ExternalLink,
  Menu,
  Shield,
  Terminal,
  User,
  Users,
} from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import Dialog from '@/components/ui/dialog/Dialog.vue'
import DialogTrigger from '@/components/ui/dialog/DialogTrigger.vue'
import DialogContent from '@/components/ui/dialog/DialogContent.vue'
import DialogTitle from '@/components/ui/dialog/DialogTitle.vue'
import ThemeToggle from '@/components/ThemeToggle.vue'
import ProviderIcon from '@/components/ProviderIcon.vue'
import UserMenu from '@/components/UserMenu.vue'
import type { ConnectionId } from '@/types'
import { useSession } from '@/composables/useSession'
import { authUrl } from '@/lib/authUrl'

const mobileOpen = ref(false)
const isAdmin = useSession().isAdmin
const person = useSession().person

const NAV_LABELS = ['Profile', 'Connections', 'Community', 'Admin'] as const

function storedOpen(label: string): boolean {
  return localStorage.getItem(`settings.nav.${label}`) !== '0'
}

const navOpen = reactive<Record<string, boolean>>(
  Object.fromEntries(NAV_LABELS.map((label) => [label, storedOpen(label)])),
)

function toggleSection(label: string) {
  navOpen[label] = !navOpen[label]
  localStorage.setItem(`settings.nav.${label}`, navOpen[label] ? '1' : '0')
}

type NavItem = {
  to?: string
  href: string
  label: string
  icon?: Component
  provider?: string
  external?: boolean
  ariaLabel?: string
  marker?: boolean
}

const connections: { id: ConnectionId; label: string }[] = [
  { id: 'eve', label: 'EVE Online' },
  { id: 'discord', label: 'Discord' },
  { id: 'kaiheila', label: 'Kaiheila' },
  { id: 'mumble', label: 'Mumble' },
  { id: 'jabber', label: 'Jabber' },
  { id: 'matrix', label: 'Matrix' },
  { id: 'qq', label: 'QQ' },
]

const sections = computed<{ label: string; items: NavItem[] }[]>(() => {
  const base: { label: string; items: NavItem[] }[] = [
  {
    label: 'Profile',
    items: [{ to: '/settings/profile', href: '/settings/profile', label: 'Profile', icon: User }],
  },
  {
    label: 'Connections',
    items: [
      ...connections
        .filter((entry) => person.value?.connections?.[entry.id] !== false)
        .map((entry): NavItem => ({
          to: `/settings/connections/${entry.id}`,
          href: `/settings/connections/${entry.id}`,
          label: entry.label,
          provider: entry.id,
        })),
      {
        href: authUrl('/settings/app-passwords'),
        label: 'App passwords',
        icon: Terminal,
        external: true,
        marker: true,
        ariaLabel: 'App passwords (opens the identity site)',
      },
    ],
  },
  {
    label: 'Community',
    items: [{ to: '/settings/sigs', href: '/settings/sigs', label: 'SIGs', icon: Users }],
  },
  ]

  const all = base
  if (isAdmin.value) {
    all.push({
      label: 'Admin',
      items: [{ to: '/admin/users', href: '/admin/users', label: 'Users', icon: Shield }],
    })
  }
  return all
})
</script>

<template>
  <div class="flex min-h-full bg-background">
    <aside class="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r bg-sidebar md:flex">
      <div class="flex h-14 items-center border-b border-sidebar-border px-4">
        <RouterLink to="/settings/profile" class="flex items-center gap-2">
          <span class="flex h-6 w-6 items-center justify-center rounded-md bg-primary text-[11px] font-bold text-primary-foreground">E</span>
          <span class="text-sm font-semibold">Undock.now</span>
          <span class="text-xs text-muted-foreground">Profile</span>
        </RouterLink>
      </div>
      <nav class="flex-1 space-y-6 overflow-y-auto p-3">
        <div v-for="section in sections" :key="section.label" class="space-y-1">
          <button
            type="button"
            class="flex w-full items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium uppercase tracking-wider text-muted-foreground hover:text-foreground"
            :aria-expanded="navOpen[section.label]"
            @click="toggleSection(section.label)"
          >
            <ChevronRight
              class="h-3 w-3 transition-transform"
              :class="navOpen[section.label] ? 'rotate-90' : ''"
              aria-hidden="true"
            />
            {{ section.label }}
          </button>
          <template v-if="navOpen[section.label]" v-for="item in section.items" :key="item.href">
            <a
              v-if="item.external"
              :href="item.href"
              :aria-label="item.ariaLabel"
              class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground"
            >
              <ProviderIcon v-if="item.provider" :provider="item.provider" class="h-4 w-4" />
              <component :is="item.icon" v-else class="h-4 w-4" />
              {{ item.label }}
              <ExternalLink v-if="item.marker" class="ml-auto h-3 w-3" aria-hidden="true" />
            </a>
            <RouterLink v-else :to="item.to as string" custom v-slot="{ href, navigate, isActive }">
              <a
                :href="href"
                :class="[
                  'flex items-center gap-2 rounded-md px-2 py-1.5 text-sm transition-colors',
                  isActive ? 'bg-sidebar-accent font-medium text-foreground' : 'text-sidebar-foreground hover:bg-sidebar-accent hover:text-foreground',
                ]"
                :aria-current="isActive ? 'page' : undefined"
                @click="navigate"
              >
                <ProviderIcon v-if="item.provider" :provider="item.provider" class="h-4 w-4" />
                      <component :is="item.icon" v-else class="h-4 w-4" />
                {{ item.label }}
              </a>
            </RouterLink>
          </template>
        </div>
      </nav>
      <div class="flex items-center justify-between border-t border-sidebar-border p-3">
        <UserMenu />
        <ThemeToggle />
      </div>
    </aside>

    <div class="flex min-w-0 flex-1 flex-col">
      <header class="sticky top-0 z-20 flex h-14 items-center gap-2 border-b bg-background/95 px-4 backdrop-blur md:hidden">
        <Dialog v-model:open="mobileOpen">
          <DialogTrigger as-child>
            <Button variant="ghost" size="icon" aria-label="Open navigation">
              <Menu class="h-5 w-5" />
            </Button>
          </DialogTrigger>
          <DialogContent class="left-0 top-0 h-full max-w-72 translate-x-0 translate-y-0 rounded-none border-r p-0 sm:rounded-none">
            <DialogTitle class="sr-only">Navigation</DialogTitle>
            <div class="flex h-14 items-center border-b px-4 text-sm font-semibold">Undock.now Profile</div>
            <nav class="space-y-6 overflow-y-auto p-3">
              <div v-for="section in sections" :key="section.label" class="space-y-1">
                <button
                  type="button"
                  class="flex w-full items-center gap-1 rounded-md px-2 py-1 text-[11px] font-medium uppercase tracking-wider text-muted-foreground"
                  :aria-expanded="navOpen[section.label]"
                  @click="toggleSection(section.label)"
                >
                  <ChevronRight
                    class="h-3 w-3 transition-transform"
                    :class="navOpen[section.label] ? 'rotate-90' : ''"
                    aria-hidden="true"
                  />
                  {{ section.label }}
                </button>
                <template v-if="navOpen[section.label]" v-for="item in section.items" :key="item.href">
                  <a
                    v-if="item.external"
                    :href="item.href"
                    :aria-label="item.ariaLabel"
                    class="flex items-center gap-2 rounded-md px-2 py-2 text-sm text-muted-foreground"
                    @click="mobileOpen = false"
                  >
                    <component :is="item.icon" class="h-4 w-4" />
                    {{ item.label }}
                    <ExternalLink v-if="item.marker" class="ml-auto h-3 w-3" aria-hidden="true" />
                  </a>
                  <RouterLink v-else :to="item.to as string" custom v-slot="{ href, navigate, isActive }">
                    <a
                      :href="href"
                      :class="[
                        'flex items-center gap-2 rounded-md px-2 py-2 text-sm',
                        isActive ? 'bg-accent font-medium' : 'text-muted-foreground',
                      ]"
                      @click="navigate(); mobileOpen = false"
                    >
                      <component :is="item.icon" class="h-4 w-4" />
                      {{ item.label }}
                    </a>
                  </RouterLink>
                </template>
              </div>
            </nav>
          </DialogContent>
        </Dialog>
        <span class="text-sm font-semibold">Profile settings</span>
        <div class="ml-auto flex items-center gap-1">
          <ThemeToggle />
          <UserMenu />
        </div>
      </header>

      <main class="w-full flex-1 px-4 py-8 sm:px-6 md:py-12">
        <RouterView />
      </main>
    </div>
  </div>
</template>
