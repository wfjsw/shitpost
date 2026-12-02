<script setup lang="ts">
import { computed, onMounted, reactive, ref, type Component } from 'vue'
import { RouterLink, RouterView } from 'vue-router'
import {
  ArrowLeft,
  Bot,
  Building2,
  ChevronRight,
  KeyRound,
  Loader2,
  Mail,
  Monitor,
  Network,
  Server,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Usb,
  UserRound,
  Users,
} from 'lucide-vue-next'
import { Button } from '@/components/ui/button'
import Dialog from '@/components/ui/dialog/Dialog.vue'
import DialogTrigger from '@/components/ui/dialog/DialogTrigger.vue'
import DialogContent from '@/components/ui/dialog/DialogContent.vue'
import DialogTitle from '@/components/ui/dialog/DialogTitle.vue'
import ThemeToggle from '@/components/ThemeToggle.vue'
import UserMenu from '@/components/UserMenu.vue'
import { useAuthSession } from '@/auth/composables/useAuthSession'
import { useSession } from '@/composables/useSession'
import { useTheme } from '@/composables/useTheme'
import { accountUrl } from '@/auth/lib/origin'

const session = useAuthSession()
const profileSession = useSession()
const { init } = useTheme()
init()

const mobileOpen = ref(false)
const config = ref<Awaited<ReturnType<typeof session.ensureConfig>> | null>(null)
const loading = ref(true)

const NAV_LABELS = ['Account', 'Administration'] as const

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
  to: string
  href: string
  label: string
  icon: Component
  show: boolean
}

const canPasskeys = computed(() => session.capabilities.value.passkeys ?? config.value?.mode === 'zitadel')
const canSecurityKeys = computed(() => session.capabilities.value.security_keys ?? config.value?.mode === 'zitadel')

const sections = computed<{ label: string; items: NavItem[] }[]>(() => {
  const can = session.can.value
  const base: { label: string; items: NavItem[] }[] = [
    {
      label: 'Account',
      items: [
        { to: '/settings/password', label: 'Password', icon: KeyRound, show: can.password_change },
        { to: '/settings/email', label: 'Email', icon: Mail, show: can.email_change },
        { to: '/settings/mfa', label: 'MFA', icon: ShieldCheck, show: can.totp || can.recovery_codes || can.email_otp },
        { to: '/settings/passkeys', label: 'Passkeys', icon: UserRound, show: canPasskeys.value },
        { to: '/settings/security-keys', label: 'Security keys', icon: Usb, show: canSecurityKeys.value },
        { to: '/settings/sessions', label: 'Sessions', icon: Monitor, show: true },
        { to: '/settings/app-passwords', label: 'App passwords', icon: Terminal, show: true },
      ]
        .map((item) => ({ ...item, href: item.to }))
        .filter((item) => item.show),
    },
  ]
  if (session.person.value?.is_admin) {
    base.push({
      label: 'Administration',
      items: [
        { to: '/settings/admin/sps', label: 'Service providers', icon: Server, show: true },
        { to: '/settings/admin/accounts', label: 'Accounts', icon: Users, show: true },
        { to: '/settings/admin/machine-users', label: 'Machine users', icon: Bot, show: true },
        { to: '/settings/admin/policies', label: 'Instance policies', icon: SlidersHorizontal, show: true },
        { to: '/settings/admin/smtp', label: 'SMTP', icon: Mail, show: true },
        { to: '/settings/admin/orgs', label: 'Organisations', icon: Building2, show: true },
        { to: '/settings/admin/tree', label: 'Directory tree', icon: Network, show: true },
        { to: '/settings/admin/roles', label: 'Roles', icon: Shield, show: true },
      ].map((item) => ({ ...item, href: item.to })),
    })
  }
  return base
})

onMounted(async () => {
  profileSession.ensureSession().catch(() => {})
  try {
    config.value = await session.ensureConfig()
  } catch {
    // Passkeys stay hidden when config cannot be read.
  } finally {
    loading.value = false
  }
})
</script>

<template>
  <div class="flex min-h-full bg-background">
    <aside class="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r bg-sidebar md:flex">
      <div class="flex h-14 items-center border-b border-sidebar-border px-4">
        <RouterLink to="/settings/password" class="flex items-center gap-2">
          <span class="flex h-6 w-6 items-center justify-center rounded-md bg-primary text-[11px] font-bold text-primary-foreground">E</span>
          <span class="text-sm font-semibold">Undock.now</span>
          <span class="text-xs text-muted-foreground">Account</span>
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
            <RouterLink :to="item.to as string" custom v-slot="{ href, navigate, isActive }">
              <a
                :href="href"
                :class="[
                  'flex items-center gap-2 rounded-md px-2 py-1.5 text-sm transition-colors',
                  isActive ? 'bg-sidebar-accent font-medium text-foreground' : 'text-sidebar-foreground hover:bg-sidebar-accent hover:text-foreground',
                ]"
                :aria-current="isActive ? 'page' : undefined"
                @click="navigate"
              >
                <component :is="item.icon" class="h-4 w-4" />
                {{ item.label }}
              </a>
            </RouterLink>
          </template>
        </div>
        <a
          :href="accountUrl('/settings/profile')"
          class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground transition-colors hover:bg-sidebar-accent hover:text-foreground"
        >
          <ArrowLeft class="h-4 w-4" />
          Back to account
        </a>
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
              <svg viewBox="0 0 24 24" class="h-5 w-5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
                <path d="M4 6h16M4 12h16M4 18h16" />
              </svg>
            </Button>
          </DialogTrigger>
          <DialogContent class="left-0 top-0 h-full max-w-72 translate-x-0 translate-y-0 rounded-none border-r p-0 sm:rounded-none">
            <DialogTitle class="sr-only">Navigation</DialogTitle>
            <div class="flex h-14 items-center border-b px-4 text-sm font-semibold">Undock.now Account</div>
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
                  <RouterLink :to="item.to as string" custom v-slot="{ href, navigate, isActive }">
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
              <a
                :href="accountUrl('/settings/profile')"
                class="flex items-center gap-2 rounded-md px-2 py-2 text-sm text-muted-foreground"
                @click="mobileOpen = false"
              >
                <ArrowLeft class="h-4 w-4" />
                Back to account
              </a>
            </nav>
          </DialogContent>
        </Dialog>
        <span class="text-sm font-semibold">Account settings</span>
        <div class="ml-auto flex items-center gap-1">
          <ThemeToggle />
          <UserMenu />
        </div>
      </header>
      <main class="w-full flex-1 px-4 py-8 sm:px-6 md:py-12">
        <div v-if="loading" class="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 class="h-4 w-4 animate-spin" />
          Loading account settings…
        </div>
        <RouterView v-else />
      </main>
    </div>
  </div>
</template>
