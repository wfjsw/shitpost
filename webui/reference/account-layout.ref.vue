<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { RouterLink, RouterView } from 'vue-router'
import { ArrowLeft, Building2, KeyRound, Loader2, LogOut, Mail, Monitor, Server, ShieldCheck, SlidersHorizontal, Terminal, Usb, UserRound, Users } from 'lucide-vue-next'
import ThemeToggle from '@/components/ThemeToggle.vue'
import { Button } from '@/components/ui/button'
import { useAuthSession } from '@/auth/composables/useAuthSession'
import { useTheme } from '@/composables/useTheme'
import { accountUrl } from '@/auth/lib/origin'
import { initials } from '@/lib/utils'

const session = useAuthSession()
const { init } = useTheme()
init()

const config = ref<Awaited<ReturnType<typeof session.ensureConfig>> | null>(null)
const loading = ref(true)

const canPasskeys = computed(() => session.capabilities.value.passkeys ?? config.value?.mode === 'zitadel')
const canSecurityKeys = computed(() => session.capabilities.value.security_keys ?? config.value?.mode === 'zitadel')

const items = computed(() => {
  const can = session.can.value
  const list = [
    { to: '/settings/password', label: 'Password', icon: KeyRound, show: can.password_change },
    { to: '/settings/email', label: 'Email', icon: Mail, show: can.email_change },
    { to: '/settings/mfa', label: 'MFA', icon: ShieldCheck, show: can.totp || can.recovery_codes || can.email_otp },
    { to: '/settings/passkeys', label: 'Passkeys', icon: UserRound, show: canPasskeys.value },
    { to: '/settings/security-keys', label: 'Security keys', icon: Usb, show: canSecurityKeys.value },
    { to: '/settings/sessions', label: 'Sessions', icon: Monitor, show: true },
    { to: '/settings/app-passwords', label: 'App passwords', icon: Terminal, show: true },
  ]
  return list.filter((item) => item.show)
})

onMounted(async () => {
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
    <aside class="sticky top-0 hidden h-screen w-56 shrink-0 flex-col border-r bg-sidebar md:flex">
      <div class="flex h-14 items-center border-b border-sidebar-border px-3">
        <RouterLink to="/settings/password" class="flex items-center gap-2">
          <span class="flex h-6 w-6 items-center justify-center rounded-md bg-primary text-[11px] font-bold text-primary-foreground">E</span>
          <span class="text-sm font-semibold">Account</span>
        </RouterLink>
      </div>
      <nav class="flex-1 space-y-1 overflow-y-auto p-3">
        <p class="px-2 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Account</p>
        <RouterLink
          v-for="item in items"
          :key="item.to"
          :to="item.to"
          custom
          v-slot="{ href, navigate, isActive }"
        >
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
        <a
          :href="accountUrl('/settings/profile')"
          class="mt-4 flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground hover:bg-sidebar-accent hover:text-foreground"
        >
          <ArrowLeft class="h-4 w-4" />
          Back to account
        </a>
        <template v-if="session.person.value?.is_admin">
          <p class="mt-4 px-2 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Administration</p>
          <RouterLink
            to="/settings/admin/sps"
            class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground hover:bg-sidebar-accent hover:text-foreground"
            active-class="bg-sidebar-accent font-medium text-foreground"
          >
            <Server class="h-4 w-4" />
            Service providers
          </RouterLink>
          <RouterLink
            to="/settings/admin/accounts"
            class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground hover:bg-sidebar-accent hover:text-foreground"
            active-class="bg-sidebar-accent font-medium text-foreground"
          >
            <Users class="h-4 w-4" />
            Accounts
          </RouterLink>
          <RouterLink
            to="/settings/admin/machine-users"
            class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground hover:bg-sidebar-accent hover:text-foreground"
            active-class="bg-sidebar-accent font-medium text-foreground"
          >
            <Bot class="h-4 w-4" />
            Machine users
          </RouterLink>
          <RouterLink
            to="/settings/admin/policies"
            class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground hover:bg-sidebar-accent hover:text-foreground"
            active-class="bg-sidebar-accent font-medium text-foreground"
          >
            <SlidersHorizontal class="h-4 w-4" />
            Instance policies
          </RouterLink>
          <RouterLink
            to="/settings/admin/smtp"
            class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground hover:bg-sidebar-accent hover:text-foreground"
            active-class="bg-sidebar-accent font-medium text-foreground"
          >
            <Mail class="h-4 w-4" />
            SMTP
          </RouterLink>
          <RouterLink
            to="/settings/admin/orgs"
            class="flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground hover:bg-sidebar-accent hover:text-foreground"
            active-class="bg-sidebar-accent font-medium text-foreground"
          >
            <Building2 class="h-4 w-4" />
            Organisations
          </RouterLink>
        </template>
      </nav>
      <div class="border-t border-sidebar-border p-3">
        <div class="mb-2 flex min-w-0 items-center gap-2 px-1">
          <span class="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-muted text-[11px] font-semibold">
            {{ initials(session.person.value?.display_name) }}
          </span>
          <div class="min-w-0">
            <p class="truncate text-sm font-medium">{{ session.person.value?.display_name }}</p>
            <p class="truncate text-xs text-muted-foreground">{{ session.person.value?.email }}</p>
          </div>
        </div>
        <div class="flex items-center justify-between">
          <Button as-child variant="ghost" size="sm" class="text-muted-foreground">
            <RouterLink to="/logout">
              <LogOut class="h-4 w-4" />
              Sign out
            </RouterLink>
          </Button>
          <ThemeToggle />
        </div>
      </div>
    </aside>

    <div class="flex min-w-0 flex-1 flex-col">
      <header class="sticky top-0 z-20 flex h-14 items-center gap-2 border-b bg-background/95 px-3 backdrop-blur md:hidden">
        <RouterLink to="/settings/password" class="flex items-center gap-2">
          <span class="flex h-6 w-6 items-center justify-center rounded-md bg-primary text-[11px] font-bold text-primary-foreground">E</span>
          <span class="text-sm font-semibold">Account</span>
        </RouterLink>
        <div class="ml-auto flex items-center gap-1">
          <ThemeToggle />
          <Button as-child variant="ghost" size="icon">
            <RouterLink to="/logout" aria-label="Sign out">
              <LogOut class="h-4 w-4" />
            </RouterLink>
          </Button>
        </div>
      </header>
      <div class="flex gap-1 overflow-x-auto border-b px-2 py-2 md:hidden">
        <RouterLink
          v-for="item in items"
          :key="item.to"
          :to="item.to"
          class="whitespace-nowrap rounded-md px-3 py-1.5 text-sm"
          active-class="bg-accent font-medium"
