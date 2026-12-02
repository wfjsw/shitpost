<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { Loader2, MailCheck } from 'lucide-vue-next'
import { toast } from 'vue-sonner'
import { api, errorMessage, fieldErrors } from '@/auth/lib/api'
import { loginWithReturn } from '@/auth/lib/origin'
import { useAuthSession } from '@/auth/composables/useAuthSession'
import PublicLayout from '@/auth/layouts/PublicLayout.vue'
import FieldError from '@/components/FieldError.vue'
import { Button } from '@/components/ui/button'
import Card from '@/components/ui/card/Card.vue'
import CardContent from '@/components/ui/card/CardContent.vue'
import CardDescription from '@/components/ui/card/CardDescription.vue'
import CardHeader from '@/components/ui/card/CardHeader.vue'
import CardTitle from '@/components/ui/card/CardTitle.vue'
import Input from '@/components/ui/input/Input.vue'
import Label from '@/components/ui/label/Label.vue'

const session = useAuthSession()
const email = ref('')
const errors = reactive<Record<string, string>>({})
const formError = ref<string | null>(null)
const submitting = ref(false)
const sent = ref(false)
const checkingSession = ref(true)
const hasSession = computed(() => session.person.value !== null)

onMounted(async () => {
  try {
    await session.ensureSession()
  } catch {
    // Probing the session must not block the reset form.
  } finally {
    checkingSession.value = false
  }
})

async function submit() {
  for (const key of Object.keys(errors)) delete errors[key]
  formError.value = null
  submitting.value = true
  try {
    await api.post('/password/reset', { email: email.value })
    sent.value = true
    toast.success('Reset link sent')
  } catch (error) {
    Object.assign(errors, fieldErrors(error))
    formError.value = errorMessage(error)
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <PublicLayout>
    <Card>
      <CardHeader>
        <CardTitle>{{ sent ? 'Check your email' : 'Reset your password' }}</CardTitle>
        <CardDescription v-if="!sent">Enter the email address on your account. We send a single-use reset link.</CardDescription>
        <CardDescription v-else>If the address exists, a reset link is on its way to <span class="font-medium text-foreground">{{ email }}</span>.</CardDescription>
      </CardHeader>
      <CardContent class="space-y-4">
        <template v-if="sent">
          <div class="flex items-start gap-2 rounded-md border bg-muted/40 p-3 text-sm">
            <MailCheck class="mt-0.5 h-4 w-4 shrink-0" />
            <p>The link expires shortly. Check spam if it does not arrive.</p>
          </div>
          <Button class="w-full" as-child>
            <a :href="loginWithReturn()">Back to sign in</a>
          </Button>
        </template>
        <template v-else-if="!checkingSession && hasSession">
          <p class="text-sm text-muted-foreground">
            You are already signed in to this account. Log in again to send a reset link for a different account.
          </p>
          <Button class="w-full" as-child>
            <a :href="loginWithReturn()">Login to continue</a>
          </Button>
        </template>
        <form v-else-if="!checkingSession" class="space-y-4" novalidate @submit.prevent="submit">
          <div class="space-y-2">
            <Label for="email">Email</Label>
            <Input id="email" v-model="email" type="email" autocomplete="email" required placeholder="pilot@example.com" :aria-invalid="!!errors.email" />
            <FieldError>{{ errors.email }}</FieldError>
          </div>
          <p v-if="formError" class="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive" role="alert">{{ formError }}</p>
          <Button type="submit" class="w-full" :disabled="submitting">
            <Loader2 v-if="submitting" class="h-4 w-4 animate-spin" />
            Send reset link
          </Button>
          <p class="text-center text-sm text-muted-foreground">
            <a :href="loginWithReturn()" class="font-medium text-foreground underline-offset-4 hover:underline">Back to sign in</a>
          </p>
        </form>
      </CardContent>
    </Card>
  </PublicLayout>
</template>
