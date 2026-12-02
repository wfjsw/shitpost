     1	<script setup lang="ts">
     2	import { reactive, ref } from 'vue'
     3	import { Loader2, MailCheck } from 'lucide-vue-next'
     4	import { toast } from 'vue-sonner'
     5	import { api, errorMessage, fieldErrors } from '@/auth/lib/api'
     6	import { loginWithReturn } from '@/auth/lib/origin'
     7	import PublicLayout from '@/auth/layouts/PublicLayout.vue'
     8	import FieldError from '@/components/FieldError.vue'
     9	import { Button } from '@/components/ui/button'
    10	import Card from '@/components/ui/card/Card.vue'
    11	import CardContent from '@/components/ui/card/CardContent.vue'
    12	import CardDescription from '@/components/ui/card/CardDescription.vue'
    13	import CardHeader from '@/components/ui/card/CardHeader.vue'
    14	import CardTitle from '@/components/ui/card/CardTitle.vue'
    15	import Input from '@/components/ui/input/Input.vue'
    16	import Label from '@/components/ui/label/Label.vue'
    17	
    18	const email = ref('')
    19	const errors = reactive<Record<string, string>>({})
    20	const formError = ref<string | null>(null)
    21	const submitting = ref(false)
    22	const sent = ref(false)
    23	
    24	async function submit() {
    25	  for (const key of Object.keys(errors)) delete errors[key]
    26	  formError.value = null
    27	  submitting.value = true
    28	  try {
    29	    await api.post('/password/reset', { email: email.value })
    30	    sent.value = true
    31	    toast.success('Reset link sent')
    32	  } catch (error) {
    33	    Object.assign(errors, fieldErrors(error))
    34	    formError.value = errorMessage(error)
    35	  } finally {
    36	    submitting.value = false
    37	  }
    38	}
    39	</script>
    40	
    41	<template>
    42	  <PublicLayout>
    43	    <Card>
    44	      <CardHeader>
    45	        <CardTitle>{{ sent ? 'Check your email' : 'Reset your password' }}</CardTitle>
    46	        <CardDescription v-if="!sent">Enter the email address on your account. We send a single-use reset link.</CardDescription>
    47	        <CardDescription v-else>If the address exists, a reset link is on its way to <span class="font-medium text-foreground">{{ email }}</span>.</CardDescription>
    48	      </CardHeader>
    49	      <CardContent class="space-y-4">
    50	        <template v-if="sent">
    51	          <div class="flex items-start gap-2 rounded-md border bg-muted/40 p-3 text-sm">
    52	            <MailCheck class="mt-0.5 h-4 w-4 shrink-0" />
    53	            <p>The link expires shortly. Check spam if it does not arrive.</p>
    54	          </div>
    55	          <Button class="w-full" as-child>
    56	            <a :href="loginWithReturn()">Back to sign in</a>
    57	          </Button>
    58	        </template>
    59	        <form v-else class="space-y-4" novalidate @submit.prevent="submit">
    60	          <div class="space-y-2">
    61	            <Label for="email">Email</Label>
    62	            <Input id="email" v-model="email" type="email" autocomplete="email" required placeholder="pilot@example.com" :aria-invalid="!!errors.email" />
    63	            <FieldError>{{ errors.email }}</FieldError>
    64	          </div>
    65	          <p v-if="formError" class="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive" role="alert">{{ formError }}</p>
    66	          <Button type="submit" class="w-full" :disabled="submitting">
    67	            <Loader2 v-if="submitting" class="h-4 w-4 animate-spin" />
    68	            Send reset link
    69	          </Button>
    70	          <p class="text-center text-sm text-muted-foreground">
    71	            <a :href="loginWithReturn()" class="font-medium text-foreground underline-offset-4 hover:underline">Back to sign in</a>
    72	          </p>
    73	        </form>
    74	      </CardContent>
    75	    </Card>
    76	  </PublicLayout>
    77	</template>
