// Sign-in page: username and password, then an authenticator code if the account has one;
// passkey autofill (conditional mediation) on the username field, and a passkey button.
import {
  assertionJson,
  cancelled,
  explain,
  fieldError,
  clearFieldError,
  messages,
  next,
  call,
  type Reply,
  redirect,
  requestOptions,
  say,
  signal,
  supported,
  upstreamButtons,
} from "./webauthn"
import { closeHelp, wireHelp } from "./help"
import { codeStep, entered, wireOtherAccount } from "./password"

const form = document.getElementById("sign-in") as HTMLFormElement | null
const text = messages(form)
const passkey = document.getElementById("passkey")
const autofill = new AbortController()
for (const link of document.querySelectorAll<HTMLAnchorElement>("a[data-lang-link]")) {
  const url = new URL(window.location.href)
  url.searchParams.set("lang", link.hreflang)
  link.href = url.href
}
// Set while an assertion is being checked or the page is on its way out, so autofill and the
// button never send two: the second answer would reach the app after the first had used it up.
let finishing = false
// The request has ended (expired, or finished elsewhere): offer the apps instead of a form that
// can only fail.
function ended(): void {
  autofill.abort()
  const view = document.getElementById("ended")
  if (!view) return
  closeHelp()
  for (const id of ["request", "request-header"])
    document.getElementById(id)?.setAttribute("hidden", "")
  view.hidden = false
  const header = document.getElementById("ended-header")
  header?.removeAttribute("hidden")
  header?.focus()
}

async function finish(credential: Credential | null): Promise<void> {
  if (!(credential instanceof PublicKeyCredential))
    throw new DOMException("no credential", "NotAllowedError")
  if (finishing) return
  finishing = true
  try {
    finishing = await send(credential)
  } catch (error) {
    finishing = false
    throw error
  }
}

/** Sends the assertion; true when the page is on its way to the app. */
async function send(credential: PublicKeyCredential): Promise<boolean> {
  const reply = await call("login", { credential: assertionJson(credential) })
  await signal(reply.body)
  say("status", "")
  const to = redirect(reply)
  if (to) {
    window.location.assign(to)
    return true
  }
  failed(reply)
  return false
}

function failed(reply: Reply): void {
  const step = next(reply)
  if (step === "ended") ended()
  else if (step === "code") askForCode()
  else if (!fieldError(reply.body)) say("error", explain(reply, text))
}

/** The password was right: the code step takes the place of the username and password. */
function askForCode(): void {
  secondStep(true)
}

/** Shows the code step, or goes back to the first step; the other ways in show only with it. */
function secondStep(shown: boolean): void {
  codeStep(shown)
  document.getElementById("help-open")?.toggleAttribute("hidden", shown)
  document.getElementById("alternatives")?.toggleAttribute("hidden", shown && !supported())
  for (const button of document.querySelectorAll("[data-provider]"))
    button.toggleAttribute("hidden", shown)
}

async function options(signal?: AbortSignal): Promise<PublicKeyCredentialRequestOptions | null> {
  const reply = await call("loginOptions", null)
  if (!reply.ok) {
    if (!signal?.aborted) {
      say("status", "")
      failed(reply)
    }
    return null
  }
  return requestOptions(reply.body)
}

async function startAutofill(): Promise<void> {
  const available = await PublicKeyCredential.isConditionalMediationAvailable?.()
  if (!available || autofill.signal.aborted) return
  const publicKey = await options(autofill.signal)
  if (publicKey && !autofill.signal.aborted) await autofillWith(publicKey)
}

async function autofillWith(publicKey: PublicKeyCredentialRequestOptions): Promise<void> {
  // Nothing was asked of the user yet, so a failed offer stays quiet; the button shows the cause.
  const credential = await navigator.credentials
    .get({ publicKey, mediation: "conditional", signal: autofill.signal })
    .catch(() => null)
  if (credential && !autofill.signal.aborted)
    await finish(credential).catch(() => say("error", text("msgError")))
}

function signInWithPassword(event: SubmitEvent): void {
  event.preventDefault()
  if (finishing) return
  const { username, password, code } = entered()
  say("status", "")
  if (!username || !password) {
    say("error", text("msgPasswordMissing"))
    return
  }
  finishing = true
  say("error", "")
  autofill.abort()
  void sendPassword(username, password, code)
}

async function sendPassword(
  username: string,
  password: string,
  code: string | null,
): Promise<void> {
  try {
    const reply = await call("passwordLogin", { username, password, code })
    finishing = leave(reply)
    if (!finishing) failed(reply)
  } catch {
    finishing = false
    say("error", text("msgError"))
  }
}

/** Goes to the app the reply names; true when the page is on its way out. */
function leave(reply: Reply): boolean {
  const to = redirect(reply)
  if (!to) return false
  autofill.abort()
  window.location.assign(to)
  return true
}

function signInWithPasskey(): void {
  if (finishing) return
  autofill.abort()
  void signInWithButton()
}

async function signInWithButton(): Promise<void> {
  say("error", "")
  say("status", text("msgWorking"))
  try {
    const publicKey = await options()
    if (!publicKey) return
    await finish(await navigator.credentials.get({ publicKey }))
  } catch (error) {
    say("status", "")
    say("error", text(cancelled(error) ? "msgCancelled" : "msgFailed"))
  }
}

// A page restored from the back-forward cache may show a request that has since ended.
window.addEventListener("pageshow", (event) => {
  if (event.persisted) window.location.reload()
})

if (form) {
  const expiresIn = Number(form.dataset.expiresIn)
  if (expiresIn >= 0) window.setTimeout(ended, expiresIn * 1000)
  // Upstream providers work without passkey support.
  upstreamButtons(
    () => {
      autofill.abort()
      return {}
    },
    text,
    { ended },
  )
  form.addEventListener("submit", signInWithPassword)
  wireHelp()
  wireOtherAccount(() => {
    say("error", "")
    clearFieldError()
    secondStep(false)
  })
  if (!supported()) {
    passkey?.setAttribute("hidden", "")
    document.getElementById("unsupported")?.removeAttribute("hidden")
  } else {
    passkey?.addEventListener("click", signInWithPasskey)
    void startAutofill().catch(() => {})
  }
}
