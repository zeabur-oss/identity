// Account page: sign in with a password or a passkey, then rename, add and remove passkeys, link and unlink GitHub or Google
// accounts, add, change or remove a password, replace the authenticator or its recovery codes, and end sessions. Adding,
// linking and removing need a passkey confirmation from the last five minutes. The server says when one is due (next step "reauth"), and the page asks for
// it, then retries once.
import {
  assertionJson,
  cancelled,
  creationOptions,
  clearFieldError,
  fieldError,
  explain,
  messages,
  next,
  call,
  redirect,
  type Reply,
  registrationJson,
  requestOptions,
  signal,
  stale,
  supported,
  write,
} from "./webauthn"
import { wireHelp } from "./help"
import { codeStep, entered, longEnough, wireOtherAccount } from "./password"
import { showEnrolment, showRecovery, totpAnswer } from "./totp"
import type { AccountRecoveryCodes, PasswordSetupOptions, TotpEnrolment } from "./contract"

const root = document.getElementById("account")
const text = messages(root)

/** Where a task reports progress and failure: the page, a section or a dialog. */
type Place = Document | HTMLElement

function status(place: Place, message: string): void {
  write(place.querySelector("[data-status]"), message)
}

function fail(place: Place, message: string): void {
  status(place, "")
  write(place.querySelector("[data-error]"), message)
}

type Notice = { message: string; passkey: string }

/**
 * Reloads a list that changed in the meantime; the reloaded page shows `message`. The message
 * rides in the history entry, which survives the reload and which no link can set.
 */
function refresh(message: string, passkey: string): void {
  history.replaceState({ notice: { message, passkey } satisfies Notice }, "")
  location.reload()
}

/** After `refresh`: shows its message on the passkey's row if it is still listed, else at the top. */
function showNotice(): void {
  const notice = (history.state as { notice?: Notice } | null)?.notice
  if (!notice) return
  history.replaceState(null, "")
  const row = document.querySelector<HTMLElement>(`[data-passkey="${CSS.escape(notice.passkey)}"]`)
  fail(row ?? document, notice.message)
}

function showDone(): void {
  const notice = location.hash.match(/^#notice=([a-z-]+)$/)?.[1]
  const message = notice && root?.getAttribute(`data-notice-${notice}`)
  if (!message) return
  history.replaceState(null, "", location.pathname + location.search)
  status(document, message)
}

async function assertion(
  options: "sessionOptions" | "reauthOptions",
  route: "signIn" | "reauth",
): Promise<Reply> {
  const started = await call(options, null)
  if (!started.ok) return started
  const credential = await navigator.credentials.get({ publicKey: requestOptions(started.body) })
  if (!(credential instanceof PublicKeyCredential))
    throw new DOMException("no credential", "NotAllowedError")
  return call(route, { credential: assertionJson(credential) })
}

/** Runs `action`; if the server wants a fresh confirmation, gets one and runs it again. */
async function fresh(place: Place, action: () => Promise<Reply>): Promise<Reply> {
  const first = await action()
  if (next(first) !== "reauth") return first
  status(place, text("msgConfirm"))
  const confirmed = await assertion("reauthOptions", "reauth")
  if (!confirmed.ok) return confirmed
  status(place, text("msgWorking"))
  return action()
}

/** Set while a task runs, so a second press does not send the same change twice. */
let running = false

async function run(
  task: () => Promise<Reply | null>,
  place: Place = document,
  passkey = "",
): Promise<void> {
  if (running) return
  running = true
  fail(document, "")
  fail(place, "")
  status(place, text("msgWorking"))
  try {
    const reply = await task()
    if (reply) await settle(reply, place, passkey)
  } catch (error) {
    fail(place, text(failure(error)))
  } finally {
    running = false
  }
}

/** Only a passkey prompt throws a DOMException; anything else is a request that failed. */
function failure(error: unknown): string {
  if (cancelled(error)) return "msgCancelled"
  return error instanceof DOMException ? "msgFailed" : "msgError"
}

/** A finished task: reload to show the change, or explain why there is none. */
async function settle(reply: Reply, place: Place, passkey: string): Promise<void> {
  if (!reply.ok) return refused(reply, place, passkey)
  await signal(reply.body)
  location.reload()
}

function refused(reply: Reply, place: Place, passkey: string): void {
  const message = explain(reply, text)
  if (stale(reply)) refresh(message, passkey)
  else fail(place, fieldError(reply.body) ? "" : message)
}

function signInWithPassword(event: SubmitEvent): void {
  event.preventDefault()
  const { username, password, code } = entered()
  if (!username || !password) return fail(document, text("msgPasswordMissing"))
  run(async () => {
    const reply = await call("passwordSignIn", { username, password, code })
    if (next(reply) !== "code") return reply
    status(document, "")
    codeStep(true)
    return null
  })
}

function addPasskey(dialog: HTMLDialogElement): void {
  const label = value(dialog, "label").trim()
  run(async () => {
    const started = await fresh(dialog, () => call("addPasskeyOptions", null))
    if (!started.ok) return started
    const credential = await navigator.credentials.create({
      publicKey: creationOptions(started.body),
    })
    if (!(credential instanceof PublicKeyCredential))
      throw new DOMException("no credential", "NotAllowedError")
    return call("addPasskey", { credential: registrationJson(credential), label: label || null })
  }, dialog)
}

/**
 * Safari on iOS draws its keyboard over the page and may push the page up, and `dvh` does not
 * change. Keeps an open dialog in the part of the page that is still visible.
 */
function stayVisible(): void {
  const view = window.visualViewport
  if (!view || view.scale !== 1) return
  const { style } = document.documentElement
  style.setProperty("--view-top", `${view.offsetTop}px`)
  style.setProperty("--view-height", `${view.height}px`)
  document.querySelector("dialog[open] input:focus")?.scrollIntoView({ block: "nearest" })
}

/** Whether the new password in `dialog` is too short; says so at its field. */
function tooShort(dialog: HTMLDialogElement): boolean {
  const chosen = dialog.querySelector<HTMLInputElement>("[name=new]")
  if (!chosen || longEnough(chosen)) return false
  fail(dialog, "")
  return fieldError({ field: "new-password", detail: text("msgTooShort") })
}

/**
 * Opens a dialog in `item` (`dialog[data-<name>]`) from its `data-opens` buttons. It stays open
 * while `submit` runs, so a refusal shows where it is corrected.
 */
function wireDialog(
  item: HTMLElement,
  name: string,
  submit: (dialog: HTMLDialogElement) => void,
  open: (dialog: HTMLDialogElement) => void = (dialog) => dialog.showModal(),
): void {
  const dialog = item.querySelector<HTMLDialogElement>(`dialog[data-${name}]`)
  const form = dialog?.querySelector("form")
  if (!dialog || !form) return
  for (const opener of item.querySelectorAll(`[data-opens=${name}]`))
    opener.addEventListener("click", () => {
      if (!running) open(dialog)
    })
  dialog.querySelector("[data-close]")?.addEventListener("click", () => {
    if (!running) dialog.close()
  })
  dialog.addEventListener("cancel", (event) => {
    if (running) event.preventDefault()
  })
  // A browser may close the dialog on a second Escape although `cancel` was prevented.
  dialog.addEventListener("keydown", (event) => {
    if (running && event.key === "Escape") event.preventDefault()
  })
  dialog.addEventListener("close", () => {
    clearFieldError()
    fail(dialog, "")
    form.reset()
  })
  dialog.addEventListener("submit", (event) => {
    event.preventDefault()
    if (running) return
    if (!tooShort(dialog) && form.reportValidity()) submit(dialog)
  })
}

/** Wires a row's remove confirmation. `passkey` names the row's passkey, if any. */
function wireRemove(item: HTMLElement, remove: () => Promise<Reply>, passkey: string): void {
  wireDialog(item, "confirm", (dialog) => {
    run(() => fresh(dialog, remove), dialog, passkey)
  })
}

function wirePasskey(item: HTMLElement): void {
  const name = item.dataset.passkey ?? ""
  wireRemove(item, () => call("removePasskey", null, { name }), name)
  wireDialog(item, "rename", (dialog) => {
    const label = value(dialog, "label").trim()
    if (label) run(() => call("renamePasskey", { label }, { name }), dialog, name)
  })
}

/** Starts linking: after a fresh confirmation, the server answers with the provider's URL. */
function link(button: HTMLElement): void {
  const provider = button.dataset.link ?? ""
  run(async () => {
    const reply = await fresh(document, () => call("link", { provider }))
    const to = redirect(reply)
    if (!to) return reply
    location.assign(to)
    return null
  })
}

/** Show any recovery codes before reloading with the notice. */
function change(dialog: HTMLDialogElement, send: () => Promise<Reply>, notice: string): void {
  run(async () => {
    const reply = await fresh(dialog, send)
    if (!reply.ok) return reply
    const { others_left, recovery_codes } = reply.body as AccountRecoveryCodes
    location.hash = `notice=${others_left ? "others-left" : notice}`
    if (!recovery_codes) return reply
    dialog.close()
    showRecovery(recovery_codes)
    document.getElementById("recovery")?.focus()
    return null
  }, dialog)
}

/** Runs `options` and opens `dialog` with what it answers, or explains at `place` why not. */
function openWith(
  dialog: HTMLDialogElement,
  place: Place,
  options: () => Promise<Reply>,
  shown: (body: unknown) => void,
): void {
  run(async () => {
    const reply = await options()
    if (!reply.ok) return reply
    shown(reply.body)
    status(place, "")
    dialog.showModal()
    return null
  }, place)
}

function value(dialog: HTMLDialogElement, name: string): string {
  return dialog.querySelector<HTMLInputElement>(`[name=${name}]`)?.value ?? ""
}

/** The current password and code typed in `dialog`, or nulls to confirm with a passkey. */
function confirmation(dialog: HTMLDialogElement): { current: string | null; code: string | null } {
  return { current: value(dialog, "current") || null, code: value(dialog, "code").trim() || null }
}

/** Adding a password: after a passkey confirmation, with an authenticator when one is needed. */
function wireAdd(section: HTMLElement): void {
  let sealed: string | null = null
  wireDialog(
    section,
    "add-password",
    (dialog) => {
      const body = { password: value(dialog, "new"), totp: totpAnswer(sealed) }
      change(dialog, () => call("addPassword", body), "password-added")
    },
    (dialog) =>
      openWith(
        dialog,
        section,
        () => fresh(section, () => call("addPasswordOptions", null)),
        (body) => {
          const { totp } = body as PasswordSetupOptions
          sealed = totp ? showEnrolment(totp) : null
        },
      ),
  )
}

/** Replacing the authenticator or its recovery codes, confirmed in the dialog or with a passkey. */
function wireAuthenticator(section: HTMLElement): void {
  let sealed: string | null = null
  wireDialog(
    section,
    "authenticator",
    (dialog) => {
      const totp = totpAnswer(sealed)
      if (!totp) return
      const body = { ...confirmation(dialog), totp }
      change(dialog, () => call("replaceAuthenticator", body), "authenticator-replaced")
    },
    (dialog) =>
      openWith(
        dialog,
        section,
        () => call("authenticatorOptions", null),
        (body) => {
          sealed = showEnrolment(body as TotpEnrolment)
        },
      ),
  )
  wireDialog(section, "recovery", (dialog) => {
    const body = confirmation(dialog)
    change(dialog, () => call("regenerateRecoveryCodes", body), "recovery-regenerated")
  })
}

function wirePassword(section: HTMLElement): void {
  wireAdd(section)
  wireAuthenticator(section)
  wireDialog(section, "change", (dialog) => {
    const body = { current: value(dialog, "current"), new: value(dialog, "new") }
    change(dialog, () => call("changePassword", body), "password-changed")
  })
  wireDialog(section, "confirm", (dialog) => {
    const current = value(dialog, "current")
    change(dialog, () => call("removePassword", { current }), "password-removed")
  })
}

function localizeDates(): void {
  const format = new Intl.DateTimeFormat(root?.dataset.lang, { dateStyle: "medium" })
  for (const time of document.querySelectorAll<HTMLTimeElement>("time[datetime]")) {
    const date = new Date(time.dateTime)
    if (!Number.isNaN(date.getTime())) time.textContent = format.format(date)
  }
}

if (root) {
  localizeDates()
  document
    .getElementById("sign-out")
    ?.addEventListener("click", () => run(() => call("signOut", null)))
  document
    .getElementById("sign-out-others")
    ?.addEventListener("click", () => run(() => call("revokeOtherSessions", null)))
  const passwordSection = document.getElementById("password")
  if (passwordSection) wirePassword(passwordSection)
  document.getElementById("recovery-saved")?.addEventListener("click", () => location.reload())
  for (const item of document.querySelectorAll<HTMLElement>("[data-session]")) {
    const button = item.querySelector("[data-action=revoke]")
    button?.addEventListener("click", () => {
      run(() => call("revokeSession", null, { name: item.dataset.session ?? "" }))
    })
  }
  document.getElementById("sign-in")?.addEventListener("submit", signInWithPassword)
  wireHelp()
  for (const event of ["resize", "scroll"])
    window.visualViewport?.addEventListener(event, stayVisible)
  wireOtherAccount(() => {
    clearFieldError()
    fail(document, "")
    codeStep(false)
  })
  for (const item of document.querySelectorAll<HTMLElement>("[data-passkey]")) wirePasskey(item)
  if (!supported()) {
    document.getElementById("unsupported")?.removeAttribute("hidden")
    for (const button of document.querySelectorAll<HTMLElement>("[data-needs-passkey]"))
      button.hidden = true
  } else {
    document
      .getElementById("account-sign-in")
      ?.addEventListener("click", () => run(() => assertion("sessionOptions", "signIn")))
    wireDialog(root, "add", addPasskey)
    for (const item of document.querySelectorAll<HTMLElement>("[data-linked]"))
      wireRemove(item, () => call("unlink", null, { name: item.dataset.linked ?? "" }), "")
    for (const button of document.querySelectorAll<HTMLButtonElement>("button[data-link]"))
      button.addEventListener("click", () => link(button))
    if (location.hash === "#add") document.getElementById("add")?.click()
  }
  showNotice()
  showDone()
}
