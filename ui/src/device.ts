// Device verification page (templates/device.html): enter the code a device shows, sign in, then
// approve or deny. The sign-in comes back with the approval ticket in the fragment, which never
// reaches the server's logs; the page takes it out of the address and sends it in the body.
import { call, explain, messages, type Reply, redirect, say, write } from "./webauthn"

const form = document.getElementById("device") as HTMLFormElement | null
const text = messages(form)
let busy = false

function show(ids: string[], shown: boolean): void {
  for (const id of ids) document.getElementById(id)?.toggleAttribute("hidden", !shown)
}

/**
 * Points the language links at this address with only `lang` changed and at `fragment`, so
 * switching language keeps the `user_code` and the approval ticket.
 */
function languageLinks(fragment: string): void {
  for (const link of document.querySelectorAll<HTMLAnchorElement>("a[data-lang-link]")) {
    const url = new URL(window.location.href)
    url.searchParams.set("lang", link.hreflang)
    url.hash = fragment
    link.href = url.href
  }
}

function refused(reply: Reply): void {
  say("status", "")
  say("error", explain(reply, text))
}

/** Runs `step` unless another one runs; a step that throws shows the generic message. */
async function once(step: () => Promise<void>): Promise<void> {
  if (busy) return
  busy = true
  say("error", "")
  try {
    await step()
  } catch {
    say("error", text("msgError"))
  } finally {
    say("status", "")
    busy = false
  }
}

async function enter(): Promise<void> {
  const code = document.querySelector<HTMLInputElement>("#user-code")?.value ?? ""
  const reply = await call("deviceCode", { user_code: code })
  const next = redirect(reply)
  if (next) window.location.assign(next)
  else refused(reply)
}

async function confirm(approval: string): Promise<void> {
  show(["retry"], false)
  say("status", text("msgWorking"))
  const reply = await call("deviceApproval", { approval }).catch(() => null)
  if (!reply?.ok) {
    show(["retry"], true)
    if (reply) refused(reply)
    else say("error", text("msgError"))
    document.getElementById("retry")?.focus()
    return
  }
  say("status", "")
  const { client = "", audience = "", user_code = "", username = "" } = reply.body
  const shown = { client, audience, "user-code": user_code, user: username }
  for (const [id, value] of Object.entries(shown))
    write(document.getElementById(`confirm-${id}`), value)
  show(["enter-header", "retry"], false)
  show(["confirm-header", "confirm"], true)
  document.getElementById("confirm-header")?.focus()
  listen("approve", approval, true)
  listen("deny", approval, false)
}

function listen(id: string, approval: string, approve: boolean): void {
  document
    .getElementById(id)
    ?.addEventListener("click", () => void once(() => decide(approval, approve)))
}

async function decide(approval: string, approve: boolean): Promise<void> {
  const reply = await call("deviceDecision", { approval, approve })
  if (!reply.ok) return refused(reply)
  const outcome = reply.body.approved ? "Approved" : "Denied"
  write(document.getElementById("done-title"), text(`msg${outcome}Title`))
  write(document.getElementById("done-body"), text(`msg${outcome}Body`))
  show(["confirm", "confirm-header"], false)
  languageLinks("")
  show(["done-header"], true)
  document.getElementById("done-header")?.focus()
}

const approval = new URLSearchParams(window.location.hash.slice(1)).get("approval")
if (form && approval) {
  history.replaceState(null, "", window.location.pathname)
  languageLinks(new URLSearchParams({ approval }).toString())
  show(["device"], false)
  const retry = () => void once(() => confirm(approval))
  document.getElementById("retry")?.addEventListener("click", retry)
  retry()
} else {
  languageLinks("")
  form?.addEventListener("submit", (event) => {
    event.preventDefault()
    void once(enter)
  })
}
