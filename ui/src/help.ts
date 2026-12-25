// "Can't sign in?" on the sign-in and account pages (templates/ui.html): opens the dialog and
// copies its command.
import { messages, write } from "./webauthn"

const dialog = document.querySelector<HTMLDialogElement>("#help")

export function wireHelp(): void {
  document.getElementById("help-open")?.addEventListener("click", () => dialog?.showModal())
  const copy = document.getElementById("help-copy")
  const command = document.getElementById("help-command")
  if (!copy || !command) return
  copy.addEventListener("click", () => {
    copyText(command).then(
      () => copied(copy),
      // The browser refused: leave the command selected, ready to copy by hand.
      () => window.getSelection()?.selectAllChildren(command),
    )
  })
}

// Async, so that a missing clipboard (a page served without TLS) rejects as a refusal does.
async function copyText(element: HTMLElement): Promise<void> {
  await navigator.clipboard.writeText(element.textContent)
}

function copied(button: HTMLElement): void {
  button.dataset.copied = ""
  write(document.getElementById("help-copied"), messages(button)("msgCopied"))
}

export function closeHelp(): void {
  dialog?.close()
}
