import { expect, test } from "bun:test"

class Element extends EventTarget {
  dataset: Record<string, string> = {}
  hidden = true
  textContent = ""
  focused = false
  focus() {
    this.focused = true
  }
  toggleAttribute(_name: string, hidden: boolean) {
    this.hidden = hidden
  }
}

function page(hash: string) {
  const elements = new Map<string, Element>()
  function element(id: string) {
    const found = elements.get(id) ?? new Element()
    elements.set(id, found)
    return found
  }
  Object.assign(globalThis, {
    document: {
      documentElement: { lang: "en" },
      getElementById: element,
      querySelector: () => null,
      querySelectorAll: () => [],
    },
    window: { location: { hash, search: "?flow=first" }, addEventListener() {} },
    history: { replaceState() {} },
  })
  return element
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0))

test("retry loads the same device approval after a failed read", async () => {
  const element = page("#approval=ticket")
  element("device").dataset.msgWorking = "Working"
  let online = false
  const request = Promise.withResolvers<Response>()
  globalThis.fetch = async (_url, init) => {
    if (!online) return request.promise
    expect(JSON.parse(String(init?.body))).toEqual({ approval: "ticket" })
    return Response.json({
      client: "Terminal",
      audience: "api",
      user_code: "ABCD",
      username: "ana",
    })
  }
  await import("../src/device")
  expect(element("status").textContent).toBe("Working")
  expect(element("retry").hidden).toBe(true)
  request.reject(new Error("offline"))
  await settle()
  expect(element("status").textContent).toBe("")
  expect(element("retry").hidden).toBe(false)
  expect(element("retry").focused).toBe(true)
  online = true
  element("retry").dispatchEvent(new Event("click"))
  await settle()
  expect(element("confirm-client").textContent).toBe("Terminal")
  expect(element("confirm").hidden).toBe(false)
  expect(element("confirm-header").focused).toBe(true)
  expect(element("retry").hidden).toBe(true)
})

test("late autofill cannot replace the button prompt", async () => {
  const element = page("")
  const available = Promise.withResolvers<boolean>()
  class Key {
    static isConditionalMediationAvailable = () => available.promise
  }
  Object.assign(window, { PublicKeyCredential: Key })
  Object.assign(globalThis, { PublicKeyCredential: Key })
  let prompt = ""
  Object.assign(navigator, {
    credentials: {
      create() {},
      get(options: CredentialRequestOptions) {
        prompt = options.mediation ?? "button"
        return new Promise(() => {})
      },
    },
  })
  globalThis.fetch = async (_url, init) => {
    expect(new Headers(init?.headers).get("x-signin-flow")).toBe("first")
    return Response.json({ publicKey: { challenge: "abcd" } })
  }
  await import("../src/login")
  element("passkey").dispatchEvent(new Event("click"))
  await settle()
  available.resolve(true)
  await settle()
  expect(prompt).toBe("button")
})
