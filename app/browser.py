"""
browser.py - What the page needs from the browser and Streamlit does not offer

An invisible component that
- reports the address after Back or Forward, because Streamlit reruns with the address from before,
- searches while typing instead of after Enter,
- names controls for screen readers, hides icon names from them, and reads out changes,
- shows the top of the details when they change,
- brings a phone user from the details back to the list.
"""
from urllib.parse import parse_qsl

import streamlit as st

_HTML = '<p class="announce" role="status" aria-live="polite"></p>'
_CSS = ".announce { position: absolute; width: 1px; height: 1px; margin: 0; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }"

_JS = """
const SEARCH_DELAY = 350
const HEADER = 60 // height in px, it covers the top of the page
const GROUPS = { view: "View", severities: "Filter by severity" }
const BUTTONS = {
  '[data-testid="stExpandSidebarButton"]': "Menu",
  '[data-testid="stMainMenu"] button': "App options",
}

// One set of listeners for the tab, however often Streamlit mounts the component again
const shared = window.__vulngraph ??= { moves: 0, address: "", send: null }

const label = () => {
  for (const icon of document.querySelectorAll('[data-testid="stIconMaterial"]:not([aria-hidden])')) {
    icon.setAttribute("aria-hidden", "true")
  }
  for (const [key, name] of Object.entries(GROUPS)) {
    const group = document.querySelector(`.st-key-${key} [role="group"], .st-key-${key} [role="radiogroup"], .st-key-${key} [aria-label="button group"]`)
    if (group && group.getAttribute("aria-label") !== name) group.setAttribute("aria-label", name)
  }
  for (const [selector, name] of Object.entries(BUTTONS)) {
    const button = document.querySelector(selector)
    if (button && !button.getAttribute("aria-label")) button.setAttribute("aria-label", name)
  }
}

const openItem = () => {
  for (const host of document.querySelectorAll(".st-key-finding_list *")) {
    const open = host.shadowRoot?.querySelector('[aria-pressed="true"]')
    if (open) return open
  }
}

if (!shared.ready) {
  shared.ready = true
  window.addEventListener("popstate", () => {
    shared.moves += 1
    shared.address = location.search
    // Reporting to the page that is being left would bring that page back. The new one reports it below.
    if (location.pathname === shared.path) shared.send?.()
  })

  document.addEventListener("input", (event) => {
    const input = event.target
    if (!input.closest?.(".st-key-search")) return
    clearTimeout(shared.typing)
    // Streamlit takes over the text on Enter
    shared.typing = setTimeout(() => input.dispatchEvent(
      new KeyboardEvent("keypress", { key: "Enter", keyCode: 13, charCode: 13, bubbles: true })), SEARCH_DELAY)
  })

  document.addEventListener("click", (event) => {
    if (!event.target.closest?.(".vg-back")) return
    event.preventDefault()
    const calm = matchMedia("(prefers-reduced-motion: reduce)").matches
    const target = openItem() ?? document.querySelector(".st-key-finding_list")
    target?.focus({ preventScroll: true })
    target?.scrollIntoView({ block: "center", behavior: calm ? "auto" : "smooth" })
  })

  let queued = false
  new MutationObserver(() => {
    if (queued) return
    queued = true
    requestAnimationFrame(() => { queued = false; label() })
  }).observe(document.body, { childList: true, subtree: true })
}

export default function ({ data, parentElement, setTriggerValue }) {
  shared.send = () => setTriggerValue("moved", { move: shared.moves, address: shared.address })
  shared.path = location.pathname
  // Repeat the report until Python has seen it
  if (shared.moves && data.seen !== shared.moves) shared.send()
  label()

  // Next and Dismiss sit below the details, so start the new item from its top
  if (shared.item && data.item && shared.item !== data.item) {
    const details = document.querySelector(".st-key-finding_detail")
    details?.scrollTo(0, 0)
    if (details?.getBoundingClientRect().top < HEADER) details.scrollIntoView({ block: "start" })
  }
  shared.item = data.item

  const status = parentElement.querySelector(".announce")
  if (status.textContent !== data.announce) status.textContent = data.announce
}
"""

_component = st.components.v2.component("browser", html=_HTML, css=_CSS, js=_JS)


def _moved():
    # Not there yet while one page replaces another. The browser sends it again.
    state = st.session_state.get("browser")
    if state and (move := state.moved):
        st.session_state["seen_move"] = move["move"]
        st.session_state["moved_to"] = dict(parse_qsl(move["address"].lstrip("?")))


def announce(text: str):
    """Have screen readers read this out, once this run is finished."""
    st.session_state["announce"] = text


def connect():
    # Counts up so that the component runs every time, also when nothing else changed
    st.session_state["browser_runs"] = st.session_state.get("browser_runs", 0) + 1
    with st.container(key="browser_bridge"):
        _component(key="browser", on_moved_change=_moved, data={
            "run": st.session_state["browser_runs"],
            "seen": st.session_state.get("seen_move", 0),
            "item": st.session_state.get("selected"),
            "announce": st.session_state.pop("announce", ""),
        })
