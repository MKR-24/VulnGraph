"""
graph_view.py - The attack graph: files on the left, linked to the fixes or findings in them

A Streamlit component. Clicking an item, or moving to it with the arrow keys, reports its id back to Python.
"""
from collections.abc import Callable

import streamlit as st

from fixes import rank
from ui import SEVERITY_COLORS, SEVERITY_LABELS

_HTML = """
<div class="graph" role="group">
  <svg aria-hidden="true"></svg>
  <ul class="files" aria-label="Files"></ul>
  <ul class="findings" aria-label="Findings"></ul>
</div>
"""

_CSS = """
.graph {
  --row: 32px;
  position: relative;
  display: grid;
  grid-template-columns: minmax(144px, 21%) minmax(36px, 15%) minmax(0, 1fr);
  font-family: var(--st-font);
  font-size: 0.9375rem;
  color: var(--st-text-color);
}
ul { list-style: none; margin: 0; padding: 0; }
svg { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; }
path {
  fill: none;
  stroke-width: 1.5;
  opacity: 0.5;
  transition: opacity 150ms cubic-bezier(0.2, 0, 0, 1);
}
.graph.focus path { opacity: 0.3; }
.graph.focus path.on { opacity: 1; stroke-width: 2.5; }
.files { position: relative; grid-column: 1; }
.file {
  position: absolute;
  right: 0;
  max-width: 100%;
  box-sizing: border-box;
  transform: translateY(-50%);
  padding: 5px 10px;
  background: var(--st-secondary-background-color);
  border: 1px solid #56798a;
  border-radius: 4px;
  line-height: 1.25;
}
.file b { display: block; font-weight: 600; overflow-wrap: anywhere; }
.file span { font-size: 0.8125rem; color: #a3bac1; }
.findings { grid-column: 3; min-width: 0; }
.finding {
  display: grid;
  grid-template-columns: 14px minmax(0, 1fr) auto 4.25rem;
  align-items: center;
  column-gap: 10px;
  width: 100%;
  min-height: var(--row);
  padding: 5px 10px 5px 0;
  border: 0;
  border-radius: 16px 4px 4px 16px;
  background: none;
  color: inherit;
  font: inherit;
  text-align: left;
  cursor: pointer;
  touch-action: manipulation;
}
.finding:hover { background: #18333d; }
.finding[aria-pressed="true"] { background: #234552; }
.finding:focus-visible { outline: 2px solid var(--st-link-color); outline-offset: -2px; }
.mark { width: 12px; height: 12px; margin-left: 1px; border-radius: 50%; }
.mark.secret { border-radius: 1px; transform: rotate(45deg) scale(0.85); }
.title {
  display: -webkit-box;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 3;
  overflow: hidden;
  overflow-wrap: anywhere;
  line-height: 1.35;
}
.exploited { margin-right: 8px; padding: 1px 7px; border-radius: 4px; background: #e6f0f1; color: #10262e; font-size: 0.75rem; font-weight: 600; }
.id { font-family: var(--st-code-font); font-size: 0.8125rem; color: #a3bac1; white-space: nowrap; }
.severity { font-size: 0.8125rem; color: #a3bac1; }

@container (max-width: 620px) {
  .graph { --row: 48px; grid-template-columns: 112px 26px minmax(0, 1fr); font-size: 0.875rem; }
  .file { padding: 4px 6px; font-size: 0.75rem; }
  .file span { font-size: 0.75rem; }
  .finding { grid-template-columns: 14px auto minmax(0, 1fr); align-content: center; column-gap: 8px; padding-right: 6px; }
  .mark { grid-row: 1 / 3; }
  .title { grid-column: 2 / 4; grid-row: 1; }
  .severity { grid-column: 2; grid-row: 2; }
  .id { grid-column: 3; grid-row: 2; overflow: hidden; text-overflow: ellipsis; }
}

/* Once, on first load: the links grow from each file to its findings */
.graph.enter path {
  stroke-dasharray: 1;
  animation: trace 520ms cubic-bezier(0.2, 0, 0, 1) backwards;
}
@keyframes trace { from { stroke-dashoffset: 1; } }
@media (prefers-reduced-motion: reduce) {
  .graph.enter path { animation: none; }
  path { transition: none; }
}
:host { display: block; container-type: inline-size; }
"""

_JS = """
const instances = new WeakMap()

const make = (tag, className, text) => {
  const node = document.createElement(tag)
  if (className) node.className = className
  if (text !== undefined) node.textContent = text
  return node
}

export default function (component) {
  const { data, parentElement, setTriggerValue } = component
  const graph = parentElement.querySelector(".graph")
  const svg = graph.querySelector("svg")
  const fileList = graph.querySelector(".files")
  const findingList = graph.querySelector(".findings")

  let state = instances.get(parentElement)
  const isFirst = !state
  if (isFirst) {
    state = { signature: "", selected: null, links: [], files: new Map(), findings: new Map() }
    instances.set(parentElement, state)
    state.observer = new ResizeObserver(() => state.draw())
    state.observer.observe(graph)
    // The text reflows when its font arrives, without changing the size of the graph
    document.fonts.addEventListener("loadingdone", () => state.draw())
  }

  const highlight = (id) => {
    graph.classList.toggle("focus", Boolean(id))
    for (const link of state.links) link.path.classList.toggle("on", link.finding === id || link.file === id)
  }

  const select = (id) => {
    state.selected = id
    for (const [key, button] of state.findings) button.setAttribute("aria-pressed", String(key === id))
    highlight(id)
  }

  // Place each file beside its findings, then draw a curve for every link
  state.draw = () => {
    const box = graph.getBoundingClientRect()
    if (!box.width) return
    const middle = (el) => { const r = el.getBoundingClientRect(); return r.top - box.top + r.height / 2 }
    const wanted = [...state.files].map(([id, el]) => {
      const ys = state.links.filter((l) => l.file === id).map((l) => middle(state.findings.get(l.finding)))
      // In a list by urgency, a file belongs next to its most urgent item
      const y = data.byUrgency ? Math.min(...ys) : ys.reduce((a, b) => a + b, 0) / ys.length
      return { id, el, height: el.offsetHeight, y }
    }).sort((a, b) => a.y - b.y)
    let edge = 0
    for (const f of wanted) {
      f.y = Math.max(f.y, edge + f.height / 2)
      edge = f.y + f.height / 2 + 6
    }
    let floor = Math.max(findingList.offsetHeight, edge - 6)
    fileList.style.minHeight = floor + "px"
    for (const f of [...wanted].reverse()) {
      f.y = Math.min(f.y, floor - f.height / 2)
      floor = f.y - f.height / 2 - 6
      f.el.style.top = f.y + "px"
    }
    const at = new Map(wanted.map((f) => [f.id, f.y]))
    const x1 = fileList.getBoundingClientRect().right - box.left
    const x2 = findingList.getBoundingClientRect().left - box.left + 7
    const bend = (x2 - x1) * 0.55
    for (const link of state.links) {
      const y1 = at.get(link.file)
      const y2 = middle(state.findings.get(link.finding))
      link.path.setAttribute("d", `M${x1} ${y1}C${x1 + bend} ${y1} ${x2 - bend} ${y2} ${x2} ${y2}`)
    }
  }

  const signature = JSON.stringify([data.files, data.findings])
  if (signature !== state.signature) {
    state.signature = signature
    state.links = []
    state.files.clear()
    state.findings.clear()
    svg.replaceChildren()
    fileList.replaceChildren()
    findingList.replaceChildren()

    for (const file of data.files) {
      const item = make("li", "file")
      item.title = file.path
      item.append(make("b", "", file.name.replace(/[/_.-]+(?=.)/g, "$&\u200b")), make("span", "", file.count))
      item.onmouseenter = () => highlight(file.path)
      item.onmouseleave = () => highlight(state.selected)
      fileList.append(item)
      state.files.set(file.path, item)
    }

    for (const finding of data.findings) {
      const button = make("button", "finding")
      button.type = "button"
      button.title = finding.title
      const mark = make("span", finding.secret ? "mark secret" : "mark")
      mark.style.background = finding.color
      const title = make("span", "title")
      if (finding.exploited) title.append(make("b", "exploited", "Exploited"))
      title.append(finding.title)
      button.append(mark, title, make("span", "id", finding.code), make("span", "severity", finding.severity))
      const item = make("li")
      item.append(button)
      findingList.append(item)
      state.findings.set(finding.id, button)

      finding.files.forEach((file) => {
        const path = document.createElementNS("http://www.w3.org/2000/svg", "path")
        path.setAttribute("stroke", finding.color)
        path.setAttribute("pathLength", "1")
        svg.append(path)
        state.links.push({ file, finding: finding.id, path })
      })
    }
    state.draw()
    if (isFirst) {
      graph.classList.add("enter")
      setTimeout(() => graph.classList.remove("enter"), 700)
    }
  }

  // Assigned on every run so that the handlers always use the current setTriggerValue
  const buttons = [...state.findings.values()]
  for (const [id, button] of state.findings) {
    button.onkeydown = (event) => {
      const step = { ArrowDown: 1, ArrowUp: -1 }[event.key]
      const next = step && buttons[buttons.indexOf(button) + step]
      if (!step) return
      event.preventDefault()
      if (!next) return
      next.focus()
      const nextId = [...state.findings].find(([, b]) => b === next)[0]
      select(nextId)
      // Holding the key down should load only the item it stops on
      clearTimeout(state.timer)
      state.timer = setTimeout(() => setTriggerValue("picked", nextId), 200)
    }
    button.onclick = () => {
      clearTimeout(state.timer)
      select(id)
      setTriggerValue("picked", id)
      // On narrow screens the details sit below the list
      const details = document.querySelector(".st-key-finding_detail")
      if (details && details.getBoundingClientRect().top > innerHeight * 0.6) {
        const calm = matchMedia("(prefers-reduced-motion: reduce)").matches
        details.scrollIntoView({ block: "start", behavior: calm ? "auto" : "smooth" })
      }
    }
  }
  select(data.selected)

  return () => {
    state.observer.disconnect()
    instances.delete(parentElement)
  }
}
"""

_component = st.components.v2.component("attack_graph", html=_HTML, css=_CSS, js=_JS)


def attack_graph(items: list[dict], selected: str | None, *, key: str, on_pick: Callable[[], None],
                 by_urgency: bool = True):
    """
    items: fixes or findings from fixes.py, drawn in the given order. by_urgency says if that is their urgency.
    The picked item's id is in st.session_state[key].picked while on_pick runs.
    """
    counts = {}
    for item in items:
        for file in item["files"]:
            counts[file] = counts.get(file, 0) + 1

    names = [p.split("/")[-1] for p in counts]

    def code(item):
        if item["kind"] in ("secret", "package"):
            return f"{item['findings']} finding{'' if item['findings'] == 1 else 's'}"
        return item["rows"][0]["id"]

    _component(
        key=key,
        data={
            "files": [{
                "path": p,
                "name": p if names.count(p.split("/")[-1]) > 1 else p.split("/")[-1],
                "count": f"{n} {'item' if n == 1 else 'items'}",
            } for p, n in counts.items()],
            "findings": [{
                "id": item["id"],
                "title": item["title"],
                "code": code(item),
                "severity": SEVERITY_LABELS[item["severity"]],
                "color": SEVERITY_COLORS[item["severity"]],
                "secret": item["severity"] == "SECRET",
                "exploited": item["exploited"],
                "files": item["files"],
            } for item in items],
            "selected": selected,
            "byUrgency": by_urgency,
        },
        on_picked_change=on_pick,
    )


def by_file(items: list[dict]) -> list[dict]:
    """Order in which links cross little: files with the most severe items first, items next to their files."""
    files = {}
    for item in items:
        for file in item["files"]:
            files.setdefault(file, []).append(rank(item))
    ranked = sorted(files, key=lambda f: (min(files[f]), -len(files[f]), f))
    position = {file: i for i, file in enumerate(ranked)}
    return sorted(items, key=lambda i: (
        sum(position[f] for f in i["files"]) / len(i["files"]), rank(i), i["id"]))
