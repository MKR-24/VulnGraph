"""
graph_view.py - The attack graph: files on the left, linked to the findings in them

A Streamlit component. Rows are ordered so that links cross as little as possible,
and clicking a finding reports its node id back to Python.
"""
from collections.abc import Callable

import streamlit as st

from ui import SEVERITY_COLORS, SEVERITY_LABELS, plain_title, severity_rank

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
  grid-template-columns: minmax(96px, 21%) minmax(36px, 15%) minmax(0, 1fr);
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
  height: var(--row);
  padding: 0 10px 0 0;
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
.title { overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }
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
      return { id, el, height: el.offsetHeight, y: ys.reduce((a, b) => a + b, 0) / ys.length }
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
      item.append(make("b", "", file.name), make("span", "", file.count))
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
      button.append(mark, make("span", "title", finding.title), make("span", "id", finding.code), make("span", "severity", finding.severity))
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
  for (const [id, button] of state.findings) {
    button.onclick = () => {
      select(id)
      setTriggerValue("picked", id)
      // On narrow screens the details sit above the graph
      const details = document.querySelector(".st-key-finding_detail")
      if (details && details.getBoundingClientRect().bottom < 80) {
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


def attack_graph(findings: list[dict], selected: str | None, *, key: str, on_pick: Callable[[], None]):
    """
    findings: one row per file and finding; rows of the same finding share a node_id.
    The picked node id is in st.session_state[key].picked while on_pick runs.
    """
    nodes, files = {}, {}
    for f in findings:
        nodes.setdefault(f["node_id"], {"row": f, "files": []})["files"].append(f["file"])
        files.setdefault(f["file"], []).append(f)

    # Files with the most severe findings first, and each finding next to the files it is in
    paths = sorted(files, key=lambda p: (min(severity_rank(f) for f in files[p]), -len(files[p]), p))
    position = {path: i for i, path in enumerate(paths)}
    ordered = sorted(nodes.items(), key=lambda kv: (
        sum(position[p] for p in kv[1]["files"]) / len(kv[1]["files"]), severity_rank(kv[1]["row"]), kv[0]))

    _component(
        key=key,
        data={
            "files": [{
                "path": p,
                "name": p.split("/")[-1] or p,
                "count": f"{len(files[p])} finding{'' if len(files[p]) == 1 else 's'}",
            } for p in paths],
            "findings": [{
                "id": node_id,
                "title": plain_title(node["row"]),
                "code": node["row"]["id"],
                "severity": SEVERITY_LABELS.get(node["row"]["severity"], "Unknown"),
                "color": SEVERITY_COLORS.get(node["row"]["severity"], SEVERITY_COLORS["UNKNOWN"]),
                "secret": node["row"]["type"] == "Secret",
                "files": list(dict.fromkeys(node["files"])),
            } for node_id, node in ordered],
            "selected": selected,
        },
        on_picked_change=on_pick,
    )
