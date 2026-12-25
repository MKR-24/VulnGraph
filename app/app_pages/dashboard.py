"""
app_pages/dashboard.py - How good are the LLM's explanations?

Shows how explanations are scored, the scores from the SQLite eval database,
and the reference answers they are compared with.
"""
import sys
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).parent.parent))
import ui
from sample_data import DEMO_MODE

try:
    from eval import GROUND_TRUTH, get_eval_history, get_summary_stats, run_eval
    EVAL_AVAILABLE = True
except Exception:
    EVAL_AVAILABLE = False

PASS_MARK = 0.6
TEXT, MUTED, SURFACE = "#e6f0f1", "#a3bac1", "#10262e"
RELEVANCY, FAITHFULNESS, OVERALL = "#0f9f96", "#c97a26", "#9478ee"
PASS, FAIL = "#58b6a6", "#ff6b61"


def style(fig: go.Figure, height: int, **layout) -> go.Figure:
    fig.update_layout(height=height, margin=dict(l=8, r=8, t=8, b=8), paper_bgcolor="rgba(0,0,0,0)",
                      plot_bgcolor="rgba(0,0,0,0)", font=dict(color=TEXT, size=14), **layout)
    fig.update_xaxes(automargin=True, zeroline=False)
    fig.update_yaxes(automargin=True, zeroline=False)
    return fig


def trend_chart(df: pd.DataFrame) -> go.Figure:
    """Mean score of each evaluation run."""
    runs = df.groupby("run_timestamp")[["relevancy_score", "faithfulness_score", "overall_score"]].mean().reset_index()
    fig = go.Figure()
    for column, name, color in (("relevancy_score", "Relevancy", RELEVANCY),
                                ("faithfulness_score", "Faithfulness", FAITHFULNESS),
                                ("overall_score", "Overall", OVERALL)):
        fig.add_trace(go.Scatter(
            x=runs["run_timestamp"], y=runs[column], name=name, mode="lines+markers",
            line=dict(color=color, width=2), marker=dict(size=9, line=dict(color=SURFACE, width=2)),
            hovertemplate="%{y:.2f}"))
    fig.add_hline(y=PASS_MARK, line=dict(color=MUTED, width=1.5, dash="6px,4px"))
    return style(fig, 320, hovermode="x unified", legend=dict(orientation="h", y=1.12, x=0),
                 xaxis=dict(showgrid=False), yaxis=dict(range=[0, 1], dtick=0.2, gridcolor="#24424d"))


def finding_chart(df: pd.DataFrame) -> go.Figure:
    """Latest score of every finding, best first."""
    latest = df.sort_values("run_timestamp").groupby("finding_id").tail(1).sort_values("overall_score")
    fig = go.Figure()
    for passed, name, color in ((True, "Pass", PASS), (False, "Fail", FAIL)):
        part = latest[latest["passed"] == passed]
        fig.add_trace(go.Bar(
            x=part["overall_score"], y=part["finding_id"], name=name, orientation="h",
            marker=dict(color=color, cornerradius=4), text=part["overall_score"].map("{:.2f}".format),
            textposition="inside", insidetextanchor="end", constraintext="none", textfont=dict(color=SURFACE),
            hovertemplate="%{y}: %{x:.2f}<extra>" + name + "</extra>"))
    fig.add_vline(x=PASS_MARK, line=dict(color=MUTED, width=1.5, dash="6px,4px"))
    return style(fig, 60 + 32 * len(latest), bargap=0.4, legend=dict(orientation="h", y=1.0, yanchor="bottom", x=0),
                 xaxis=dict(range=[0, 1.05], tickvals=[0, 0.2, 0.4, 0.6, 0.8, 1], gridcolor="#24424d"),
                 yaxis=dict(categoryorder="array", categoryarray=list(latest["finding_id"]), showgrid=False))


def show_scores(stats: dict):
    columns = st.columns(5)
    for column, label, value in zip(columns, ("Pass rate", "Overall", "Relevancy", "Faithfulness", "CWE accuracy"),
                                    (f"{stats['pass_rate']}%", stats["avg_overall"], stats["avg_relevancy"],
                                     stats["avg_faithfulness"], stats["avg_cwe_accuracy"])):
        column.metric(label, value if isinstance(value, str) else f"{value:.2f}")
    st.caption(f"Averages over all {stats['total_evaluations']} evaluations. The charts use the latest 100, "
               f"and the dashed line is the pass mark, {PASS_MARK:.2f}.")

    history = get_eval_history(limit=100)
    if not history:
        st.error("The detailed scores could not be read from the evaluation database.")
        return
    df = pd.DataFrame(history)
    df["run_timestamp"] = pd.to_datetime(df["run_timestamp"])

    left, right = st.columns(2, gap="large")
    with left:
        st.subheader("Average score of each run", anchor=False)
        st.plotly_chart(trend_chart(df), theme=None, config={"displayModeBar": False})
    with right:
        st.subheader("Latest score of each finding", anchor=False)
        st.plotly_chart(finding_chart(df), theme=None, config={"displayModeBar": False})

    st.subheader("Models", anchor=False)
    models = df.groupby("llm_model").agg(
        evaluations=("finding_id", "count"), passed=("passed", "mean"),
        overall=("overall_score", "mean"), relevancy=("relevancy_score", "mean")).reset_index()
    models["passed"] *= 100
    st.dataframe(models, hide_index=True, column_config={
        "llm_model": "Model", "evaluations": "Evaluations",
        "passed": st.column_config.NumberColumn("Pass rate", format="%.1f%%"),
        "overall": st.column_config.NumberColumn("Overall", format="%.2f"),
        "relevancy": st.column_config.NumberColumn("Relevancy", format="%.2f"),
    })


def show_method():
    st.header("How the score is made", anchor=False)
    st.html(f"""
    <div class="vg-weights">
      <div><div class="bar" style="background:{RELEVANCY}"></div><h3>Relevancy, 50%</h3>
        <p>How close the explanation is in meaning to the reference explanation.</p></div>
      <div><div class="bar" style="background:{FAITHFULNESS}"></div><h3>Faithfulness, 30%</h3>
        <p>How close it is in meaning to the reference fix.</p></div>
      <div><div class="bar" style="background:#5d7f8c"></div><h3>CWE accuracy, 20%</h3>
        <p>Whether it names the right weakness. A wrong CWE gets half.</p></div>
    </div>""")


def show_references():
    st.header("Reference answers", anchor=False)
    references = {gt["finding_id"]: gt for gt in GROUND_TRUTH}
    picker, answer = st.columns([4, 9], gap="large")
    chosen = picker.selectbox("Finding", list(references), format_func=lambda i: f"{i} ({references[i]['cwe']})")
    with answer:
        gt = references[chosen]
        for heading, field in (("What is wrong", "reference_explanation"),
                               ("What an attacker can do", "reference_why_dangerous"),
                               ("How to fix it", "reference_fix")):
            st.subheader(heading, anchor=False)
            st.text(gt[field])


st.title("Are the explanations any good?", anchor=False)
st.html('<p class="vg-lede">VulnGraph asks a local LLM to explain each finding, then compares the answer with a '
        f"stored reference. An explanation passes when it scores {PASS_MARK:.2f} or more out of 1.</p>")

if not EVAL_AVAILABLE:
    st.warning("The evaluation module could not be loaded. Install the packages in requirements.txt to use this page.")
    st.stop()

if DEMO_MODE:
    st.html('<p class="vg-notice"><b>No scores in the demo</b><span>Scoring needs Neo4j and Ollama. '
            "On a local installation, results appear here.</span></p>")
else:
    if st.button("Run evaluation", type="primary", icon=":material/fact_check:"):
        with st.spinner("Scoring the explanations"):
            summary = run_eval(verbose=False)
        if summary:
            st.success(f"{summary['passed']} of {summary['total_evaluated']} explanations passed.")
        else:
            st.warning("There is nothing to score. Run a scan and explain the findings first.")
    scores = get_summary_stats()
    if scores:
        show_scores(scores)
    else:
        st.info("No scores yet. Run an evaluation to see them here.")

show_method()
show_references()
