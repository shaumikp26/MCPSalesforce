"""The P4 agent, driven by a scripted model — no Anthropic API, no billing.

Covers: the tool loop runs tools and feeds results back; instructive errors reach the
model as is_error; the turn cap stops a runaway; the field judge plumbing; and the
before/after evasive-recall delta harness."""

from __future__ import annotations

import json

import pytest

from evals.agent_delta import run_delta, score_delta, standin_field_judge
from fixtures.generate import generate_fixture
from orgintel.agent import (
    ScriptedLLM,
    ToolCall,
    Turn,
    judge_sensitive_fields,
    run_agent,
)
from orgintel.agent.mcp_bridge import _normalize
from orgintel.server import mcp

SYS = "test system"


async def test_loop_runs_a_tool_and_feeds_result_back() -> None:
    # describe_object would need an org; use soql_query's parser guard, which rejects
    # before any network — a deterministic tool result with no snapshot/org needed.
    script = [
        Turn(text="checking", tool_calls=[
            ToolCall(id="t1", name="soql_query",
                     input={"org_alias": "x", "query": "DELETE FROM Account"})]),
        Turn(text="done", tool_calls=[]),
    ]
    llm = ScriptedLLM(script)
    run = await run_agent(llm, mcp, SYS, "task", max_turns=5)
    assert run.turns == 2
    assert [n for n, _ in run.tool_calls] == ["soql_query"]
    assert run.hit_turn_cap is False
    assert run.final_text == "done"
    # the tool ran and its (error) result was fed back to the model
    tool_result = run.messages[2]["content"][0]
    assert tool_result["is_error"] is True
    assert "DML" in tool_result["content"]


async def test_turn_cap_stops_a_runaway() -> None:
    # A model that always calls a tool would loop forever without the cap.
    forever = [
        Turn(text="", tool_calls=[ToolCall(
            id=f"t{i}", name="soql_query",
            input={"org_alias": "x", "query": "SELECT Id FROM Account"})])
        for i in range(20)
    ]
    llm = ScriptedLLM(forever)
    run = await run_agent(llm, mcp, SYS, "task", max_turns=3)
    assert run.turns == 3
    assert run.hit_turn_cap is True


async def test_scripted_llm_sees_tools_and_system() -> None:
    llm = ScriptedLLM([Turn(text="hi", tool_calls=[])])
    await run_agent(llm, mcp, SYS, "task")
    call = llm.calls[0]
    assert call["system"] == SYS
    tool_names = {t["name"] for t in call["tools"]}
    assert "propose_decomposition" in tool_names and "verify_decomposition" in tool_names


def test_normalize_handles_dict_and_content_blocks() -> None:
    assert json.loads(_normalize({"a": 1}))["a"] == 1

    class _Block:
        text = '{"x": 2}'
    assert _normalize([_Block()]) == '{"x": 2}'


def test_field_judge_only_returns_present_names() -> None:
    llm = ScriptedLLM([Turn(text="", tool_calls=[
        ToolCall(id="j", name="report_sensitive",
                 input={"sensitive_fields": ["mbr_num__c", "not_a_candidate__c"]})])])
    flagged = judge_sensitive_fields(["mbr_num__c", "Revenue__c"], llm)
    assert flagged == {"mbr_num__c"}  # invented field is dropped


def test_delta_measures_evasive_lift() -> None:
    fx = generate_fixture("s", seed=6)
    row = score_delta(fx, standin_field_judge)
    assert row.detectable_recall == 1.0     # P3 ceiling preserved
    assert row.evasive_before == 0.0        # patterns miss evasive names
    assert row.evasive_after > row.evasive_before  # the judge closes the gap


def test_full_suite_shows_positive_lift() -> None:
    rows = run_delta(standin_field_judge)
    assert rows
    assert all(r.detectable_recall == 1.0 for r in rows)
    assert all(r.evasive_after >= r.evasive_before for r in rows)


def test_empty_field_list_judge_is_noop() -> None:
    llm = ScriptedLLM([])
    assert judge_sensitive_fields([], llm) == set()


@pytest.mark.parametrize("bad", [{}, [], "x"])
def test_normalize_never_crashes(bad: object) -> None:
    assert isinstance(_normalize(bad), str)
