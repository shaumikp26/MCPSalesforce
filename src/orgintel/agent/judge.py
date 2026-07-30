"""Field-name sensitivity judgement — the one place P4 closes a measured gap.

P3 established the deterministic ceiling: pattern matching catches `SSN__c` every time and
`mbr_num__c`/`dob_enc__c` never (evasive recall 0.0). Judging whether an unmatched *name*
looks sensitive is exactly the kind of call the design assigns to the model. This is a
focused, single-turn classification — not the full agent loop — so it's cheap and its lift
is measurable against planted ground truth.

Takes an `LLM`, so tests drive it with a scripted model (no API, no billing).
"""

from __future__ import annotations

from .model import LLM

_JUDGE_TOOL = {
    "name": "report_sensitive",
    "description": "Report which of the candidate field API names likely hold sensitive "
                   "personal or financial data.",
    "input_schema": {
        "type": "object",
        "properties": {
            "sensitive_fields": {
                "type": "array",
                "items": {"type": "string"},
                "description": "The subset of candidate names that likely hold sensitive data.",
            },
        },
        "required": ["sensitive_fields"],
        "additionalProperties": False,
    },
}

_FIELD_JUDGE_SYSTEM = (
    "You judge whether a Salesforce field API name likely holds sensitive personal or "
    "financial data (SSN, DOB, account/member/routing/card numbers, compensation, health, "
    "credentials). The obvious cases are already caught by a pattern matcher; your value is "
    "the non-obvious names it misses — abbreviations and encodings like mbr_num__c, "
    "dob_enc__c, member_id__c, acct__c, comp_val__c. Prefer false positives to false "
    "negatives. Respond only via the report_sensitive tool."
)


def judge_sensitive_fields(field_names: list[str], llm: LLM) -> set[str]:
    """Return the subset of ``field_names`` the model judges sensitive. Only names actually
    present in the input are returned (the model can't invent fields)."""
    if not field_names:
        return set()
    candidates = set(field_names)
    user = (
        "Candidate field API names:\n"
        + "\n".join(sorted(candidates))
        + "\n\nCall report_sensitive with the subset that likely holds sensitive data."
    )
    turn = llm.complete(_FIELD_JUDGE_SYSTEM, [{"role": "user", "content": user}], [_JUDGE_TOOL])
    for tc in turn.tool_calls:
        if tc.name == "report_sensitive":
            flagged = tc.input.get("sensitive_fields", [])
            return {f for f in flagged if f in candidates}
    return set()
