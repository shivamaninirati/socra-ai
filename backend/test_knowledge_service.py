from app.ai.knowledge_service import KnowledgeService


def test_knowledge_search_returns_verified_sources():
    knowledge = KnowledgeService()
    result = knowledge.search("Windows Event 4625 brute force")

    assert result["available"] is True
    assert result["results"]
    assert all(item["verified"] is True for item in result["results"])
    assert all(item["source"] for item in result["results"])
    assert all(item["citation"] for item in result["results"])


def test_knowledge_search_handles_unrelated_query_safely():
    knowledge = KnowledgeService()
    result = knowledge.search("quantum refrigerator recipes")

    assert result["backend"] == "local_lexical"
    assert isinstance(result["results"], list)


def test_prompt_context_distinguishes_verified_sources():
    knowledge = KnowledgeService()
    context = knowledge.build_prompt_context("MITRE T1110 brute force")

    assert "Trusted source" in context
    assert "verified=True" in context
    assert "attack.mitre.org" in context


def test_project_workflow_knowledge_covers_real_soc_lifecycle():
    knowledge = KnowledgeService()

    answer = knowledge.answer_project_question(
        "How does SOCRA move an event from collection through investigation, cases, and reports?"
    )

    assert answer is not None
    assert "SOCRA project guidance" in answer
    assert "Event intake and detection workflow" in answer
    assert "Investigation workflow" in answer
    assert "Case-management workflow" in answer
    assert "Reporting workflow" in answer
    assert "does not inspect current alerts" in answer
    assert "socra_workflows.md" in answer


def test_project_workflow_question_without_local_match_returns_none(tmp_path):
    knowledge = KnowledgeService(knowledge_dir=str(tmp_path))

    assert knowledge.answer_project_question("How does SOCRA handle cases?") is None


def test_general_event_question_is_not_mistaken_for_project_documentation():
    knowledge = KnowledgeService()

    assert knowledge.answer_project_question("How does Windows Event ID 4662 work?") is None


def test_local_answer_returns_relevant_technique_reference_with_citation():
    knowledge = KnowledgeService()

    answer = knowledge.answer_from_local_knowledge("Explain MITRE technique T1059.001 PowerShell")

    assert answer is not None
    assert "T1059.001" in answer
    assert "Sources" in answer
    assert "attack.mitre.org" in answer


def test_local_answer_does_not_guess_for_unrelated_question():
    knowledge = KnowledgeService()

    assert (
        knowledge.answer_from_local_knowledge("What is the best laptop for video editing?") is None
    )
