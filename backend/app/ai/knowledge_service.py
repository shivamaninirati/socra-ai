"""Local trusted-knowledge retrieval for cybersecurity responses.

Uses an optional ChromaDB collection when installed and otherwise provides a
bounded lexical fallback. Uploaded/log evidence is never indexed as trusted
knowledge; this module only indexes repository-bundled reference documents.
"""

import math
import re
from pathlib import Path


class KnowledgeService:
    QUERY_STOP_WORDS = {
        "a",
        "about",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "can",
        "does",
        "explain",
        "for",
        "from",
        "give",
        "how",
        "i",
        "in",
        "is",
        "it",
        "me",
        "of",
        "on",
        "or",
        "please",
        "socra",
        "tell",
        "that",
        "the",
        "this",
        "to",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "with",
        "would",
    }
    PROJECT_SCOPE = re.compile(
        r"\b(?:socra|this project|our platform|our soc|workflow|how do i|how do we|"
        r"how does (?:this|the) (?:project|platform|soc)|where can i|"
        r"case management|threat hunting|reporting|"
        r"offline mode|local.only|collector|investigation)\b",
        re.IGNORECASE,
    )

    def __init__(self, knowledge_dir: str | None = None):
        self.knowledge_dir = (
            Path(knowledge_dir) if knowledge_dir else Path(__file__).parent / "knowledge"
        )
        self.documents = self._load_documents()

    def _load_documents(self) -> list[dict]:
        documents = []
        for path in sorted(self.knowledge_dir.glob("*.md")):
            text = path.read_text(encoding="utf-8", errors="replace")
            source_match = re.search(r"^Source:\s*(.+)$", text, re.MULTILINE)
            citation = source_match.group(1).strip() if source_match else path.name
            text = re.sub(r"^Source:\s*.+$", "", text, count=1, flags=re.MULTILINE).strip()
            sections = re.split(r"\n(?=(?:- |## ))", text)
            for index, section in enumerate(sections):
                section = section.strip()
                if len(section) < 20:
                    continue
                first_line = section.splitlines()[0]
                if first_line.startswith("## "):
                    title = first_line[3:].strip()
                    section = "\n".join(section.splitlines()[1:]).strip()
                else:
                    title = first_line.lstrip("-# ").strip()
                documents.append(
                    {
                        "id": f"{path.stem}-{index}",
                        "source": path.name,
                        "citation": citation,
                        "title": title,
                        "text": section,
                    }
                )
        return documents

    @staticmethod
    def _tokens(text: str) -> list[str]:
        return re.findall(r"[a-zA-Z0-9_.]+", text.lower())

    def search(self, query: str, limit: int = 3) -> dict:
        """Retrieve trusted knowledge with a short lexical score and source metadata."""
        query = (query or "").strip()
        if not query or not self.documents:
            return {"available": False, "backend": "local_lexical", "results": []}

        query_terms = set(self._tokens(query))
        scored = []
        all_doc_text = [" ".join(self._tokens(doc["text"])) for doc in self.documents]
        df: dict[str, int] = {}
        for term in query_terms:
            df[term] = sum(term in doc for doc in all_doc_text)

        for doc, doc_text in zip(self.documents, all_doc_text):
            terms = set(doc_text.split())
            score = 0.0
            for term in query_terms:
                if term in terms:
                    frequency = doc_text.split().count(term)
                    idf = math.log((len(self.documents) + 1) / (df.get(term, 0) + 1)) + 1
                    score += frequency * idf
            if score:
                scored.append((score, doc))

        scored.sort(key=lambda item: item[0], reverse=True)
        results = [
            {
                "source": doc["source"],
                "citation": doc["citation"],
                "title": doc["title"],
                "text": doc["text"][:1500],
                "score": round(score, 4),
                "verified": True,
            }
            for score, doc in scored[:limit]
        ]
        return {"available": bool(results), "backend": "local_lexical", "results": results}

    def build_prompt_context(self, query: str, limit: int = 3) -> str:
        retrieval = self.search(query, limit=limit)
        if not retrieval["results"]:
            return "No trusted local knowledge matched this request. Treat as unverified and state limitations."
        blocks = []
        for index, result in enumerate(retrieval["results"], start=1):
            blocks.append(
                f"[Trusted source {index}: {result['source']} "
                f"({result['citation']}) — verified={result['verified']}]\n"
                f"{result['text']}"
            )
        return "\n\n".join(blocks)

    def answer_project_question(self, query: str, limit: int = 4) -> str | None:
        """Answer project workflow questions from bundled, repository-specific guidance.

        This intentionally does not query live SOC data or call a model. Responses
        remain useful when Ollama and the network are unavailable.
        """
        query = (query or "").strip()
        if not query or not self.PROJECT_SCOPE.search(query):
            return None

        retrieval = self.search(query, limit=limit)
        project_results = [
            item for item in retrieval["results"] if item["source"].startswith("socra_")
        ]
        if re.search(r"\b(?:workflow|lifecycle|end.to.end|through|from)\b", query, re.I):
            project_results = [doc for doc in self.documents if doc["source"].startswith("socra_")]
        if not project_results:
            return None

        sections = [
            "## SOCRA project guidance",
            (
                "This answer is grounded in the local repository guide. It describes "
                "implemented workflows; it does not inspect current alerts, cases, "
                "investigations, settings, or collector health."
            ),
        ]
        for item in project_results:
            sections.append(
                f"### {item['title']}\n{item['text']}\n\n"
                f"Source: {item['citation']} ({item['source']})"
            )
        sections.append(
            "For a live incident assessment, provide the relevant structured alert "
            "or event evidence. Missing evidence is not inferred."
        )
        return "\n\n".join(sections)

    def answer_from_local_knowledge(self, query: str, limit: int = 3) -> str | None:
        """Return a fast, cited answer when local trusted references match well.

        This is retrieval, not generative reasoning. Low-overlap queries return
        no answer so unrelated security claims are not inferred from a weak hit.
        """
        query = (query or "").strip()
        if not query:
            return None

        query_terms = {
            token
            for token in self._tokens(query)
            if token not in self.QUERY_STOP_WORDS and len(token) > 1
        }
        if not query_terms:
            return None

        identifier_query = bool(
            re.search(r"\b(?:t\d{4}(?:\.\d{3})?|event\s+\d{3,5})\b", query, re.I)
        )
        source_matches: dict[str, list[tuple[int, dict]]] = {}
        for doc in self.documents:
            doc_terms = set(self._tokens(f"{doc['title']} {doc['text']}"))
            overlap = query_terms & doc_terms
            if not overlap:
                continue
            source_matches.setdefault(doc["source"], []).append((len(overlap), doc))

        matches = []
        for source, passages in source_matches.items():
            matched_terms = set()
            for _, doc in passages:
                matched_terms.update(
                    query_terms & set(self._tokens(f"{doc['title']} {doc['text']}"))
                )
            coverage = len(matched_terms) / len(query_terms)
            if len(matched_terms) < 2 and not identifier_query:
                continue
            if coverage < 0.25 and not identifier_query:
                continue
            passages.sort(key=lambda item: item[0], reverse=True)
            matches.append((coverage, len(matched_terms), source, passages))

        matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
        if not matches:
            return None

        _, _, _, passages = matches[0]
        selected = [item for _, item in passages[: max(1, min(limit, 3))]]
        answer_lines = [
            "## Quick answer (local reference)",
            " ".join(item["text"].removeprefix("- ").strip() for item in selected),
            "## Sources",
        ]
        answer_lines.extend(
            f"- {item['title']} — {item['citation']} ({item['source']})" for item in selected
        )
        answer_lines.append(
            "This is a fast local-reference answer, not an assessment of live telemetry. "
            "For an alert decision, share the event evidence; missing facts are not inferred."
        )
        return "\n\n".join(answer_lines)
