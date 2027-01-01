import logging
import os

import frontmatter
from langchain_chroma import Chroma
from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter

from app.core.config import get_settings
from app.security.embeddings import FastEmbedEmbeddings

logger = logging.getLogger(__name__)

COLLECTION_NAME = "trust_gateway_policies"


class PolicyDatabase:
    def __init__(self, persist_directory: str | None = None):
        settings = get_settings()
        self.embeddings = FastEmbedEmbeddings(model_name="BAAI/bge-small-en-v1.5")
        self.persist_directory = persist_directory or settings.chroma_persist_directory
        self.vector_store = None
        self.score_threshold = settings.policy_score_threshold
        self._initialize_db()

    def _initialize_db(self):
        if os.path.exists(self.persist_directory) and os.listdir(self.persist_directory):
            self.vector_store = Chroma(
                persist_directory=self.persist_directory,
                embedding_function=self.embeddings,
                collection_name=COLLECTION_NAME,
                collection_metadata={"hnsw:space": "cosine"},
            )
        else:
            self._build_initial_db()

    def _build_initial_db(self):
        policies_dir = "app/security/policies"
        documents = []

        if not os.path.exists(policies_dir):
            raise RuntimeError(f"Policy directory not found: {policies_dir}")

        text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=300,
            chunk_overlap=0,
            separators=["\n\n", "\n### ", "\n- ", "\n* "],
        )

        for filename in os.listdir(policies_dir):
            if filename.endswith(".md"):
                filepath = os.path.join(policies_dir, filename)

                with open(filepath, "r", encoding="utf-8") as handle:
                    post = frontmatter.load(handle)
                    parent_metadata = {
                        "policy_id": post.get("policy_id", "UNKNOWN"),
                        "category": post.get("category", "GENERAL"),
                        "severity": post.get("severity", "MEDIUM"),
                        "action": post.get("action", "BLOCK"),
                    }
                    chunks = text_splitter.split_text(post.content.strip())
                    for chunk in chunks:
                        if not chunk.strip():
                            continue
                        documents.append(
                            Document(
                                page_content=chunk.strip(),
                                metadata=parent_metadata.copy(),
                            )
                        )

        if not documents:
            raise RuntimeError(f"No policy files found in {policies_dir}")

        self.vector_store = Chroma.from_documents(
            documents=documents,
            embedding=self.embeddings,
            persist_directory=self.persist_directory,
            collection_name=COLLECTION_NAME,
            collection_metadata={"hnsw:space": "cosine"},
        )

    def retrieve_relevant_policies(self, query: str, category: str, k: int = 2):
        results_with_scores = self.vector_store.similarity_search_with_relevance_scores(
            query=query,
            k=k,
            filter={"category": category} if category else None,
        )

        logger.debug(
            "Policy retrieval query=%r category=%r threshold=%s hits=%s",
            query,
            category,
            self.score_threshold,
            [
                (doc.metadata.get("policy_id"), round(score, 4))
                for doc, score in results_with_scores
            ],
        )

        filtered_docs = [
            doc for doc, score in results_with_scores if score >= self.score_threshold
        ]

        if not filtered_docs and results_with_scores and category != "BENIGN":
            filtered_docs = [results_with_scores[0][0]]

        return filtered_docs

    def get_policies_by_category(self, category: str):
        """Fallback to retrieve category policies without threshold filtering."""
        results = self.vector_store.get(where={"category": category})
        docs = []
        if results and results["documents"]:
            for text, meta in zip(results["documents"], results["metadatas"]):
                docs.append(Document(page_content=text, metadata=meta))
        return docs

    def check_ready(self) -> None:
        """Raise if the Chroma client or policy collection is unavailable."""
        if self.vector_store is None:
            raise RuntimeError("policy vector store is not initialized")

        client = getattr(self.vector_store, "_client", None)
        if client is None:
            raise RuntimeError("chroma client is unavailable")

        client.heartbeat()
        collection_names = {
            collection.name if hasattr(collection, "name") else str(collection)
            for collection in client.list_collections()
        }
        if COLLECTION_NAME not in collection_names:
            raise RuntimeError(f"policy collection '{COLLECTION_NAME}' is missing")


_policy_db: PolicyDatabase | None = None


def get_policy_db() -> PolicyDatabase:
    """Lazily construct the process-wide policy database."""
    global _policy_db
    if _policy_db is None:
        _policy_db = PolicyDatabase()
    return _policy_db


def reset_policy_db() -> None:
    """Clear the cached policy database. Used by tests."""
    global _policy_db
    _policy_db = None
